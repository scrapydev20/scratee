//! Compile-time static, zero-I/O deterministic error remediation catalog.
//!
//! Maps known operational error codes, Kubernetes states, POSIX/storage errors,
//! database SQLSTATE codes, HTTP/gRPC/cloud failures, and advisory/compiler
//! patterns to concise, actionable [`RemediationHint`]s without any runtime
//! I/O or LLM calls.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::types::TermKind;

/// Actionable, deterministic remediation hint for a known error or advisory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationHint {
    /// One-line root cause (<= 15 words).
    pub cause: &'static str,
    /// Concrete, imperative fix steps (1-2 short sentences).
    pub fix: &'static str,
    /// Optional verification or diagnostic command.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_cmd: Option<&'static str>,
}

// ---------------------------------------------------------------------------
// Static remediation constants (zero allocations, zero I/O)
// ---------------------------------------------------------------------------

const HINT_OOM_KILLED: RemediationHint = RemediationHint {
    cause: "Container exceeded its memory limit and was killed by the kernel OOM killer.",
    fix: "Raise the pod memory limit or profile heap usage to fix memory leaks. Verify container memory requests match peak workload.",
    verify_cmd: Some("kubectl describe pod <pod> | grep -A3 -i oom"),
};

const HINT_CRASH_LOOP: RemediationHint = RemediationHint {
    cause: "Container repeatedly exits shortly after startup, triggering Kubernetes restart backoff.",
    fix: "Inspect the previous container logs for the startup panic, bad config, or failing probe. Fix the fatal error before redeploying.",
    verify_cmd: Some("kubectl logs --previous <pod> -c <container>"),
};

const HINT_IMAGE_PULL: RemediationHint = RemediationHint {
    cause: "Node could not pull the container image from the configured registry.",
    fix: "Verify the image tag exists, check imagePullSecrets credentials, and confirm registry network connectivity from the cluster.",
    verify_cmd: Some("kubectl describe pod <pod> | grep -A5 -i events"),
};

const HINT_CREATE_CONTAINER_CONFIG: RemediationHint = RemediationHint {
    cause: "Container failed to start due to a missing ConfigMap, Secret, or invalid env reference.",
    fix: "Create the referenced ConfigMap or Secret in the pod namespace and verify all key names in the pod manifest.",
    verify_cmd: Some("kubectl describe pod <pod> | grep -i CreateContainerConfigError"),
};

const HINT_FAILED_SCHEDULING: RemediationHint = RemediationHint {
    cause: "Kubernetes scheduler found no node matching CPU, memory, affinity, or taint constraints.",
    fix: "Scale cluster capacity, relax resource requests/node selectors, or add matching tolerations to the pod spec.",
    verify_cmd: Some("kubectl describe pod <pod> | grep -A5 -i FailedScheduling"),
};

const HINT_NODE_NOT_READY: RemediationHint = RemediationHint {
    cause: "Cluster node stopped reporting healthy kubelet heartbeats or hit resource pressure.",
    fix: "Check kubelet service status, disk/memory pressure conditions, and node network health; cordon and replace if unhealthy.",
    verify_cmd: Some("kubectl describe node <node> | grep -A10 Conditions"),
};

const HINT_EVICTED: RemediationHint = RemediationHint {
    cause: "Kubelet evicted the pod due to node memory, ephemeral storage, or PID pressure.",
    fix: "Reclaim node disk space or raise resource limits, and configure ephemeral-storage requests and PodDisruptionBudgets.",
    verify_cmd: Some("kubectl get events --field-selector reason=Evicted"),
};

const HINT_ECONNRESET: RemediationHint = RemediationHint {
    cause: "Remote peer abruptly closed the TCP connection before the exchange completed.",
    fix: "Check upstream crashes, keep-alive/idle timeout mismatches, and TLS version compatibility. Add bounded retries with jitter for idempotent calls.",
    verify_cmd: Some("ss -tinp | grep -i estab"),
};

const HINT_ECONNREFUSED: RemediationHint = RemediationHint {
    cause: "No process is listening on the target host and port, or firewall rejected it.",
    fix: "Confirm the target service is running, listening on the expected interface/port, and allowed by security groups or network policies.",
    verify_cmd: Some("ss -tlnp"),
};

const HINT_EADDRINUSE: RemediationHint = RemediationHint {
    cause: "Another process is already bound to the requested local IP and port.",
    fix: "Stop the conflicting process or configure the service to bind to a different port.",
    verify_cmd: Some("ss -tlnp | grep :<port>"),
};

const HINT_EPIPE: RemediationHint = RemediationHint {
    cause: "Process wrote to a pipe or socket whose reader had already closed.",
    fix: "Handle EPIPE/BrokenPipe gracefully, avoid writing after client disconnect, and verify upstream proxy timeouts.",
    verify_cmd: None,
};

const HINT_ETIMEDOUT: RemediationHint = RemediationHint {
    cause: "Network connection or upstream read exceeded the configured timeout.",
    fix: "Check upstream latency, DNS/firewall drops, and connection pool saturation. Align client, proxy, and upstream timeout budgets.",
    verify_cmd: Some("curl -v --max-time 5 <upstream-url>"),
};

const HINT_ENOENT: RemediationHint = RemediationHint {
    cause: "Referenced file, binary, or directory path does not exist.",
    fix: "Verify the path, working directory, and volume mounts; ensure required assets or binaries are installed in the runtime image.",
    verify_cmd: Some("ls -la <path>"),
};

const HINT_EACCES: RemediationHint = RemediationHint {
    cause: "Process lacks filesystem or OS permissions for the requested operation.",
    fix: "Check file ownership, chmod mode bits, and container securityContext (runAsUser/fsGroup) before retrying.",
    verify_cmd: Some("ls -ld <path> && id"),
};

const HINT_ENOSPC: RemediationHint = RemediationHint {
    cause: "Target filesystem or volume ran out of free disk space or inodes.",
    fix: "Prune old logs, WAL/temp files, or unused images, and expand the volume or PVC capacity immediately.",
    verify_cmd: Some("df -h && df -i"),
};

const HINT_ENOMEM: RemediationHint = RemediationHint {
    cause: "Kernel or process failed to allocate requested memory.",
    fix: "Reduce memory concurrency/cache sizes, inspect for leaks, and increase available RAM or container memory limits.",
    verify_cmd: Some("free -m && dmesg | tail -n 20"),
};

const HINT_SIGSEGV: RemediationHint = RemediationHint {
    cause: "Process crashed with an invalid memory access (segmentation fault).",
    fix: "Capture a core dump or backtrace with debug symbols and inspect unsafe/FFI code or native dependencies.",
    verify_cmd: None,
};

const HINT_UNIQUE_VIOLATION: RemediationHint = RemediationHint {
    cause: "Database insert or update violated a unique index or primary key constraint.",
    fix: "Deduplicate input or switch to an idempotent upsert (`ON CONFLICT DO UPDATE/NOTHING`), and verify sequence alignment.",
    verify_cmd: Some("psql -c \"\\d+ <table>\""),
};

const HINT_UNDEFINED_TABLE: RemediationHint = RemediationHint {
    cause: "SQL query referenced a table or view that does not exist (SQLSTATE 42P01).",
    fix: "Run pending database migrations and verify the active schema and `search_path`.",
    verify_cmd: Some("psql -c \"SHOW search_path; \\dt\""),
};

const HINT_DEADLOCK: RemediationHint = RemediationHint {
    cause: "Concurrent database transactions deadlocked waiting on each other's locks (SQLSTATE 40P01).",
    fix: "Acquire row locks in a consistent deterministic order across transactions, keep transactions short, and retry on deadlock.",
    verify_cmd: Some("psql -c \"SELECT * FROM pg_stat_activity WHERE wait_event_type = 'Lock';\""),
};

const HINT_TOO_MANY_CONNECTIONS: RemediationHint = RemediationHint {
    cause: "Database rejected new sessions after reaching `max_connections` (SQLSTATE 53300).",
    fix: "Route traffic through a connection pooler (e.g. PgBouncer), close leaked connections, and cap per-service pool sizes.",
    verify_cmd: Some("psql -c \"SELECT count(*), state FROM pg_stat_activity GROUP BY state;\""),
};

const HINT_HTTP_502: RemediationHint = RemediationHint {
    cause: "Reverse proxy or gateway received an invalid or dropped response from upstream (HTTP 502).",
    fix: "Inspect upstream app crash logs and keep-alive timeout alignment; ensure upstream is healthy and listening on the configured port.",
    verify_cmd: Some("curl -i <upstream-health-url>"),
};

const HINT_HTTP_503: RemediationHint = RemediationHint {
    cause: "Backend service or gRPC endpoint is temporarily overloaded or has no healthy instances.",
    fix: "Check backend readiness probes, scale replicas or shed load, and retry with exponential backoff and jitter.",
    verify_cmd: Some("kubectl get endpoints <service>"),
};

const HINT_HTTP_504: RemediationHint = RemediationHint {
    cause: "Upstream service did not respond before the gateway or RPC deadline expired.",
    fix: "Profile slow upstream queries or downstream calls, increase deadline budgets where appropriate, and propagate cancellation cleanly.",
    verify_cmd: None,
};

const HINT_HTTP_429: RemediationHint = RemediationHint {
    cause: "Caller exceeded API or service rate limit / throughput quota.",
    fix: "Respect `Retry-After` headers, implement exponential backoff with jitter, batch requests, or request a quota increase.",
    verify_cmd: None,
};

const HINT_PERMISSION_DENIED: RemediationHint = RemediationHint {
    cause: "Caller credentials lack authorization for the requested cloud, RPC, or OS resource.",
    fix: "Verify IAM roles, RBAC bindings, API scopes, or ACL policies attached to the calling identity and ensure tokens are not expired.",
    verify_cmd: None,
};

const HINT_SECURITY_ADVISORY: RemediationHint = RemediationHint {
    cause: "Known security vulnerability reported in a dependency or component.",
    fix: "Upgrade the affected package to a patched version, regenerate lockfiles, and re-run your security audit.",
    verify_cmd: Some("cargo audit"),
};

const HINT_RUST_E0382: RemediationHint = RemediationHint {
    cause: "Rust value was used after ownership had already been moved (E0382).",
    fix: "Borrow by reference (`&T`), clone before moving, or restructure ownership (e.g. wrap shared state in `Arc`).",
    verify_cmd: Some("cargo check"),
};

/// Looks up a deterministic [`RemediationHint`] for `canonical_term` and `kind`.
///
/// Matches exact known errors first, then pattern-based fallbacks (`CVE-*`,
/// `RUSTSEC-*`, `GHSA-*`, `OSV-*`, `E0382`). Non-error terms (such as ordinary
/// acronyms, CLI flags, config keys, protocols, and standard IDs) return `None`.
#[must_use]
pub fn lookup_remediation(canonical_term: &str, kind: TermKind) -> Option<RemediationHint> {
    let trimmed = canonical_term.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Security advisories (pattern-based fallback).
    if kind == TermKind::CveId
        || trimmed.starts_with("CVE-")
        || trimmed.starts_with("RUSTSEC-")
        || trimmed.starts_with("GHSA-")
        || trimmed.starts_with("OSV-")
        || trimmed.starts_with("cve-")
        || trimmed.starts_with("rustsec-")
        || trimmed.starts_with("ghsa-")
        || trimmed.starts_with("osv-")
    {
        return Some(HINT_SECURITY_ADVISORY);
    }

    // Reject non-operational kinds unless explicitly a known error symbol or
    // diagnostic OS error phrase.
    if matches!(
        kind,
        TermKind::StandardId
            | TermKind::Protocol
            | TermKind::ConfigKey
            | TermKind::CliFlag
            | TermKind::Acronym
    ) {
        return None;
    }

    let lower = trimmed.to_ascii_lowercase();

    // Exact & normalized lookups.
    match lower.as_str() {
        // Kubernetes / runtime
        "oomkilled" | "exitcode=137" | "exit_code=137" | "exit code 137" | "sigkill" => {
            return Some(HINT_OOM_KILLED);
        }
        "crashloopbackoff" => return Some(HINT_CRASH_LOOP),
        "imagepullbackoff" | "errimagepull" | "errimageneverpull" => return Some(HINT_IMAGE_PULL),
        "createcontainerconfigerror" => return Some(HINT_CREATE_CONTAINER_CONFIG),
        "failedscheduling" | "unschedulable" => return Some(HINT_FAILED_SCHEDULING),
        "nodenotready" => return Some(HINT_NODE_NOT_READY),
        "evicted" => return Some(HINT_EVICTED),

        // POSIX / storage / signals
        "econnreset" | "err_connection_reset" | "connection reset by peer" => {
            return Some(HINT_ECONNRESET);
        }
        "econnrefused" | "connection refused" => return Some(HINT_ECONNREFUSED),
        "eaddrinuse" | "address already in use" => return Some(HINT_EADDRINUSE),
        "epipe" | "broken pipe" => return Some(HINT_EPIPE),
        "etimedout" | "upstream timed out" | "connection timed out" => {
            return Some(HINT_ETIMEDOUT);
        }
        "enoent" => return Some(HINT_ENOENT),
        "eacces" | "eperm" | "permission denied" => return Some(HINT_EACCES),
        "enospc" | "storagefull" | "no space left on device" => return Some(HINT_ENOSPC),
        "enomem" | "out of memory" | "cannot allocate memory" => return Some(HINT_ENOMEM),
        "sigsegv" | "segmentation fault" => return Some(HINT_SIGSEGV),

        // Database / SQLSTATE
        "23505"
        | "sqlstate 23505"
        | "sqlstate[23505]"
        | "sqlstate=23505"
        | "unique_violation"
        | "uniqueviolation"
        | "pg::uniqueviolation"
        | "psycopg2.errors.uniqueviolation" => return Some(HINT_UNIQUE_VIOLATION),
        "42p01" | "sqlstate 42p01" | "sqlstate[42p01]" | "sqlstate=42p01" => {
            return Some(HINT_UNDEFINED_TABLE);
        }
        "40p01" | "sqlstate 40p01" | "sqlstate[40p01]" | "sqlstate=40p01" | "deadlockdetected"
        | "deadlock detected" => return Some(HINT_DEADLOCK),
        "53300" | "sqlstate 53300" | "sqlstate[53300]" | "sqlstate=53300" => {
            return Some(HINT_TOO_MANY_CONNECTIONS);
        }

        // HTTP / Proxy / gRPC / Cloud
        "502" | "http 502" | "http_502" | "status=502" | "bad gateway" => {
            return Some(HINT_HTTP_502);
        }
        "503"
        | "http 503"
        | "http_503"
        | "status=503"
        | "unavailable"
        | "service unavailable"
        | "serviceunavailableexception" => return Some(HINT_HTTP_503),
        "504"
        | "http 504"
        | "http_504"
        | "status=504"
        | "deadline_exceeded"
        | "deadlineexceeded"
        | "gateway timeout"
        | "context deadline exceeded" => return Some(HINT_HTTP_504),
        "429"
        | "http 429"
        | "http_429"
        | "status=429"
        | "throttlingexception"
        | "resourceexhausted"
        | "resource_exhausted"
        | "rate limit exceeded" => return Some(HINT_HTTP_429),
        "accessdeniedexception" | "permission_denied" | "0x80070005" => {
            return Some(HINT_PERMISSION_DENIED);
        }

        // Compiler pattern-based fallbacks
        "e0382" => return Some(HINT_RUST_E0382),

        _ => {}
    }

    // Qualified suffix fallback for Python/Java/PG exception types (e.g.
    // `*.UniqueViolation`).
    if kind == TermKind::FunctionSymbol
        && let Some(tail) = lower.rsplit(['.', ':']).next()
        && tail == "uniqueviolation"
    {
        return Some(HINT_UNIQUE_VIOLATION);
    }

    None
}

/// Collects a deterministic, deduplicated map of remediations keyed by
/// canonical display term for an iterator of `(term, kind)` pairs.
#[must_use]
pub fn collect_remediations<'a>(
    terms: impl IntoIterator<Item = (&'a str, TermKind)>,
) -> BTreeMap<String, RemediationHint> {
    let mut map = BTreeMap::new();
    for (term, kind) in terms {
        if let Some(hint) = lookup_remediation(term, kind) {
            map.entry(term.to_owned()).or_insert(hint);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_kubernetes_posix_db_and_http_lookups_succeed() {
        let cases: &[(&str, TermKind)] = &[
            ("OOMKilled", TermKind::InfraState),
            ("OOMKilled", TermKind::ErrorCode),
            ("exitCode=137", TermKind::ErrorCode),
            ("exit code 137", TermKind::ErrorCode),
            ("CrashLoopBackOff", TermKind::InfraState),
            ("ImagePullBackOff", TermKind::InfraState),
            ("CreateContainerConfigError", TermKind::InfraState),
            ("FailedScheduling", TermKind::InfraState),
            ("ECONNRESET", TermKind::ErrorCode),
            ("EPIPE", TermKind::ErrorCode),
            ("ETIMEDOUT", TermKind::ErrorCode),
            ("ENOENT", TermKind::ErrorCode),
            ("EACCES", TermKind::ErrorCode),
            ("ENOSPC", TermKind::ErrorCode),
            ("StorageFull", TermKind::ErrorCode),
            ("No space left on device", TermKind::TechnicalPhrase),
            ("ENOMEM", TermKind::ErrorCode),
            ("23505", TermKind::ErrorCode),
            ("SQLSTATE 23505", TermKind::ErrorCode),
            ("unique_violation", TermKind::Identifier),
            ("UniqueViolation", TermKind::ErrorCode),
            ("psycopg2.errors.UniqueViolation", TermKind::FunctionSymbol),
            ("42P01", TermKind::ErrorCode),
            ("40P01", TermKind::ErrorCode),
            ("53300", TermKind::ErrorCode),
            ("502", TermKind::ErrorCode),
            ("503", TermKind::ErrorCode),
            ("UNAVAILABLE", TermKind::ErrorCode),
            ("504", TermKind::ErrorCode),
            ("DEADLINE_EXCEEDED", TermKind::ErrorCode),
            ("429", TermKind::ErrorCode),
            ("ThrottlingException", TermKind::ErrorCode),
            ("AccessDeniedException", TermKind::ErrorCode),
            ("PERMISSION_DENIED", TermKind::ErrorCode),
            ("upstream timed out", TermKind::TechnicalPhrase),
        ];

        for &(term, kind) in cases {
            let hint = lookup_remediation(term, kind);
            assert!(
                hint.is_some(),
                "expected remediation for ({term:?}, {kind:?})"
            );
            if let Some(h) = hint {
                assert!(
                    h.cause.split_whitespace().count() <= 15,
                    "cause exceeds 15 words for {term:?}: {:?}",
                    h.cause
                );
                assert!(!h.fix.is_empty(), "empty fix for {term:?}");
            }
        }
    }

    #[test]
    fn pattern_based_fallbacks_work() {
        for &(term, kind) in &[
            ("CVE-2024-3094", TermKind::CveId),
            ("RUSTSEC-2024-0384", TermKind::CveId),
            ("GHSA-7r3h-m5j6-3q42", TermKind::CveId),
            ("OSV-2023-1234", TermKind::CveId),
            ("E0382", TermKind::ErrorCode),
        ] {
            let hint = lookup_remediation(term, kind);
            assert!(hint.is_some(), "expected fallback remediation for {term:?}");
        }
    }

    #[test]
    fn non_error_terms_return_none() {
        for &(term, kind) in &[
            ("RAG", TermKind::Acronym),
            ("BM25", TermKind::Acronym),
            ("TLS", TermKind::Acronym),
            ("RFC-9110", TermKind::StandardId),
            ("HTTP/2.0", TermKind::Protocol),
            ("TLSv1.3", TermKind::Protocol),
            ("--release", TermKind::CliFlag),
            ("net.ipv4.tcp_keepalive_time", TermKind::ConfigKey),
            ("@org/pkg", TermKind::ConfigKey),
            ("payment-worker", TermKind::Identifier),
            ("ledger-sync", TermKind::Identifier),
            ("parseFlow()", TermKind::FunctionSymbol),
            ("WAL segment", TermKind::TechnicalPhrase),
            ("", TermKind::ErrorCode),
        ] {
            assert_eq!(
                lookup_remediation(term, kind),
                None,
                "unexpected remediation for ({term:?}, {kind:?})"
            );
        }
    }

    #[test]
    fn collect_remediations_deduplicates_deterministically() {
        let map = collect_remediations([
            ("ECONNRESET", TermKind::ErrorCode),
            ("ECONNRESET", TermKind::ErrorCode),
            ("OOMKilled", TermKind::InfraState),
            ("RAG", TermKind::Acronym),
        ]);
        let keys: Vec<&str> = map.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["ECONNRESET", "OOMKilled"]);
    }

    #[test]
    fn remediation_hint_serializes_cleanly() {
        let hint = lookup_remediation("EPIPE", TermKind::ErrorCode);
        let json = serde_json::to_string(&hint).unwrap_or_default();
        assert!(
            !json.contains("verify_cmd"),
            "None verify_cmd must be skipped: {json}"
        );
        let hint2 = lookup_remediation("OOMKilled", TermKind::InfraState);
        let json2 = serde_json::to_string(&hint2).unwrap_or_default();
        assert!(json2.contains("verify_cmd"), "{json2}");
    }
}
