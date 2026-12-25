//! Shared data model for `scratee-core` (see `spec.md` §3).

use serde::{Deserialize, Serialize};

/// The kind of technical term a matcher assigned to a token.
///
/// Variants are declared in matcher precedence order, so the derived `Ord`
/// doubles as the deterministic `kind` tie-breaker used when sorting results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TermKind {
    /// Security vulnerability and advisory IDs, e.g. `CVE-2026-18421`, `CWE-79`,
    /// `GHSA-jfh8-c2jp-5v3q`, `OSV-2023-1234`, `RUSTSEC-2024-0384`.
    CveId,
    /// Protocol and standard IDs, e.g. `EIP-1559`, `ERC-20`, `RFC-9110`,
    /// `RFC 9110`, `PKCS#11`.
    StandardId,
    /// Compiler/system/service/DB/cloud error, exit, and status codes, e.g.
    /// `ERR_CONNECTION_RESET`, `ECONNREFUSED`, `E0382`, `SIGKILL`,
    /// `SQLSTATE 23505`, `ORA-00942`, `DEADLINE_EXCEEDED`, `exitCode=137`, `502`.
    ErrorCode,
    /// Infrastructure, runtime, and Kubernetes workload states, e.g.
    /// `CrashLoopBackOff`, `ImagePullBackOff`, `OOMKilled`, `FailedScheduling`,
    /// `CreateContainerConfigError`, `NodeNotReady`, `Evicted`, `Pending`.
    InfraState,
    /// Network and cryptographic protocols/versions, e.g. `TLSv1.3`, `mTLS`,
    /// `QUIC`, `gRPC`, `HTTP/2.0`, `HTTP/3`, `BGP`, `DNSSEC`.
    Protocol,
    /// Explicit call/path/qualified symbols, e.g. `parseFlow()`, `std::mem::drop`,
    /// `tokio::sync::RwLock`, `psycopg2.errors.UniqueViolation`.
    FunctionSymbol,
    /// Dotted configuration keys and scoped package names, e.g.
    /// `net.ipv4.tcp_keepalive_time`, `@org/pkg`.
    ConfigKey,
    /// Command-line flags, e.g. `--release`, `--locked`, `-Xmx4g`.
    CliFlag,
    /// `snake_case`, `camelCase`, `PascalCase`, `SCREAMING_SNAKE_CASE`,
    /// kebab-case service/crate names, and low-level system identifiers.
    Identifier,
    /// Short uppercase alphanumeric tokens, e.g. `RAG`, `BM25`, `TLS`, `L2`.
    Acronym,
    /// High-signal multi-word technical collocations and OS/proxy error
    /// phrases, e.g. `connection pool`, `upstream timed out`, `WAL segment`,
    /// `No space left on device`.
    TechnicalPhrase,
}

impl TermKind {
    /// Canonical `snake_case` name used in JSON and UI labels.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CveId => "cve_id",
            Self::StandardId => "standard_id",
            Self::ErrorCode => "error_code",
            Self::InfraState => "infra_state",
            Self::Protocol => "protocol",
            Self::FunctionSymbol => "function_symbol",
            Self::ConfigKey => "config_key",
            Self::CliFlag => "cli_flag",
            Self::Identifier => "identifier",
            Self::Acronym => "acronym",
            Self::TechnicalPhrase => "technical_phrase",
        }
    }
}

/// A half-open UTF-8 byte range `[start, end)` into the **original** input `&str`.
///
/// Both offsets always fall on `char` boundaries of the input they were
/// produced from, so `&input[span.start..span.end]` never panics for spans
/// produced by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Span {
    /// Inclusive UTF-8 byte offset in the original input.
    pub start: usize,
    /// Exclusive UTF-8 byte offset in the original input.
    pub end: usize,
}

impl Span {
    /// Creates a span covering `[start, end)`.
    #[must_use]
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    /// Length of the span in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.end.saturating_sub(self.start)
    }

    /// Returns `true` when the span covers no bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.end <= self.start
    }

    /// Slices `input` with this span, returning `None` (never panicking) if the
    /// span is out of bounds or does not fall on `char` boundaries.
    #[must_use]
    pub fn slice<'a>(&self, input: &'a str) -> Option<&'a str> {
        input.get(self.start..self.end)
    }
}

/// Lightweight Markdown context a token was found in.
///
/// Declared in descending boost priority (`Heading` > `InlineCode` >
/// `CodeFence` > `Body`), matching `[context_boosts]` in the default profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenContext {
    /// An ATX heading line (`# ...` through `###### ...`).
    Heading,
    /// Between matching backtick runs on a single line, e.g. `` `foo` ``.
    InlineCode,
    /// Inside a fenced code block (```` ``` ```` or `~~~`).
    CodeFence,
    /// Normal prose.
    Body,
}

/// A candidate token borrowed directly from the original input.
///
/// Invariant: `text == &input[span.start..span.end]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Token<'a> {
    /// The exact token text, borrowed from the original input.
    pub text: &'a str,
    /// Byte range of `text` within the original input.
    pub span: Span,
    /// Markdown context the token appeared in.
    pub context: TokenContext,
}

/// One aggregated term in an extraction result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtractedTerm {
    /// Canonical display form.
    pub term: String,
    /// Lowercase normalized tag for metadata filtering.
    pub normalized: String,
    /// Kind assigned by the highest-precedence matching matcher.
    pub kind: TermKind,
    /// Normalized score in `[0.0, 1.0]`.
    pub score: f64,
    /// Deterministic intrinsic signal specificity score in `[0.0, 1.0]`
    /// based on `TermKind` and structural specificity.
    #[serde(default)]
    pub signal_score: f64,
    /// Number of occurrences in the document.
    pub count: usize,
    /// Occurrence spans, sorted ascending by `start`.
    pub spans: Vec<Span>,
}

/// Full result of extracting terms from one document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtractionResult {
    /// `scratee-core` version that produced this result.
    pub engine_version: String,
    /// Name of the profile used.
    pub profile: String,
    /// Length of the input in bytes.
    pub input_bytes: usize,
    /// Terms sorted by score desc, then term asc, then kind asc.
    pub terms: Vec<ExtractedTerm>,
    /// Deduplicated normalized tags in rank order.
    pub metadata_tags: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn span_len_and_empty() {
        assert_eq!(Span::new(3, 7).len(), 4);
        assert!(!Span::new(3, 7).is_empty());
        assert!(Span::new(5, 5).is_empty());
        // Inverted spans are treated as empty rather than underflowing.
        assert_eq!(Span::new(7, 3).len(), 0);
        assert!(Span::new(7, 3).is_empty());
    }

    #[test]
    fn span_slice_is_panic_free() {
        let s = "café";
        assert_eq!(Span::new(0, 3).slice(s), Some("caf"));
        assert_eq!(Span::new(0, 5).slice(s), Some("café"));
        // Byte 4 is inside the two-byte `é`.
        assert_eq!(Span::new(0, 4).slice(s), None);
        assert_eq!(Span::new(0, 99).slice(s), None);
    }

    #[test]
    fn kind_order_matches_matcher_precedence() {
        assert!(TermKind::CveId < TermKind::StandardId);
        assert!(TermKind::StandardId < TermKind::ErrorCode);
        assert!(TermKind::ErrorCode < TermKind::FunctionSymbol);
        assert!(TermKind::FunctionSymbol < TermKind::Identifier);
        assert!(TermKind::Identifier < TermKind::Acronym);
    }

    #[test]
    fn serde_names_are_snake_case() {
        let json = serde_json::to_string(&TermKind::FunctionSymbol).unwrap_or_default();
        assert_eq!(json, "\"function_symbol\"");
        let json = serde_json::to_string(&TokenContext::InlineCode).unwrap_or_default();
        assert_eq!(json, "\"inline_code\"");
        let json = serde_json::to_string(&Span::new(1, 4)).unwrap_or_default();
        assert_eq!(json, r#"{"start":1,"end":4}"#);
    }
}
