//! Stage 2: precedence-ordered matchers and contextual/phrase scanner.
//!
//! Each token (or multi-token contextual span) is classified by the **first**
//! matcher in precedence order that accepts it:
//!
//! 1. [`TermKind::CveId`]: `CVE-YYYY-NNNN+`, `CWE-N`, `GHSA-xxxx-xxxx-xxxx`,
//!    `OSV-*`, `RUSTSEC-YYYY-NNNN`
//! 2. [`TermKind::StandardId`]: `EIP-N`, `ERC-N`, `RFC-N`, `RFC N`, `PKCS#N`
//! 3. [`TermKind::ErrorCode`]: `E0382`, `ERR_*`, `E_*`, `ERROR_*`, `FATAL_*`,
//!    `ER_*`, POSIX `errno` names and `SIG*` signals, `ORA-*`, `PG::*`,
//!    `SQLSTATE` codes, cloud/runtime exceptions, gRPC status codes,
//!    contextual HTTP 4xx/5xx status codes, non-zero exit codes, contextual
//!    Windows/NTSTATUS hex codes, plus the profile's `[error_codes]` rules
//! 4. [`TermKind::InfraState`]: Kubernetes and runtime states (`OOMKilled`,
//!    `CrashLoopBackOff`, `ImagePullBackOff`, `CreateContainerConfigError`,
//!    `NodeNotReady`, `Evicted`, `Pending`, `FailedScheduling`, …)
//! 5. [`TermKind::Protocol`]: `TLSv1.3`, `mTLS`, `QUIC`, `gRPC`, `HTTP/2.0`,
//!    `HTTP/3`, `BGP`, `DNSSEC`, …
//! 6. [`TermKind::FunctionSymbol`]: `fooBar()`, `snake_fn()`, `pkg.method()`,
//!    `mod::func`, `tokio::sync::RwLock`, `psycopg2.errors.UniqueViolation`
//! 7. [`TermKind::ConfigKey`]: dotted configuration keys
//!    (`net.ipv4.tcp_keepalive_time`) and scoped packages (`@org/pkg`)
//! 8. [`TermKind::CliFlag`]: `--release`, `--locked`, `-Xmx4g`
//! 9. [`TermKind::Identifier`]: `snake_case`, `camelCase`, `PascalCase`,
//!    `SCREAMING_SNAKE_CASE`, kebab-case workload/crate names, and core system
//!    identifiers (`fsync`, `epoll`, …)
//! 10. [`TermKind::Acronym`]: 2–6 uppercase alphanumerics (`RAG`, `BM25`,
//!     `TLS`, `L2`) or dotted acronyms (`R.A.M`, `I.E.E.E`)
//! 11. [`TermKind::TechnicalPhrase`]: high-signal multi-word technical
//!     collocations and OS/proxy error phrases (`connection pool`,
//!     `upstream timed out`, `WAL segment`, `No space left on device`)
//!
//! All patterns are ASCII-only and linear-time (no backtracking).

use regex::Regex;

use crate::error::Result;
use crate::filter::{FilterConfig, NoiseFilter};
use crate::profile::Profile;
use crate::scorer::Occurrence;
use crate::types::{Span, TermKind, Token, TokenContext};

/// ASCII identifier segment used by the symbol patterns.
const IDENT: &str = "[A-Za-z_][A-Za-z0-9_]*";

/// Compiled matcher patterns. Build once with [`Matchers::new`] and reuse.
#[derive(Debug, Clone)]
pub struct Matchers {
    cve_id: Regex,
    standard_id: Regex,
    error_code: Regex,
    ora_code: Regex,
    pg_code: Regex,
    call_symbol: Regex,
    path_symbol: Regex,
    qualified_type: Regex,
    snake_case: Regex,
    screaming_snake_case: Regex,
    camel_case: Regex,
}

impl Matchers {
    /// Compiles every matcher pattern.
    ///
    /// # Errors
    ///
    /// [`crate::ScrateeError::Pattern`] if a built-in pattern fails to compile,
    /// which the test suite rules out.
    pub fn new() -> Result<Self> {
        Ok(Self {
            cve_id: Regex::new(
                r"^(?:CVE-[0-9]{4}-[0-9]{4,}|CWE-[0-9]{1,5}|GHSA(?:-[0-9a-z]{4}){3}|RUSTSEC-[0-9]{4}-[0-9]{4,}|OSV-(?:[0-9]{4}-[0-9]{1,7}|[A-Z0-9]{2,}-[A-Z0-9-]{2,}))$",
            )?,
            standard_id: Regex::new(r"^(?:EIP|ERC|RFC)-[0-9]{1,5}$")?,
            error_code: Regex::new(
                r"^(?:E[0-9]{4}|(?:ERR|E|ERROR|FATAL|ER)_[A-Z0-9_]+|HTTP_[45][0-9]{2})$",
            )?,
            ora_code: Regex::new(r"^ORA-[0-9]{4,5}$")?,
            pg_code: Regex::new(r"^PG::[A-Z][A-Za-z0-9_]+$")?,
            call_symbol: Regex::new(&format!(r"^{IDENT}(?:(?:::|\.){IDENT})*\(\)$"))?,
            path_symbol: Regex::new(&format!(r"^{IDENT}(?:::{IDENT})+$"))?,
            qualified_type: Regex::new(
                r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+\.[A-Z][A-Za-z0-9_]*$",
            )?,
            snake_case: Regex::new(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$")?,
            screaming_snake_case: Regex::new(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")?,
            camel_case: Regex::new(r"^[a-z][a-z0-9]*(?:[A-Z][a-z0-9]*)+$")?,
        })
    }

    /// Classifies a single token by the highest-precedence matcher that accepts
    /// it, or `None` if it is not a technical term.
    #[must_use]
    pub fn classify(&self, text: &str, profile: &Profile) -> Option<TermKind> {
        if self.is_cve_id(text) {
            Some(TermKind::CveId)
        } else if self.is_standard_id(text) {
            Some(TermKind::StandardId)
        } else if self.is_error_code(text) || profile.error_codes.matches(text) {
            Some(TermKind::ErrorCode)
        } else if is_infra_state(text) {
            Some(TermKind::InfraState)
        } else if is_protocol(text) {
            Some(TermKind::Protocol)
        } else if self.is_function_symbol(text) {
            Some(TermKind::FunctionSymbol)
        } else if is_config_key(text) {
            Some(TermKind::ConfigKey)
        } else if self.is_identifier(text, profile) {
            Some(TermKind::Identifier)
        } else if is_acronym(text, profile) || is_dotted_acronym(text, profile) {
            Some(TermKind::Acronym)
        } else {
            None
        }
    }

    /// Scans a full token stream against `input`, producing classified
    /// occurrences with exact UTF-8 byte spans into `input`.
    ///
    /// Handles single-token matchers, special-punctuation forms (`--release`,
    /// `-Xmx4g`, `@org/pkg`, `HTTP/2.0`, `PKCS#11`), contextual codes
    /// (`SQLSTATE 23505`, `HTTP 502`, `status=503`, `exit code 101`,
    /// `exitCode=137`, contextual Windows/NTSTATUS hex codes), K8s pod suffix
    /// canonicalization, multi-word technical phrases, and [`NoiseFilter`].
    #[must_use]
    pub fn scan<'a>(
        &self,
        input: &'a str,
        tokens: &[Token<'a>],
        profile: &Profile,
        filter: &FilterConfig,
    ) -> Vec<Occurrence<'a>> {
        let mut out = Vec::with_capacity(tokens.len() / 2);
        let mut i = 0usize;

        while i < tokens.len() {
            let tok = tokens[i];

            // 1. Multi-token / special-punctuation patterns anchored at `i`.
            if let Some((occ, consumed)) = self.try_contextual(input, tokens, i, profile, filter) {
                out.push(occ);
                i += consumed;
                continue;
            }

            // 2. Multi-word technical phrases (Tier 1 curated & Tier 2 structural).
            if let Some((occ, consumed)) = try_technical_phrase(input, tokens, i, filter) {
                out.push(occ);
                i += consumed;
                continue;
            }

            // 3. K8s pod/container suffix canonicalization: narrow the span to
            //    the workload prefix so `&input[span.start..span.end]` is exact.
            if let Some(workload) = NoiseFilter::normalize_k8s_pod_suffix(tok.text, filter) {
                let span = Span::new(tok.span.start, tok.span.start + workload.len());
                if let Some(text) = span.slice(input) {
                    out.push(Occurrence {
                        token: Token {
                            text,
                            span,
                            context: tok.context,
                        },
                        kind: TermKind::Identifier,
                    });
                }
                i += 1;
                continue;
            }

            // 4. Single-token classification.
            //    Allowlisted high-precedence kinds bypass noise/entropy checks.
            if let Some(kind) = self.classify_high_precedence(tok.text, profile) {
                out.push(Occurrence { token: tok, kind });
                i += 1;
                continue;
            }

            // 5. Noise & entropy filtering for lower-precedence kinds.
            if NoiseFilter::is_noise(tok.text, input, tok.span, filter)
                || NoiseFilter::is_high_entropy_noise(tok.text, filter)
            {
                i += 1;
                continue;
            }

            if let Some(kind) = self.classify_low_precedence(tok.text, profile) {
                out.push(Occurrence { token: tok, kind });
            }

            i += 1;
        }

        out
    }

    /// High-precedence kinds (`CveId`, `StandardId`, `ErrorCode`, `InfraState`,
    /// `Protocol`, `FunctionSymbol`, `ConfigKey`) that form the strict
    /// allowlist exempt from high-entropy rejection.
    fn classify_high_precedence(&self, text: &str, profile: &Profile) -> Option<TermKind> {
        if self.is_cve_id(text) {
            Some(TermKind::CveId)
        } else if self.is_standard_id(text) {
            Some(TermKind::StandardId)
        } else if self.is_error_code(text) || profile.error_codes.matches(text) {
            Some(TermKind::ErrorCode)
        } else if is_infra_state(text) {
            Some(TermKind::InfraState)
        } else if is_protocol(text) {
            Some(TermKind::Protocol)
        } else if self.is_function_symbol(text) {
            Some(TermKind::FunctionSymbol)
        } else if is_config_key(text) {
            Some(TermKind::ConfigKey)
        } else {
            None
        }
    }

    /// Lower-precedence kinds (`Identifier`, `Acronym`) checked after
    /// [`NoiseFilter`].
    fn classify_low_precedence(&self, text: &str, profile: &Profile) -> Option<TermKind> {
        if self.is_identifier(text, profile) {
            Some(TermKind::Identifier)
        } else if is_acronym(text, profile) || is_dotted_acronym(text, profile) {
            Some(TermKind::Acronym)
        } else {
            None
        }
    }

    /// Checks contextual and special-punctuation spans starting at `tokens[i]`.
    fn try_contextual<'a>(
        &self,
        input: &'a str,
        tokens: &[Token<'a>],
        i: usize,
        profile: &Profile,
        filter: &FilterConfig,
    ) -> Option<(Occurrence<'a>, usize)> {
        let tok = tokens[i];

        // A. CLI flags: `--release`, `--locked`, `-Xmx4g`, `-Dfoo.bar`.
        if let Some(occ) = try_cli_flag(input, tok, filter) {
            return Some((occ, 1));
        }

        // B. Scoped packages: `@org/pkg`.
        if let Some((occ, n)) = try_scoped_package(input, tokens, i) {
            return Some((occ, n));
        }

        // C. `PKCS#11`, `PKCS#12`, etc.
        if tok.text == "PKCS"
            && let Some(next) = tokens.get(i + 1)
            && same_context(tok, *next)
            && input.get(tok.span.end..next.span.start) == Some("#")
            && !next.text.is_empty()
            && next.text.len() <= 2
            && next.text.bytes().all(|b| b.is_ascii_digit())
        {
            return make_occurrence(
                input,
                tok.span.start,
                next.span.end,
                tok.context,
                TermKind::StandardId,
            )
            .map(|o| (o, 2));
        }

        // D. `RFC 9110`, `EIP 1559`, `ERC 20` (space-separated standard ID).
        if matches!(tok.text, "RFC" | "EIP" | "ERC")
            && let Some(next) = tokens.get(i + 1)
            && same_context(tok, *next)
            && input.get(tok.span.end..next.span.start) == Some(" ")
            && (1..=5).contains(&next.text.len())
            && next.text.bytes().all(|b| b.is_ascii_digit())
        {
            return make_occurrence(
                input,
                tok.span.start,
                next.span.end,
                tok.context,
                TermKind::StandardId,
            )
            .map(|o| (o, 2));
        }

        // E. `HTTP/2.0`, `HTTP/3`, `HTTP/1.1`, `SPDY/3.1`.
        if matches!(tok.text, "HTTP" | "SPDY")
            && let Some(next) = tokens.get(i + 1)
            && same_context(tok, *next)
            && input.get(tok.span.end..next.span.start) == Some("/")
            && is_http_version(tok.text, next.text)
        {
            return make_occurrence(
                input,
                tok.span.start,
                next.span.end,
                tok.context,
                TermKind::Protocol,
            )
            .map(|o| (o, 2));
        }

        // F. Contextual HTTP 4xx/5xx right after `HTTP/<ver>" ` or `HTTP/<ver> `
        //    (handled when `i` is the status code itself, right after `HTTP/x.y`).
        if is_http_error_status(tok.text) && is_after_http_version(input, tokens, i) {
            return Some((
                Occurrence {
                    token: tok,
                    kind: TermKind::ErrorCode,
                },
                1,
            ));
        }

        // G. `HTTP 502`, `HTTP 503`, `HTTP 429`.
        if tok.text == "HTTP"
            && let Some(next) = tokens.get(i + 1)
            && same_context(tok, *next)
            && input.get(tok.span.end..next.span.start) == Some(" ")
            && is_http_error_status(next.text)
        {
            return make_occurrence(
                input,
                tok.span.start,
                next.span.end,
                tok.context,
                TermKind::ErrorCode,
            )
            .map(|o| (o, 2));
        }

        // H. `status=503`, `statusCode=429`, `http_status=502`, `status_code=504`.
        if is_status_key(tok.text)
            && let Some(next) = tokens.get(i + 1)
            && same_context(tok, *next)
            && matches!(
                input.get(tok.span.end..next.span.start),
                Some("=" | ": " | ":")
            )
            && is_http_error_status(next.text)
        {
            return make_occurrence(
                input,
                tok.span.start,
                next.span.end,
                tok.context,
                TermKind::ErrorCode,
            )
            .map(|o| (o, 2));
        }

        // I. `SQLSTATE 23505`, `SQLSTATE[23505]`, `SQLSTATE=23505`, `SQLSTATE: 42P01`.
        if tok.text.eq_ignore_ascii_case("SQLSTATE")
            && let Some(next) = tokens.get(i + 1)
            && same_context(tok, *next)
            && let Some(between) = input.get(tok.span.end..next.span.start)
            && matches!(between, " " | "=" | ":" | ": " | "[" | " [")
            && is_sqlstate_code(next.text)
        {
            let end = if between.ends_with('[')
                && input.get(next.span.end..next.span.end + 1) == Some("]")
            {
                next.span.end + 1
            } else {
                next.span.end
            };
            return make_occurrence(input, tok.span.start, end, tok.context, TermKind::ErrorCode)
                .map(|o| (o, 2));
        }

        // J. Exit codes: `exit code 137`, `exit status 1`, `exitCode=137`, `exit_code=137`.
        if let Some((occ, n)) = try_exit_code(input, tokens, i) {
            return Some((occ, n));
        }

        // K. Contextual Windows/NTSTATUS/HRESULT hex codes (`0x80070005`, `0xC0000005`).
        if is_windows_error_hex(tok.text) && has_nearby_error_context(input, tokens, i) {
            return Some((
                Occurrence {
                    token: tok,
                    kind: TermKind::ErrorCode,
                },
                1,
            ));
        }

        // Unused profile reference kept for future profile-aware contextual hooks.
        let _ = (self, profile);
        None
    }

    /// Matcher 1: security vulnerability and advisory identifiers
    /// (`CVE-*`, `CWE-*`, `GHSA-*`, `OSV-*`, `RUSTSEC-*`).
    #[must_use]
    pub fn is_cve_id(&self, text: &str) -> bool {
        let bytes = text.as_bytes();
        bytes
            .first()
            .is_some_and(|b| matches!(b, b'C' | b'G' | b'O' | b'R'))
            && bytes.contains(&b'-')
            && self.cve_id.is_match(text)
    }

    /// Matcher 2: protocol and standard identifiers (`EIP-*`, `ERC-*`, `RFC-*`).
    #[must_use]
    pub fn is_standard_id(&self, text: &str) -> bool {
        let bytes = text.as_bytes();
        bytes.first().is_some_and(|b| matches!(b, b'E' | b'R'))
            && bytes.contains(&b'-')
            && self.standard_id.is_match(text)
    }

    /// Matcher 3: compiler/system/service/DB/cloud error codes.
    #[must_use]
    pub fn is_error_code(&self, text: &str) -> bool {
        let Some(&first) = text.as_bytes().first() else {
            return false;
        };
        if matches!(first, b'E' | b'F' | b'H')
            && (POSIX_ERRNOS.binary_search(&text).is_ok() || self.error_code.is_match(text))
        {
            return true;
        }
        if first == b'S' && POSIX_SIGNALS.binary_search(&text).is_ok() {
            return true;
        }
        if first == b'O' && text.starts_with("ORA-") && self.ora_code.is_match(text) {
            return true;
        }
        if first == b'P' && text.starts_with("PG::") && self.pg_code.is_match(text) {
            return true;
        }
        if SQLSTATE_STANDALONE.binary_search(&text).is_ok()
            || GRPC_STATUS_CODES.binary_search(&text).is_ok()
            || CLOUD_ERROR_CODES.binary_search(&text).is_ok()
        {
            return true;
        }
        // PascalCase exception types (e.g. `AccessDeniedException`,
        // `ThrottlingException`, `NullPointerException`).
        if first.is_ascii_uppercase()
            && text.len() > "Exception".len()
            && text.ends_with("Exception")
            && is_pascal_case(text)
        {
            return true;
        }
        false
    }

    /// Matcher 4: explicit calls (`name()`), `::` paths, and 3+ segment
    /// dotted qualified type/exception names (`psycopg2.errors.UniqueViolation`).
    #[must_use]
    pub fn is_function_symbol(&self, text: &str) -> bool {
        self.is_call_symbol(text)
            || (text.contains("::") && self.path_symbol.is_match(text))
            || (text.contains('.') && is_qualified_type_symbol(text, &self.qualified_type))
    }

    /// `name()` / `pkg.method()` with at least two characters before `()`,
    /// excluding JavaScript `await.x()` chains.
    fn is_call_symbol(&self, text: &str) -> bool {
        text.ends_with("()")
            && text.len() >= 4
            && !text.starts_with("await.")
            && self.call_symbol.is_match(text)
    }

    /// `camelCase` with at least 4 chars and a run of 2+ lowercase letters,
    /// so `xCoord` matches but `sSf` and `rUsT` do not.
    fn is_camel_case(&self, text: &str) -> bool {
        let bytes = text.as_bytes();
        bytes.first().is_some_and(u8::is_ascii_lowercase)
            && bytes.iter().any(u8::is_ascii_uppercase)
            && bytes.len() >= 4
            && bytes
                .windows(2)
                .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_lowercase())
            && self.camel_case.is_match(text)
    }

    /// Matcher 5: `snake_case`, `camelCase`, `PascalCase`, `SCREAMING_SNAKE`,
    /// kebab-case technical/service/crate names, and core system identifiers,
    /// at least `min_identifier_len` chars and not an identifier stopword.
    #[must_use]
    pub fn is_identifier(&self, text: &str, profile: &Profile) -> bool {
        let has_underscore = text.as_bytes().contains(&b'_');
        let shaped = (has_underscore
            && (self.snake_case.is_match(text) || self.screaming_snake_case.is_match(text)))
            || self.is_camel_case(text)
            || is_pascal_case(text)
            || is_kebab_identifier(text)
            || SYSCALL_IDENTIFIERS.binary_search(&text).is_ok();
        // Every shape above is ASCII-only, so byte length == char count.
        if !shaped || text.len() < profile.limits.min_identifier_len {
            return false;
        }
        let stopwords = &profile.stopwords.identifiers;
        if text.bytes().any(|b| b.is_ascii_uppercase()) {
            !stopwords.contains(&text.to_ascii_lowercase())
        } else {
            !stopwords.contains(text)
        }
    }
}

/// Helper to build an `Occurrence` from exact byte offsets in `input`.
fn make_occurrence<'a>(
    input: &'a str,
    start: usize,
    end: usize,
    context: TokenContext,
    kind: TermKind,
) -> Option<Occurrence<'a>> {
    let span = Span::new(start, end);
    let text = span.slice(input)?;
    Some(Occurrence {
        token: Token {
            text,
            span,
            context,
        },
        kind,
    })
}

/// Returns `true` when two tokens share the same Markdown context and no
/// newline separates them.
fn same_context(a: Token<'_>, b: Token<'_>) -> bool {
    a.context == b.context && b.span.start >= a.span.end
}

/// Matches CLI flags anchored to a token:
/// * Long flags: `--release`, `--locked`, `--no-noise-filter`
/// * Structured JVM/runtime flags: `-Xmx4g`, `-Xms512m`, `-Dkey.name`
fn try_cli_flag<'a>(
    input: &'a str,
    tok: Token<'a>,
    filter: &FilterConfig,
) -> Option<Occurrence<'a>> {
    let before = input.get(..tok.span.start)?;
    let bytes = before.as_bytes();
    // Long flag `--<name>`.
    if bytes.ends_with(b"--") {
        let prev = bytes.len().checked_sub(3).and_then(|idx| bytes.get(idx));
        let clean_boundary = prev.is_none_or(|&b| {
            b.is_ascii_whitespace() || matches!(b, b'(' | b'[' | b'"' | b'\'' | b'`' | b'=')
        });
        let valid_body = tok.text.len() >= 2
            && tok
                .text
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_lowercase)
            && tok
                .text
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if clean_boundary && valid_body {
            let start = tok.span.start - 2;
            let occ = make_occurrence(input, start, tok.span.end, tok.context, TermKind::CliFlag)?;
            if !NoiseFilter::is_high_entropy_noise(tok.text, filter) {
                return Some(occ);
            }
        }
    }
    // Structured `-X...` (e.g. `-Xmx4g`, `-Xms512m`) or `-D...` flags.
    if bytes.ends_with(b"-") && !bytes.ends_with(b"--") {
        let prev = bytes.len().checked_sub(2).and_then(|idx| bytes.get(idx));
        let clean_boundary = prev.is_none_or(|&b| {
            b.is_ascii_whitespace() || matches!(b, b'(' | b'[' | b'"' | b'\'' | b'`')
        });
        let tb = tok.text.as_bytes();
        let is_jvm_x = tb.len() >= 3
            && tb[0] == b'X'
            && tb[1].is_ascii_alphabetic()
            && tb
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'+' | b'-' | b'.'));
        let is_jvm_d = tb.len() >= 4
            && tb[0] == b'D'
            && tb[1].is_ascii_alphabetic()
            && tb.contains(&b'.')
            && tb
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if clean_boundary && (is_jvm_x || is_jvm_d) {
            return make_occurrence(
                input,
                tok.span.start - 1,
                tok.span.end,
                tok.context,
                TermKind::CliFlag,
            );
        }
    }
    None
}

/// Matches scoped packages like `@org/pkg` or `@types/node` (never emails).
fn try_scoped_package<'a>(
    input: &'a str,
    tokens: &[Token<'a>],
    i: usize,
) -> Option<(Occurrence<'a>, usize)> {
    let scope = tokens[i];
    let pkg = *tokens.get(i + 1)?;
    if !same_context(scope, pkg) {
        return None;
    }
    let before = input.get(..scope.span.start)?;
    if !before.ends_with('@') {
        return None;
    }
    let before_at = before.strip_suffix('@')?;
    if before_at
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return None;
    }
    if input.get(scope.span.end..pkg.span.start) != Some("/") {
        return None;
    }
    let is_pkg_part = |s: &str| {
        !s.is_empty()
            && s.as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && s.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
            })
    };
    if is_pkg_part(scope.text) && is_pkg_part(pkg.text) {
        make_occurrence(
            input,
            scope.span.start - 1,
            pkg.span.end,
            scope.context,
            TermKind::ConfigKey,
        )
        .map(|o| (o, 2))
    } else {
        None
    }
}

/// Recognizes `HTTP/1.0`, `HTTP/1.1`, `HTTP/2`, `HTTP/2.0`, `HTTP/3`, `SPDY/3`, `SPDY/3.1`.
fn is_http_version(proto: &str, ver: &str) -> bool {
    match proto {
        "HTTP" => matches!(ver, "1.0" | "1.1" | "2" | "2.0" | "3" | "3.0"),
        "SPDY" => matches!(ver, "2" | "3" | "3.1"),
        _ => false,
    }
}

/// Returns `true` if `text` is a 4xx or 5xx HTTP status code (`400..=599`).
fn is_http_error_status(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 3 && matches!(b[0], b'4' | b'5') && b[1].is_ascii_digit() && b[2].is_ascii_digit()
}

/// Returns `true` if `tokens[i]` immediately follows an `HTTP/<ver>` token
/// (with optional closing quote and spaces, as in Nginx/Apache access logs).
fn is_after_http_version(input: &str, tokens: &[Token<'_>], i: usize) -> bool {
    if i < 2 {
        return false;
    }
    let proto = tokens[i - 2];
    let ver = tokens[i - 1];
    let cur = tokens[i];
    if !same_context(proto, ver) || !same_context(ver, cur) {
        return false;
    }
    if proto.text != "HTTP"
        || input.get(proto.span.end..ver.span.start) != Some("/")
        || !is_http_version("HTTP", ver.text)
    {
        return false;
    }
    let Some(between) = input.get(ver.span.end..cur.span.start) else {
        return false;
    };
    !between.contains('\n')
        && between
            .bytes()
            .all(|b| matches!(b, b' ' | b'"' | b'\'' | b'\t'))
}

/// Key names whose numeric 4xx/5xx value is an HTTP status code.
fn is_status_key(text: &str) -> bool {
    text.eq_ignore_ascii_case("status")
        || text.eq_ignore_ascii_case("status_code")
        || text.eq_ignore_ascii_case("statuscode")
        || text.eq_ignore_ascii_case("http_status")
        || text.eq_ignore_ascii_case("httpstatus")
}

/// 5-character SQLSTATE code (`23505`, `42P01`, `40P01`, `53300`, `HY000`).
fn is_sqlstate_code(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 5
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        && b.iter().any(u8::is_ascii_digit)
}

/// Matches non-zero exit codes:
/// * `exit code 137`, `exit status 1`, `exit code 101`
/// * `exitCode=137`, `exit_code=137`, `exitStatus=1`, `exit_status=1`
fn try_exit_code<'a>(
    input: &'a str,
    tokens: &[Token<'a>],
    i: usize,
) -> Option<(Occurrence<'a>, usize)> {
    let tok = tokens[i];

    // Form 1: `exit code <N>` or `exit status <N>`.
    if tok.text.eq_ignore_ascii_case("exit")
        && let (Some(&mid), Some(&num)) = (tokens.get(i + 1), tokens.get(i + 2))
        && same_context(tok, mid)
        && same_context(mid, num)
        && (mid.text.eq_ignore_ascii_case("code") || mid.text.eq_ignore_ascii_case("status"))
        && input.get(tok.span.end..mid.span.start) == Some(" ")
        && matches!(
            input.get(mid.span.end..num.span.start),
            Some(" " | "=" | ": " | ":")
        )
        && is_nonzero_exit_number(num.text)
    {
        return make_occurrence(
            input,
            tok.span.start,
            num.span.end,
            tok.context,
            TermKind::ErrorCode,
        )
        .map(|o| (o, 3));
    }

    // Form 2: `exitCode=<N>`, `exit_code=<N>`, `exitStatus=<N>`, `exit_status=<N>`.
    if (tok.text.eq_ignore_ascii_case("exitcode")
        || tok.text.eq_ignore_ascii_case("exit_code")
        || tok.text.eq_ignore_ascii_case("exitstatus")
        || tok.text.eq_ignore_ascii_case("exit_status"))
        && let Some(&num) = tokens.get(i + 1)
        && same_context(tok, num)
        && matches!(
            input.get(tok.span.end..num.span.start),
            Some("=" | ": " | ":" | " ")
        )
        && is_nonzero_exit_number(num.text)
    {
        return make_occurrence(
            input,
            tok.span.start,
            num.span.end,
            tok.context,
            TermKind::ErrorCode,
        )
        .map(|o| (o, 2));
    }

    None
}

/// Non-zero integer suitable for an OS/process exit code (`1..=65535`).
fn is_nonzero_exit_number(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 5
        && text.bytes().all(|b| b.is_ascii_digit())
        && text.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n))
}

/// 8-hex-digit Windows HRESULT / NTSTATUS error code (`0x80070005`, `0xC0000005`).
fn is_windows_error_hex(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 10
        && b[0] == b'0'
        && matches!(b[1], b'x' | b'X')
        && matches!(b[2], b'8' | b'9' | b'a'..=b'f' | b'A'..=b'F')
        && b[2..].iter().all(u8::is_ascii_hexdigit)
}

/// Returns `true` if `tokens[i]` has an error-context cue within the preceding
/// 4 tokens on the same line (so Windows hex codes match only with error context).
fn has_nearby_error_context(input: &str, tokens: &[Token<'_>], i: usize) -> bool {
    let cur = tokens[i];
    let start_idx = i.saturating_sub(4);
    for prev in &tokens[start_idx..i] {
        if input
            .get(prev.span.end..cur.span.start)
            .is_none_or(|s| s.contains('\n'))
        {
            continue;
        }
        let lower = prev.text.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "error"
                | "err"
                | "status"
                | "code"
                | "ntstatus"
                | "hresult"
                | "exception"
                | "failed"
                | "fault"
                | "denied"
                | "win32"
                | "exit"
                | "exitcode"
                | "exit_code"
                | "errorcode"
                | "error_code"
        ) {
            return true;
        }
    }
    false
}

/// 3+ segment dotted path ending in a `PascalCase` type/exception name,
/// excluding file names and domain hostnames.
fn is_qualified_type_symbol(text: &str, re: &Regex) -> bool {
    if !re.is_match(text) {
        return false;
    }
    let last = text.rsplit('.').next().unwrap_or_default();
    !is_domain_or_file_tld(&last.to_ascii_lowercase())
}

/// Returns `true` if `text` is a dotted configuration key such as
/// `net.ipv4.tcp_keepalive_time`, `vm.max_map_count`, or `http.client.timeout`.
#[must_use]
pub fn is_config_key(text: &str) -> bool {
    if !text.contains('.') || text.contains("..") || text.starts_with('.') || text.ends_with('.') {
        return false;
    }
    let mut segs = 0usize;
    let mut first = "";
    let mut last = "";
    let mut has_underscore = false;
    let mut has_alpha_seg = false;
    for seg in text.split('.') {
        if seg.is_empty() {
            return false;
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
        {
            return false;
        }
        if segs == 0 {
            if !seg.as_bytes().first().is_some_and(u8::is_ascii_lowercase) {
                return false;
            }
            first = seg;
        }
        if seg.bytes().any(|b| b.is_ascii_lowercase()) {
            has_alpha_seg = true;
        }
        has_underscore |= seg.contains('_');
        last = seg;
        segs += 1;
    }
    if !has_alpha_seg || is_domain_or_file_tld(last) {
        return false;
    }
    // Reject EC2 / IP hostnames (`ip-10-0-4-192.ec2.internal`).
    if first.starts_with("ip-") {
        return false;
    }
    let known_root = CONFIG_KEY_ROOTS.binary_search(&first).is_ok();
    (segs >= 3 && (known_root || has_underscore))
        || (segs == 2 && known_root && (has_underscore || last.contains('-')))
}

/// Common domain TLDs and file extensions that must not match `ConfigKey`.
fn is_domain_or_file_tld(ext: &str) -> bool {
    DOMAIN_AND_FILE_EXTS.binary_search(&ext).is_ok()
}

/// Returns `true` for curated Kubernetes / runtime / infrastructure states.
#[must_use]
pub fn is_infra_state(text: &str) -> bool {
    INFRA_STATES.binary_search(&text).is_ok()
}

/// Returns `true` for single-token network and cryptographic protocols.
#[must_use]
pub fn is_protocol(text: &str) -> bool {
    PROTOCOLS.binary_search(&text).is_ok()
}

/// Returns `true` for lowercase kebab-case technical/service/crate identifiers
/// (e.g. `scratee-core`, `ledger-sync`, `payment-worker`, `ingestor-api`),
/// rejecting common English hyphenated prose words.
fn is_kebab_identifier(text: &str) -> bool {
    if !text.contains('-') || text.len() < 5 {
        return false;
    }
    let mut segs = 0usize;
    let mut first = "";
    for seg in text.split('-') {
        if seg.len() < 2
            || !seg.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            || !seg
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            return false;
        }
        if segs == 0 {
            first = seg;
        }
        segs += 1;
    }
    if !(2..=4).contains(&segs) {
        return false;
    }
    // Exclude common English hyphenated prefixes and prose compounds.
    ENGLISH_HYPHEN_PREFIXES.binary_search(&first).is_err()
        && ENGLISH_HYPHEN_WORDS.binary_search(&text).is_err()
}

// ---------------------------------------------------------------------------
// Multi-word technical phrases (Tier 1 curated + Tier 2 structural)
// ---------------------------------------------------------------------------

/// Attempts to match a multi-word technical phrase starting at `tokens[i]`.
fn try_technical_phrase<'a>(
    input: &'a str,
    tokens: &[Token<'a>],
    i: usize,
    filter: &FilterConfig,
) -> Option<(Occurrence<'a>, usize)> {
    // Tier 1: curated OS/DB/Network/Infra error and diagnostic collocations
    // (longest match first, 2..=6 words, single space separated, same context).
    if let Some((occ, n)) = try_curated_phrase(input, tokens, i) {
        return Some((occ, n));
    }

    // Tier 2: structural domain-anchored bigram collocation scorer.
    if filter.enabled
        && let Some((occ, n)) = try_structural_bigram(input, tokens, i)
    {
        return Some((occ, n));
    }

    None
}

/// Matches any curated phrase in [`CURATED_PHRASES`] starting at `tokens[i]`.
fn try_curated_phrase<'a>(
    input: &'a str,
    tokens: &[Token<'a>],
    i: usize,
) -> Option<(Occurrence<'a>, usize)> {
    let first = tokens[i].text;
    let &fb = first.as_bytes().first()?;
    let fb_low = fb.to_ascii_lowercase();
    for phrase in CURATED_PHRASES {
        if phrase[0].as_bytes().first() != Some(&fb_low) || !first.eq_ignore_ascii_case(phrase[0]) {
            continue;
        }
        let n = phrase.len();
        if i + n > tokens.len() {
            continue;
        }
        let mut matched = true;
        for k in 1..n {
            let prev = tokens[i + k - 1];
            let cur = tokens[i + k];
            if !same_context(prev, cur)
                || input.get(prev.span.end..cur.span.start) != Some(" ")
                || !cur.text.eq_ignore_ascii_case(phrase[k])
            {
                matched = false;
                break;
            }
        }
        if matched {
            return make_occurrence(
                input,
                tokens[i].span.start,
                tokens[i + n - 1].span.end,
                tokens[i].context,
                TermKind::TechnicalPhrase,
            )
            .map(|o| (o, n));
        }
    }
    None
}

/// Checks if `text` (ASCII-lowercased on the stack) is in a sorted lowercase
/// slice without heap allocation.
fn in_sorted_lower_table(text: &str, table: &[&str]) -> bool {
    let len = text.len();
    if len == 0 || len > 16 || !text.is_ascii() {
        return false;
    }
    let mut buf = [0u8; 16];
    for (dst, &src) in buf.iter_mut().zip(text.as_bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    let Ok(lower) = std::str::from_utf8(&buf[..len]) else {
        return false;
    };
    table.binary_search(&lower).is_ok()
}

/// Structural bigram scorer: requires two adjacent tokens on the same line
/// separated by a single space, zero stopwords, and high domain token density
/// (`domain_score >= 0.75`).
fn try_structural_bigram<'a>(
    input: &'a str,
    tokens: &[Token<'a>],
    i: usize,
) -> Option<(Occurrence<'a>, usize)> {
    let a = tokens[i];
    let b = *tokens.get(i + 1)?;
    if !same_context(a, b) || input.get(a.span.end..b.span.start) != Some(" ") {
        return None;
    }
    if in_sorted_lower_table(a.text, PHRASE_STOPWORDS)
        || in_sorted_lower_table(b.text, PHRASE_STOPWORDS)
    {
        return None;
    }
    if !in_sorted_lower_table(a.text, DOMAIN_MODIFIERS)
        || !in_sorted_lower_table(b.text, DOMAIN_HEADS)
    {
        return None;
    }
    // Structural score: base density (0.70) + uppercase acronym/hyphenation
    // specificity bonus (+0.12) + multi-char technical specificity (+0.06).
    let mut score = 0.70f64;
    if a.text.len() >= 2
        && a.text
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        score += 0.12;
    }
    if a.text.contains('-') || b.text.contains('-') {
        score += 0.08;
    }
    if a.text.len() >= 4 && b.text.len() >= 4 {
        score += 0.06;
    }
    if score >= 0.75 {
        make_occurrence(
            input,
            a.span.start,
            b.span.end,
            a.context,
            TermKind::TechnicalPhrase,
        )
        .map(|o| (o, 2))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Curated lookup tables (all sorted for binary_search unless noted)
// ---------------------------------------------------------------------------

/// POSIX/Linux `errno` names accepted as error codes. Sorted for
/// `binary_search`. `EIO` is deliberately absent (it stays an `Acronym`).
const POSIX_ERRNOS: &[&str] = &[
    "EACCES",
    "EADDRINUSE",
    "EADDRNOTAVAIL",
    "EAFNOSUPPORT",
    "EAGAIN",
    "EALREADY",
    "EBADF",
    "EBUSY",
    "ECANCELED",
    "ECHILD",
    "ECONNABORTED",
    "ECONNREFUSED",
    "ECONNRESET",
    "EDEADLK",
    "EDESTADDRREQ",
    "EDOM",
    "EDQUOT",
    "EEXIST",
    "EFAULT",
    "EFBIG",
    "EHOSTDOWN",
    "EHOSTUNREACH",
    "EIDRM",
    "EILSEQ",
    "EINPROGRESS",
    "EINTR",
    "EINVAL",
    "EISCONN",
    "EISDIR",
    "ELOOP",
    "EMFILE",
    "EMLINK",
    "EMSGSIZE",
    "ENAMETOOLONG",
    "ENETDOWN",
    "ENETRESET",
    "ENETUNREACH",
    "ENFILE",
    "ENOBUFS",
    "ENODEV",
    "ENOENT",
    "ENOEXEC",
    "ENOLCK",
    "ENOMEM",
    "ENOPROTOOPT",
    "ENOSPC",
    "ENOSYS",
    "ENOTCONN",
    "ENOTDIR",
    "ENOTEMPTY",
    "ENOTSOCK",
    "ENOTSUP",
    "ENOTTY",
    "ENXIO",
    "EOPNOTSUPP",
    "EOVERFLOW",
    "EPERM",
    "EPIPE",
    "EPROTO",
    "EPROTONOSUPPORT",
    "EPROTOTYPE",
    "ERANGE",
    "EROFS",
    "ESPIPE",
    "ESRCH",
    "ESTALE",
    "ETIMEDOUT",
    "ETXTBSY",
    "EWOULDBLOCK",
    "EXDEV",
];

/// POSIX signal names accepted as `ErrorCode`. Sorted for `binary_search`.
const POSIX_SIGNALS: &[&str] = &[
    "SIGABRT",
    "SIGALRM",
    "SIGBUS",
    "SIGCHLD",
    "SIGCONT",
    "SIGFPE",
    "SIGHUP",
    "SIGILL",
    "SIGINT",
    "SIGIO",
    "SIGKILL",
    "SIGPIPE",
    "SIGPROF",
    "SIGPWR",
    "SIGQUIT",
    "SIGSEGV",
    "SIGSTKFLT",
    "SIGSTOP",
    "SIGSYS",
    "SIGTERM",
    "SIGTRAP",
    "SIGTSTP",
    "SIGTTIN",
    "SIGTTOU",
    "SIGURG",
    "SIGUSR1",
    "SIGUSR2",
    "SIGVTALRM",
    "SIGWINCH",
    "SIGXCPU",
    "SIGXFSZ",
];

/// Standalone non-purely-numeric SQLSTATE codes (Postgres / MySQL / ANSI SQL).
/// Purely numeric SQLSTATE codes (`23505`, `53300`) match with `SQLSTATE` context.
/// Sorted for `binary_search`.
const SQLSTATE_STANDALONE: &[&str] = &[
    "08P01", "0A000", "22P02", "40P01", "42P01", "42P02", "42P07", "57P01", "57P02", "57P03",
    "HY000", "P0001", "P0002", "P0003", "XX000", "XX001", "XX002",
];

/// gRPC status codes. Sorted for `binary_search`.
const GRPC_STATUS_CODES: &[&str] = &[
    "DATA_LOSS",
    "DEADLINE_EXCEEDED",
    "FAILED_PRECONDITION",
    "INVALID_ARGUMENT",
    "OUT_OF_RANGE",
    "PERMISSION_DENIED",
    "RESOURCE_EXHAUSTED",
    "UNAUTHENTICATED",
    "UNAVAILABLE",
    "UNIMPLEMENTED",
];

/// Cloud, database, and runtime error names without an `Exception` suffix.
/// Sorted for `binary_search`.
const CLOUD_ERROR_CODES: &[&str] = &[
    "DeadlockDetected",
    "InternalFailure",
    "RequestLimitExceeded",
    "ResourceExhausted",
    "StorageFull",
    "UniqueViolation",
];

/// Kubernetes, container, and runtime states classified as `InfraState`.
/// Sorted for `binary_search`.
const INFRA_STATES: &[&str] = &[
    "BackoffLimitExceeded",
    "ContainerCannotRun",
    "CrashLoopBackOff",
    "CreateContainerConfigError",
    "CreateContainerError",
    "DeadlineExceeded",
    "ErrImageNeverPull",
    "ErrImagePull",
    "Evicted",
    "FailedMount",
    "FailedScheduling",
    "ImagePullBackOff",
    "InvalidImageName",
    "NodeNotReady",
    "OOMKilled",
    "Pending",
    "PodInitializing",
    "RunContainerError",
    "Terminating",
    "Unschedulable",
];

/// Single-token network and cryptographic protocols classified as `Protocol`.
/// Sorted for `binary_search`.
const PROTOCOLS: &[&str] = &[
    "AMQP",
    "BGP",
    "DNSSEC",
    "DTLS",
    "HTTP2",
    "HTTP3",
    "IPsec",
    "Kerberos",
    "LDAP",
    "LDAPS",
    "MQTT",
    "OAuth2",
    "OpenID",
    "QUIC",
    "SAML",
    "SNMP",
    "SSLv2",
    "SSLv3",
    "STUN",
    "TLSv1.0",
    "TLSv1.1",
    "TLSv1.2",
    "TLSv1.3",
    "WebSocket",
    "gRPC",
    "mTLS",
];

/// Low-level POSIX syscalls and core system daemon/allocator identifiers.
/// Sorted for `binary_search`.
const SYSCALL_IDENTIFIERS: &[&str] = &[
    "cgroup",
    "cgroups",
    "containerd",
    "coredns",
    "ebpf",
    "epoll",
    "etcd",
    "execve",
    "fcntl",
    "fdatasync",
    "fsync",
    "futex",
    "ioctl",
    "iptables",
    "jemalloc",
    "journald",
    "kqueue",
    "kubelet",
    "mimalloc",
    "mmap",
    "munmap",
    "netlink",
    "nftables",
    "pread",
    "ptrace",
    "pwrite",
    "recvmsg",
    "seccomp",
    "sendmsg",
    "sigaction",
    "systemd",
    "tcmalloc",
];

/// Known configuration-key root namespaces (`net.ipv4.tcp_keepalive_time`,
/// `vm.max_map_count`, etc.). Sorted for `binary_search`.
const CONFIG_KEY_ROOTS: &[&str] = &[
    "auth",
    "aws",
    "azure",
    "cache",
    "client",
    "database",
    "db",
    "envoy",
    "fs",
    "gcp",
    "grpc",
    "http",
    "https",
    "k8s",
    "kafka",
    "kernel",
    "kube",
    "log",
    "logging",
    "metrics",
    "mysql",
    "net",
    "nginx",
    "pool",
    "postgres",
    "proxy",
    "queue",
    "raft",
    "redis",
    "retry",
    "runtime",
    "scheduler",
    "server",
    "spring",
    "ssl",
    "storage",
    "sync",
    "timeout",
    "tls",
    "tokio",
    "upstream",
    "vm",
    "wal",
    "worker",
];

/// Common domain TLDs and file extensions rejected from `ConfigKey` /
/// `FunctionSymbol`. Sorted for `binary_search`.
const DOMAIN_AND_FILE_EXTS: &[&str] = &[
    "arpa", "c", "cc", "cfg", "com", "conf", "cpp", "css", "csv", "dev", "edu", "env", "exe", "go",
    "gov", "gz", "h", "hpp", "htm", "html", "ini", "internal", "io", "java", "jpg", "js", "json",
    "jsx", "lan", "local", "lock", "log", "md", "mdx", "mjs", "net", "org", "pdf", "png", "py",
    "rb", "rs", "sh", "sql", "svg", "tar", "toml", "ts", "tsx", "txt", "wasm", "xml", "yaml",
    "yml", "zip",
];

/// Common English hyphenated prefixes rejected as kebab-case identifiers.
/// Sorted for `binary_search`.
const ENGLISH_HYPHEN_PREFIXES: &[&str] = &[
    "all", "anti", "auto", "back", "bi", "bio", "bottom", "built", "by", "case", "co", "cold",
    "cross", "de", "double", "down", "drop", "dry", "eco", "end", "ex", "extra", "fast", "first",
    "follow", "full", "geo", "half", "hard", "high", "hot", "hyper", "in", "inter", "intra", "iso",
    "last", "left", "line", "long", "low", "macro", "meta", "micro", "mid", "mini", "multi", "no",
    "non", "off", "on", "one", "open", "opt", "out", "over", "pan", "per", "post", "pre", "pro",
    "proto", "pseudo", "re", "read", "real", "right", "roll", "self", "semi", "set", "short",
    "side", "single", "slow", "so", "soft", "stand", "step", "sub", "super", "three", "time",
    "top", "tri", "turn", "two", "ultra", "un", "under", "up", "user", "walk", "warm", "well",
    "word", "write", "zero",
];

/// Additional common English hyphenated words rejected as kebab-case
/// identifiers. Sorted for `binary_search`.
const ENGLISH_HYPHEN_WORDS: &[&str] = &[
    "check-in",
    "clean-up",
    "default-tech",
    "e-mail",
    "fail-safe",
    "fine-tuned",
    "hand-built",
    "look-up",
    "ok-ish",
    "round-trip",
    "run-time",
    "sign-in",
    "sign-up",
    "start-up",
    "t-shirt",
    "trade-off",
    "work-around",
];

/// Tier-1 curated multi-word technical collocations and OS/DB/proxy error
/// phrases (lowercase tokens, longest-first where prefixes overlap).
const CURATED_PHRASES: &[&[&str]] = &[
    &["temporary", "failure", "in", "name", "resolution"],
    &["no", "space", "left", "on", "device"],
    &["name", "or", "service", "not", "known"],
    &["upstream", "prematurely", "closed", "connection"],
    &["connection", "reset", "by", "peer"],
    &["address", "already", "in", "use"],
    &["too", "many", "open", "files"],
    &["read-only", "file", "system"],
    &["cannot", "allocate", "memory"],
    &["connection", "pool", "exhausted"],
    &["tls", "handshake", "timeout"],
    &["context", "deadline", "exceeded"],
    &["certificate", "verify", "failed"],
    &["rate", "limit", "exceeded"],
    &["disk", "quota", "exceeded"],
    &["stale", "file", "handle"],
    &["out", "of", "memory"],
    &["connection", "timed", "out"],
    &["upstream", "timed", "out"],
    &["use", "after", "free"],
    &["write-ahead", "log"],
    &["connection", "refused"],
    &["connection", "pool"],
    &["broken", "pipe"],
    &["permission", "denied"],
    &["segmentation", "fault"],
    &["bus", "error"],
    &["bad", "gateway"],
    &["gateway", "timeout"],
    &["service", "unavailable"],
    &["deadlock", "detected"],
    &["handshake", "failure"],
    &["context", "canceled"],
    &["circuit", "breaker"],
    &["wal", "segment"],
    &["split", "brain"],
    &["cache", "stampede"],
    &["lock", "contention"],
    &["thread", "pool"],
    &["memory", "leak"],
    &["stack", "overflow"],
    &["heap", "corruption"],
    &["buffer", "overflow"],
    &["data", "race"],
    &["race", "condition"],
    &["replication", "lag"],
];

/// Domain modifier tokens allowed as the first word of a Tier-2 structural
/// technical bigram. Sorted for `binary_search`.
const DOMAIN_MODIFIERS: &[&str] = &[
    "bgp",
    "cache",
    "cgroup",
    "connection",
    "cpu",
    "deadlock",
    "disk",
    "dns",
    "epoll",
    "gc",
    "grpc",
    "heap",
    "http",
    "index",
    "inode",
    "ipc",
    "jvm",
    "jwt",
    "lock",
    "lru",
    "lsm",
    "memory",
    "mutex",
    "mvcc",
    "oom",
    "packet",
    "page",
    "raft",
    "replica",
    "replication",
    "ring",
    "rpc",
    "semaphore",
    "shard",
    "socket",
    "sql",
    "ssl",
    "sst",
    "stack",
    "tcp",
    "thread",
    "tls",
    "transaction",
    "udp",
    "upstream",
    "wal",
];

/// Domain head nouns allowed as the second word of a Tier-2 structural
/// technical bigram. Sorted for `binary_search`.
const DOMAIN_HEADS: &[&str] = &[
    "allocator",
    "backpressure",
    "broker",
    "buffer",
    "checkpoint",
    "compaction",
    "contention",
    "corruption",
    "deadlock",
    "descriptor",
    "eviction",
    "failover",
    "flush",
    "handshake",
    "heartbeat",
    "ingress",
    "leak",
    "lease",
    "mutex",
    "overflow",
    "partition",
    "pool",
    "queue",
    "quorum",
    "rebalance",
    "rollback",
    "scheduler",
    "segment",
    "semaphore",
    "shard",
    "sidecar",
    "snapshot",
    "socket",
    "starvation",
    "table",
    "throttling",
    "timeout",
    "watchdog",
];

/// Words never allowed inside a Tier-2 structural technical phrase.
/// Sorted for `binary_search`.
const PHRASE_STOPWORDS: &[&str] = &[
    "a",
    "an",
    "and",
    "are",
    "at",
    "by",
    "call",
    "character",
    "characters",
    "during",
    "english",
    "error",
    "example",
    "failed",
    "figure",
    "file",
    "for",
    "from",
    "guide",
    "in",
    "is",
    "last",
    "line",
    "most",
    "normal",
    "of",
    "offset",
    "offsets",
    "on",
    "or",
    "pipeline",
    "recent",
    "sample",
    "section",
    "spec",
    "specifications",
    "the",
    "to",
    "was",
    "were",
    "with",
    "word",
    "words",
    "worker",
];

/// Two-character `[A-Z][0-9]` codes accepted as acronyms. Other letter-digit
/// pairs (`A1`, `B3`, `X1`) are usually diagram or grid labels.
const TWO_CHAR_CODES: &[&str] = &[
    "H2", "L1", "L2", "L3", "M1", "M2", "M3", "M4", "S3", "V4", "V6",
];

/// `PascalCase`: ASCII alphanumeric, starts uppercase, contains a lowercase
/// letter and at least two uppercase letters, and is not a pluralized
/// acronym such as `APIs`.
fn is_pascal_case(text: &str) -> bool {
    let bytes = text.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_uppercase) {
        return false;
    }
    let (mut uppers, mut lowers) = (0usize, 0usize);
    for &b in bytes {
        if b.is_ascii_uppercase() {
            uppers += 1;
        } else if b.is_ascii_lowercase() {
            lowers += 1;
        } else if !b.is_ascii_digit() {
            return false;
        }
    }
    let plural_acronym = lowers == 1 && text.ends_with('s');
    uppers >= 2 && lowers >= 1 && !plural_acronym
}

/// Uppercase words that are never acronyms, compared ASCII-lowercased:
/// header, report and log-level words that PDFs and logs often print in
/// capitals, and Roman numerals. Applied on top of the profile's
/// `[stopwords] acronyms`. Sorted for `binary_search`.
pub const ACRONYM_STOPWORDS: &[&str] = &[
    "abstract",
    "attempt",
    "debug",
    "error",
    "false",
    "fatal",
    "figure",
    "filter",
    "ii",
    "iii",
    "index",
    "info",
    "iv",
    "none",
    "note",
    "null",
    "possible",
    "references",
    "report",
    "section",
    "smart",
    "status",
    "table",
    "total",
    "trace",
    "true",
    "van",
    "vi",
    "vii",
    "viii",
    "warn",
    "warning",
];

/// The only 2-segment dotted forms accepted as acronyms. Other pairs, such
/// as the author initials `J.R` and `D.A` in PDF bibliographies, are not.
pub const DOTTED_PAIRS: &[&str] = &["A.I", "I.O", "U.S"];

/// Whether the ASCII-lowercased `text` is in [`ACRONYM_STOPWORDS`].
fn is_stop_acronym(text: &str) -> bool {
    text.len() <= 10
        && ACRONYM_STOPWORDS
            .binary_search(&text.to_ascii_lowercase().as_str())
            .is_ok()
}

/// Matcher 6: uppercase ASCII letters and digits with at least one letter,
/// length within the profile's acronym limits, and neither a profile
/// acronym stopword nor in [`ACRONYM_STOPWORDS`]. Two-character letter+digit
/// codes must be in [`TWO_CHAR_CODES`].
fn is_acronym(text: &str, profile: &Profile) -> bool {
    let bytes = text.as_bytes();
    let limits = &profile.limits;
    if bytes.len() == 2
        && bytes[0].is_ascii_uppercase()
        && bytes[1].is_ascii_digit()
        && !TWO_CHAR_CODES.contains(&text)
    {
        return false;
    }
    (limits.min_acronym_len..=limits.max_acronym_len).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        && bytes.iter().any(u8::is_ascii_uppercase)
        && !profile.stopwords.acronyms.contains(text)
        && !is_stop_acronym(text)
}

/// Matcher 6, dotted form: `R.A.M`, `C.P.U`, `I.E.E.E` (3+ single uppercase
/// letters joined by `.`) or a [`DOTTED_PAIRS`] entry.
#[must_use]
pub fn is_dotted_acronym(text: &str, profile: &Profile) -> bool {
    let stripped = text.strip_suffix('.').unwrap_or(text);
    if !stripped.contains('.') {
        return false;
    }
    let pair = DOTTED_PAIRS.contains(&stripped);
    let mut letters = 0usize;
    for segment in stripped.split('.') {
        match segment.as_bytes() {
            [b] if b.is_ascii_uppercase() => letters += 1,
            _ => return false,
        }
    }
    if !(pair || letters >= 3) {
        return false;
    }
    let joined: String = stripped.chars().filter(|&c| c != '.').collect();
    let limits = &profile.limits;
    (limits.min_acronym_len..=limits.max_acronym_len).contains(&letters)
        && !is_stop_acronym(&joined)
        && (pair || !profile.stopwords.acronyms.contains(&joined))
}

/// The normalized (grouping and metadata) form of a token classified as
/// `kind`: ASCII-lowercased, with deterministic canonical folding for:
/// * dotted acronyms (`R.A.M` -> `ram`),
/// * space-separated standard IDs (`RFC 9110` -> `rfc-9110`),
/// * exit-code variants (`exitCode=137`, `exit_code=137`, `exit code 137` ->
///   `exit code 137`),
/// * SQLSTATE variants (`SQLSTATE[23505]`, `SQLSTATE=23505`, `SQLSTATE 23505`
///   -> `sqlstate 23505`).
#[must_use]
pub fn normalize_term(text: &str, kind: TermKind) -> String {
    match kind {
        TermKind::Acronym if text.contains('.') => text
            .chars()
            .filter(|&c| c != '.')
            .map(|c| c.to_ascii_lowercase())
            .collect(),
        TermKind::StandardId if text.contains(' ') => text.to_ascii_lowercase().replace(' ', "-"),
        TermKind::ErrorCode => normalize_error_code(text),
        _ => text.to_ascii_lowercase(),
    }
}

/// Canonicalizes separator variants of exit codes and SQLSTATE codes while
/// preserving exact ASCII-lowercase for ordinary error codes.
fn normalize_error_code(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("sqlstate") {
        let code = rest
            .trim_start_matches([' ', '=', ':', '['])
            .trim_end_matches(']');
        if !code.is_empty() {
            return format!("sqlstate {code}");
        }
    }
    for prefix in [
        "exitcode=",
        "exit_code=",
        "exitcode:",
        "exit_code:",
        "exitcode ",
    ] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            let num = rest.trim();
            if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
                return format!("exit code {num}");
            }
        }
    }
    for prefix in ["exitstatus=", "exit_status=", "exitstatus:", "exit_status:"] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            let num = rest.trim();
            if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
                return format!("exit status {num}");
            }
        }
    }
    lower
}

#[cfg(test)]
mod tests {
    use super::*;
    use TermKind::{
        Acronym, CliFlag, ConfigKey, CveId, ErrorCode, FunctionSymbol, Identifier, InfraState,
        Protocol, StandardId, TechnicalPhrase,
    };

    fn setup() -> (Matchers, Profile) {
        match (Matchers::new(), Profile::default_tech()) {
            (Ok(m), Ok(p)) => (m, p),
            (m, p) => panic!("setup failed: {:?} {:?}", m.err(), p.err()),
        }
    }

    fn check(cases: &[(&str, Option<TermKind>)]) {
        let (m, p) = setup();
        for &(text, expected) in cases {
            assert_eq!(m.classify(text, &p), expected, "classify({text:?})");
        }
    }

    #[test]
    fn cve_and_advisory_ids() {
        check(&[
            ("CVE-2026-18421", Some(CveId)),
            ("CVE-2024-3094", Some(CveId)),
            ("CVE-2021-4428", Some(CveId)),
            ("CWE-79", Some(CveId)),
            ("GHSA-jfh8-c2jp-5v3q", Some(CveId)),
            ("GHSA-7r3h-m5j6-3q42", Some(CveId)),
            ("RUSTSEC-2024-0384", Some(CveId)),
            ("OSV-2023-1234", Some(CveId)),
            ("CVE-26-1", None),
            ("CVE-2026-123", None),
            ("cve-2026-18421", None),
            ("CWE-79a", None),
        ]);
    }

    #[test]
    fn standard_ids() {
        check(&[
            ("EIP-1559", Some(StandardId)),
            ("EIP-8037", Some(StandardId)),
            ("ERC-20", Some(StandardId)),
            ("ERC-721", Some(StandardId)),
            ("RFC-9110", Some(StandardId)),
            ("RFC-", None),
            ("RFC-123456", None),
        ]);
    }

    #[test]
    fn eip_1559_is_not_cve_id_and_cve_2024_3094_is_cve_id() {
        let (m, p) = setup();
        assert_ne!(m.classify("EIP-1559", &p), Some(CveId));
        assert_eq!(m.classify("EIP-1559", &p), Some(StandardId));
        assert_eq!(m.classify("ERC-20", &p), Some(StandardId));
        assert_eq!(m.classify("RFC-9110", &p), Some(StandardId));
        assert_eq!(m.classify("CVE-2024-3094", &p), Some(CveId));
    }

    #[test]
    fn error_codes() {
        check(&[
            ("E0382", Some(ErrorCode)),
            ("ERR_CONNECTION_RESET", Some(ErrorCode)),
            ("ERR_RETRY_EXHAUSTED", Some(ErrorCode)),
            ("E_ACCESSDENIED", Some(ErrorCode)),
            ("ERROR_DISK_FULL", Some(ErrorCode)),
            ("FATAL_BOOTSTRAP", Some(ErrorCode)),
            ("ECONNREFUSED", Some(ErrorCode)),
            ("EADDRINUSE", Some(ErrorCode)),
            ("EPIPE", Some(ErrorCode)),
            ("SIGKILL", Some(ErrorCode)),
            ("SIGTERM", Some(ErrorCode)),
            ("SIGSEGV", Some(ErrorCode)),
            ("HTTP_429", Some(ErrorCode)),
            ("HTTP_503", Some(ErrorCode)),
            ("ORA-00942", Some(ErrorCode)),
            ("PG::UniqueViolation", Some(ErrorCode)),
            ("42P01", Some(ErrorCode)),
            ("40P01", Some(ErrorCode)),
            ("HY000", Some(ErrorCode)),
            ("AccessDeniedException", Some(ErrorCode)),
            ("ThrottlingException", Some(ErrorCode)),
            ("ResourceExhausted", Some(ErrorCode)),
            ("StorageFull", Some(ErrorCode)),
            ("DEADLINE_EXCEEDED", Some(ErrorCode)),
            ("UNAVAILABLE", Some(ErrorCode)),
            ("PERMISSION_DENIED", Some(ErrorCode)),
            // Not error codes, still caught by lower-precedence matchers.
            ("E038", Some(Acronym)),
            ("EIO", Some(Acronym)),
            ("HTTP_200", Some(Identifier)),
        ]);
    }

    #[test]
    fn infra_states_and_protocols() {
        check(&[
            ("CrashLoopBackOff", Some(InfraState)),
            ("ImagePullBackOff", Some(InfraState)),
            ("OOMKilled", Some(InfraState)),
            ("CreateContainerConfigError", Some(InfraState)),
            ("NodeNotReady", Some(InfraState)),
            ("Evicted", Some(InfraState)),
            ("Pending", Some(InfraState)),
            ("FailedScheduling", Some(InfraState)),
            ("TLSv1.3", Some(Protocol)),
            ("mTLS", Some(Protocol)),
            ("QUIC", Some(Protocol)),
            ("gRPC", Some(Protocol)),
            ("BGP", Some(Protocol)),
            ("DNSSEC", Some(Protocol)),
        ]);
    }

    #[test]
    fn function_symbols_and_config_keys() {
        check(&[
            ("parseFlow()", Some(FunctionSymbol)),
            ("retryWithBackoff()", Some(FunctionSymbol)),
            ("snake_fn()", Some(FunctionSymbol)),
            ("pkg.method()", Some(FunctionSymbol)),
            ("scratee_core::extract()", Some(FunctionSymbol)),
            ("std::mem::drop", Some(FunctionSymbol)),
            ("tokio::sync::RwLock", Some(FunctionSymbol)),
            ("psycopg2.errors.UniqueViolation", Some(FunctionSymbol)),
            ("drop()", Some(FunctionSymbol)),
            ("net.ipv4.tcp_keepalive_time", Some(ConfigKey)),
            ("vm.max_map_count", Some(ConfigKey)),
            ("http.client.timeout", Some(ConfigKey)),
            // Dotted paths that are not qualified types or config keys.
            ("pkg.method", None),
            ("rfc9110.html", None),
            ("api.example.com", None),
            ("ip-10-0-4-192.ec2.internal", None),
            ("café()", None),
        ]);
    }

    #[test]
    fn identifiers() {
        check(&[
            ("state_root", Some(Identifier)),
            ("max_retry_count", Some(Identifier)),
            ("sync_ledger_state", Some(Identifier)),
            ("maxRetryCount", Some(Identifier)),
            ("PutObject", Some(Identifier)),
            ("SlowDown", Some(Identifier)),
            ("HTTPServer", Some(Identifier)),
            ("MAX_RETRIES", Some(Identifier)),
            ("RUST_BACKTRACE", Some(Identifier)),
            ("DATABASE_URL", Some(Identifier)),
            ("scratee-core", Some(Identifier)),
            ("ledger-sync", Some(Identifier)),
            ("payment-worker", Some(Identifier)),
            ("fsync", Some(Identifier)),
            ("a_b", Some(Identifier)),
            ("aB", None),
            ("snake_", None),
            ("_private", None),
            ("Mixed_Case", None),
            ("non-empty", None),
            ("well-known", None),
            ("Multi-byte", None),
        ]);
    }

    #[test]
    fn sentence_start_words_are_not_identifiers() {
        check(&[
            ("However", None),
            ("Because", None),
            ("Therefore", None),
            ("Note", None),
            ("When", None),
            ("If", None),
            ("Linux", None),
            ("English", None),
            ("plain", None),
        ]);
    }

    #[test]
    fn pluralized_acronyms_are_not_pascal_case() {
        check(&[
            ("APIs", None),
            ("URLs", None),
            ("IDs", None),
            ("OAuth", Some(Identifier)),
        ]);
    }

    #[test]
    fn acronyms() {
        check(&[
            ("RAG", Some(Acronym)),
            ("BM25", Some(Acronym)),
            ("TLS", Some(Acronym)),
            ("SIMD", Some(Acronym)),
            ("L2", Some(Acronym)),
            ("S3", Some(Acronym)),
            ("API", Some(Acronym)),
            ("2FA", Some(Acronym)),
            ("ABCDEF", Some(Acronym)),
            ("ABCDEFG", None),
            ("X", None),
            ("2026", None),
            ("Rag", None),
        ]);
    }

    #[test]
    fn contextual_scanner_extracts_flags_protocols_codes_and_phrases() {
        let (m, p) = setup();
        let input = "cargo build --release --locked -Xmx4g @org/pkg RFC 9110 PKCS#11 HTTP/2.0 HTTP/3 \
                     SQLSTATE 23505 HTTP 502 status=503 exit code 137 exitCode=137 exit status 1 \
                     error 0x80070005 connection pool upstream timed out WAL segment No space left on device";
        let tokens = crate::tokenize(input);
        let occs = m.scan(input, &tokens, &p, &FilterConfig::default());
        let got: Vec<(&str, TermKind)> = occs.iter().map(|o| (o.token.text, o.kind)).collect();
        for expected in [
            ("--release", CliFlag),
            ("--locked", CliFlag),
            ("-Xmx4g", CliFlag),
            ("@org/pkg", ConfigKey),
            ("RFC 9110", StandardId),
            ("PKCS#11", StandardId),
            ("HTTP/2.0", Protocol),
            ("HTTP/3", Protocol),
            ("SQLSTATE 23505", ErrorCode),
            ("HTTP 502", ErrorCode),
            ("status=503", ErrorCode),
            ("exit code 137", ErrorCode),
            ("exitCode=137", ErrorCode),
            ("exit status 1", ErrorCode),
            ("0x80070005", ErrorCode),
            ("connection pool", TechnicalPhrase),
            ("upstream timed out", TechnicalPhrase),
            ("WAL segment", TechnicalPhrase),
            ("No space left on device", TechnicalPhrase),
        ] {
            assert!(got.contains(&expected), "{expected:?} missing in {got:?}");
        }
        // Every span slices back cleanly to the exact input text.
        for o in &occs {
            assert_eq!(o.token.span.slice(input), Some(o.token.text));
        }
    }

    #[test]
    fn sorted_tables_are_strictly_sorted_and_unique() {
        let tables: &[(&str, &[&str])] = &[
            ("POSIX_ERRNOS", POSIX_ERRNOS),
            ("POSIX_SIGNALS", POSIX_SIGNALS),
            ("SQLSTATE_STANDALONE", SQLSTATE_STANDALONE),
            ("GRPC_STATUS_CODES", GRPC_STATUS_CODES),
            ("CLOUD_ERROR_CODES", CLOUD_ERROR_CODES),
            ("INFRA_STATES", INFRA_STATES),
            ("PROTOCOLS", PROTOCOLS),
            ("SYSCALL_IDENTIFIERS", SYSCALL_IDENTIFIERS),
            ("CONFIG_KEY_ROOTS", CONFIG_KEY_ROOTS),
            ("DOMAIN_AND_FILE_EXTS", DOMAIN_AND_FILE_EXTS),
            ("ENGLISH_HYPHEN_PREFIXES", ENGLISH_HYPHEN_PREFIXES),
            ("ENGLISH_HYPHEN_WORDS", ENGLISH_HYPHEN_WORDS),
            ("DOMAIN_MODIFIERS", DOMAIN_MODIFIERS),
            ("DOMAIN_HEADS", DOMAIN_HEADS),
            ("PHRASE_STOPWORDS", PHRASE_STOPWORDS),
            ("TWO_CHAR_CODES", TWO_CHAR_CODES),
            ("ACRONYM_STOPWORDS", ACRONYM_STOPWORDS),
        ];
        for &(name, table) in tables {
            assert!(
                table.windows(2).all(|w| w[0] < w[1]),
                "{name} is not strictly sorted"
            );
        }
        assert!(!POSIX_ERRNOS.contains(&"EIO"));
        assert!(
            ACRONYM_STOPWORDS
                .iter()
                .all(|w| w.bytes().all(|b| b.is_ascii_lowercase()))
        );
    }

    #[test]
    fn logs_profile_error_code_rules() {
        let (m, _) = setup();
        let p = match Profile::logs() {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        };
        for (text, expected) in [
            ("SIGKILL", Some(ErrorCode)),
            ("SIGSEGV", Some(ErrorCode)),
            ("OOMKilled", Some(ErrorCode)),
            ("CrashLoopBackOff", Some(ErrorCode)),
            ("TS2322", Some(ErrorCode)),
            ("NullPointerException", Some(ErrorCode)),
            ("TypeError", Some(ErrorCode)),
            ("ECONNREFUSED", Some(ErrorCode)),
            ("ERR_CONNECTION_RESET", Some(ErrorCode)),
            ("E0382", Some(ErrorCode)),
            ("CVE-2026-18421", Some(CveId)),
            ("CWE-79", Some(CveId)),
            ("TypeError()", Some(FunctionSymbol)),
            ("INFO", None),
            ("WARN", None),
            ("UTC", None),
            ("GET", None),
            ("STDOUT", None),
            ("node_modules", None),
            ("RAG", Some(Acronym)),
        ] {
            assert_eq!(m.classify(text, &p), expected, "classify({text:?})");
        }
        // Profile-only rules (`TS2322`, `TypeError`) do not alter `default-tech`,
        // while universal POSIX signals (`SIGKILL`) are built-in.
        check(&[
            ("TS2322", Some(Acronym)),
            ("TypeError", Some(Identifier)),
            ("SIGKILL", Some(ErrorCode)),
        ]);
    }

    #[test]
    fn profile_stopwords_and_limits_are_respected() {
        check(&[
            ("THE", None),
            ("NOT", None),
            ("TODO", None),
            ("FAQ", None),
            ("TRUE", None),
        ]);
        let (m, mut p) = setup();
        p.stopwords.identifiers.insert("put_object".to_owned());
        assert_eq!(m.classify("put_object", &p), None);
        assert_eq!(m.classify("PUT_OBJECT", &p), None);
        p.limits.min_identifier_len = 10;
        assert_eq!(m.classify("state_root", &p), Some(Identifier));
        assert_eq!(m.classify("a_b", &p), None);
        p.limits.max_acronym_len = 3;
        assert_eq!(m.classify("SIMD", &p), None);
        assert_eq!(m.classify("TLS", &p), Some(Acronym));
    }

    #[test]
    fn dotted_acronyms() {
        check(&[
            ("R.A.M", Some(Acronym)),
            ("R.A.M.", Some(Acronym)),
            ("C.P.U.", Some(Acronym)),
            ("I.E.E.E.", Some(Acronym)),
            ("I.E.E.E", Some(Acronym)),
            ("A.I", Some(Acronym)),
            ("I.O", Some(Acronym)),
            ("U.S.", Some(Acronym)),
            ("J.R", None),
            ("J.R.", None),
            ("D.A.", None),
            ("e.g", None),
            ("i.e.", None),
            ("a.b.c", None),
            ("A.b.C", None),
            ("v1.0.2", None),
            ("V.1.2", None),
            ("System.IO", None),
            ("AB.CD.EF", None),
        ]);
    }
}
