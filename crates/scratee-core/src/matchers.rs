//! Stage 2: the six precedence-ordered matchers (`spec.md` §4, ADR-003).
//!
//! Each token is tested against the matchers in this order and classified by
//! the **first** that accepts it, so every token gets at most one kind:
//!
//! 1. [`TermKind::CveId`]: `CVE-YYYY-NNNN+`, `CWE-N`, `GHSA-xxxx-xxxx-xxxx`
//! 2. [`TermKind::StandardId`]: `EIP-N`, `ERC-N`, `RFC-N`
//! 3. [`TermKind::ErrorCode`]: `E0382`, `ERR_[A-Z0-9_]+`, curated POSIX
//!    `errno` names (`ECONNREFUSED`, `EPIPE`), `HTTP_4xx` / `HTTP_5xx`, plus
//!    the profile's `[error_codes]` rules (`SIGKILL`, `TS2322`, `TypeError`
//!    in the `logs` profile)
//! 4. [`TermKind::FunctionSymbol`]: `fooBar()`, `snake_fn()`, `pkg.method()`,
//!    `mod::func`, `scratee_core::extract()`
//! 5. [`TermKind::Identifier`]: `snake_case`, `camelCase`, `PascalCase`,
//!    `SCREAMING_SNAKE_CASE`
//! 6. [`TermKind::Acronym`]: 2–6 uppercase alphanumerics, e.g. `RAG`, `BM25`,
//!    or a dotted acronym such as `R.A.M` or `I.E.E.E` (see below)
//!
//! All patterns are ASCII-only (`[0-9]`, never Unicode `\d`).
//!
//! # Acronym filtering
//!
//! Besides the profile's `[stopwords] acronyms`, every all-caps token is
//! checked (ASCII-lowercased) against [`ACRONYM_STOPWORDS`]: shouted header
//! and log words (`FILTER`, `SMART`, `REPORT`, `STATUS`, …) and Roman
//! numerals (`II`, `III`, `IV`, …), which are never technical terms.
//!
//! # Dotted acronyms
//!
//! The tokenizer keeps `R.A.M.` together as the token `R.A.M` (a trailing
//! `.` is never part of a token, so a sentence-ending period stays outside
//! the span). Such a token is an acronym when it has **3 or more**
//! `.`-separated segments that are each a single ASCII uppercase letter, or
//! when it is one of the 2-letter forms in [`DOTTED_PAIRS`] (`A.I`, `I.O`,
//! `U.S`). Two-letter initials such as `J.R` or `D.A` (PDF author names),
//! lowercase forms (`e.g`, `i.e`, `a.b.c`), and mixed or digit forms
//! (`v1.0.2`, `System.IO`) are rejected. [`normalize_term`] drops the dots,
//! so `R.A.M` and `RAM` merge into one term (`ram`) while every span still
//! covers the exact source text.
//!
//! # Prose filtering
//!
//! A `PascalCase` identifier must contain at least two uppercase letters, so
//! ordinary capitalized words such as `However`, `Because` or `Therefore`
//! (sentence starts, proper nouns) are never identifiers, while `PutObject`,
//! `SlowDown` and `HTTPServer` are. Pluralized acronyms such as `APIs` or
//! `URLs` are also rejected as `PascalCase`.

use regex::Regex;

use crate::error::Result;
use crate::profile::Profile;
use crate::types::TermKind;

/// ASCII identifier segment used by the symbol patterns.
const IDENT: &str = "[A-Za-z_][A-Za-z0-9_]*";

/// Compiled matcher patterns. Build once with [`Matchers::new`] and reuse.
#[derive(Debug, Clone)]
pub struct Matchers {
    cve_id: Regex,
    standard_id: Regex,
    error_code: Regex,
    call_symbol: Regex,
    path_symbol: Regex,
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
                r"^(?:CVE-[0-9]{4}-[0-9]{4,}|CWE-[0-9]{1,5}|GHSA(?:-[0-9a-z]{4}){3})$",
            )?,
            standard_id: Regex::new(r"^(?:EIP|ERC|RFC)-[0-9]{1,5}$")?,
            error_code: Regex::new(r"^(?:E[0-9]{4}|ERR_[A-Z0-9_]+|HTTP_[45][0-9]{2})$")?,
            call_symbol: Regex::new(&format!(r"^{IDENT}(?:(?:::|\.){IDENT})*\(\)$"))?,
            path_symbol: Regex::new(&format!(r"^{IDENT}(?:::{IDENT})+$"))?,
            snake_case: Regex::new(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$")?,
            screaming_snake_case: Regex::new(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")?,
            camel_case: Regex::new(r"^[a-z][a-z0-9]*(?:[A-Z][a-z0-9]*)+$")?,
        })
    }

    /// Classifies a token by the highest-precedence matcher that accepts it,
    /// or `None` if it is not a technical term.
    #[must_use]
    pub fn classify(&self, text: &str, profile: &Profile) -> Option<TermKind> {
        if self.is_cve_id(text) {
            Some(TermKind::CveId)
        } else if self.is_standard_id(text) {
            Some(TermKind::StandardId)
        } else if self.is_error_code(text) || profile.error_codes.matches(text) {
            Some(TermKind::ErrorCode)
        } else if self.is_function_symbol(text) {
            Some(TermKind::FunctionSymbol)
        } else if self.is_identifier(text, profile) {
            Some(TermKind::Identifier)
        } else if is_acronym(text, profile) || is_dotted_acronym(text, profile) {
            Some(TermKind::Acronym)
        } else {
            None
        }
    }

    /// Matcher 1: security vulnerability and advisory identifiers (`CVE-*`, `CWE-*`, `GHSA-*`).
    #[must_use]
    pub fn is_cve_id(&self, text: &str) -> bool {
        let bytes = text.as_bytes();
        bytes.first().is_some_and(|b| matches!(b, b'C' | b'G'))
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

    /// Matcher 3: compiler/system/service error codes: a curated POSIX errno
    /// name, or one of the `E0382` / `ERR_*` / `HTTP_4xx|5xx` patterns.
    #[must_use]
    pub fn is_error_code(&self, text: &str) -> bool {
        text.as_bytes()
            .first()
            .is_some_and(|b| matches!(b, b'E' | b'H'))
            && (POSIX_ERRNOS.binary_search(&text).is_ok() || self.error_code.is_match(text))
    }

    /// Matcher 4: explicit calls (`name()`) and `::` paths.
    #[must_use]
    pub fn is_function_symbol(&self, text: &str) -> bool {
        self.is_call_symbol(text) || (text.contains("::") && self.path_symbol.is_match(text))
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
    /// at least `min_identifier_len` chars and not an identifier stopword.
    #[must_use]
    pub fn is_identifier(&self, text: &str, profile: &Profile) -> bool {
        let has_underscore = text.as_bytes().contains(&b'_');
        let shaped = (has_underscore
            && (self.snake_case.is_match(text) || self.screaming_snake_case.is_match(text)))
            || self.is_camel_case(text)
            || is_pascal_case(text);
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
/// letters joined by `.`) or a [`DOTTED_PAIRS`] entry. At most one trailing
/// `.` is ignored. The letters, joined, must fit the profile's acronym
/// length limits and must not be a stopword; [`DOTTED_PAIRS`] entries skip
/// the profile stopwords, since `U.S` is not the English word `US`.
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
/// `kind`: ASCII-lowercased, and for acronyms without dots, so the dotted
/// `R.A.M` and plain `RAM` both normalize to `ram`.
#[must_use]
pub fn normalize_term(text: &str, kind: TermKind) -> String {
    if kind == TermKind::Acronym && text.contains('.') {
        text.chars()
            .filter(|&c| c != '.')
            .map(|c| c.to_ascii_lowercase())
            .collect()
    } else {
        text.to_ascii_lowercase()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use TermKind::{Acronym, CveId, ErrorCode, FunctionSymbol, Identifier, StandardId};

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
    fn cve_ids() {
        check(&[
            ("CVE-2026-18421", Some(CveId)),
            ("CVE-2024-3094", Some(CveId)),
            ("CVE-2021-4428", Some(CveId)),
            ("CWE-79", Some(CveId)),
            ("GHSA-jfh8-c2jp-5v3q", Some(CveId)),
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
            ("ECONNREFUSED", Some(ErrorCode)),
            ("EADDRINUSE", Some(ErrorCode)),
            ("HTTP_429", Some(ErrorCode)),
            ("HTTP_503", Some(ErrorCode)),
            // Not error codes, but still caught by lower-precedence matchers.
            ("E038", Some(Acronym)),
            ("EPIPE", Some(ErrorCode)),
            ("EIO", Some(Acronym)),
            ("HTTP_200", Some(Identifier)),
        ]);
    }

    #[test]
    fn function_symbols() {
        check(&[
            ("parseFlow()", Some(FunctionSymbol)),
            ("retryWithBackoff()", Some(FunctionSymbol)),
            ("snake_fn()", Some(FunctionSymbol)),
            ("pkg.method()", Some(FunctionSymbol)),
            ("scratee_core::extract()", Some(FunctionSymbol)),
            ("std::mem::drop", Some(FunctionSymbol)),
            ("drop()", Some(FunctionSymbol)),
            // Dotted paths need an explicit call to count.
            ("pkg.method", None),
            ("rfc9110.html", None),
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
            ("a_b", Some(Identifier)),
            ("aB", None),
            ("snake_", None),
            ("_private", None),
            ("Mixed_Case", None),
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
    fn profile_stopwords_are_respected() {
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
    }

    #[test]
    fn profile_limits_are_respected() {
        let (m, mut p) = setup();
        p.limits.min_identifier_len = 10;
        assert_eq!(m.classify("state_root", &p), Some(Identifier));
        assert_eq!(m.classify("a_b", &p), None);
        p.limits.max_acronym_len = 3;
        assert_eq!(m.classify("SIMD", &p), None);
        assert_eq!(m.classify("TLS", &p), Some(Acronym));
    }

    #[test]
    fn precedence_resolves_overlaps() {
        check(&[
            // SCREAMING_SNAKE shape, but ErrorCode wins.
            ("ERR_CONNECTION_RESET", Some(ErrorCode)),
            // Acronym shape, but ErrorCode wins.
            ("E0382", Some(ErrorCode)),
            ("ECONNREFUSED", Some(ErrorCode)),
            // snake_case inside a call is a FunctionSymbol.
            ("scratee_core::extract()", Some(FunctionSymbol)),
        ]);
    }

    #[test]
    fn posix_errno_table_is_sorted_and_unique() {
        assert!(POSIX_ERRNOS.windows(2).all(|w| w[0] < w[1]));
        assert!(!POSIX_ERRNOS.contains(&"EIO"));
        assert!(TWO_CHAR_CODES.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn uppercase_e_words_are_not_error_codes() {
        check(&[
            ("EXPRESSION", None),
            ("EXTRACT", None),
            ("ERROR", None),
            ("EXAMPLE", None),
        ]);
        let (m, p) = setup();
        for word in ["ETAPS", "EMAIL", "EVENT"] {
            assert_ne!(m.classify(word, &p), Some(ErrorCode), "{word}");
        }
        check(&[
            ("ECONNREFUSED", Some(ErrorCode)),
            ("EPIPE", Some(ErrorCode)),
            ("ETIMEDOUT", Some(ErrorCode)),
            ("E0382", Some(ErrorCode)),
        ]);
    }

    #[test]
    fn two_char_letter_digit_codes_are_curated() {
        check(&[
            ("A1", None),
            ("B3", None),
            ("X1", None),
            ("Y2", None),
            ("L2", Some(Acronym)),
            ("S3", Some(Acronym)),
            ("H2", Some(Acronym)),
            ("2FA", Some(Acronym)),
            ("UTF8", Some(Acronym)),
        ]);
    }

    #[test]
    fn noisy_mixed_case_and_short_calls_are_rejected() {
        check(&[
            ("sSf", None),
            ("rUsT", None),
            ("f()", None),
            ("await.text()", None),
            ("xCoord", Some(Identifier)),
            ("parseFlow()", Some(FunctionSymbol)),
            ("a_b", Some(Identifier)),
            ("NaN", Some(Identifier)),
            ("DoS", Some(Identifier)),
        ]);
    }

    #[test]
    fn new_default_stopwords() {
        check(&[
            ("README", None),
            ("SAFETY", None),
            ("FAILED", None),
            ("BUG", None),
            ("OK", None),
            ("LLC", None),
            ("macOS", None),
            ("GitHub", None),
            ("JavaScript", None),
            ("rustdoc_include", None),
            ("does_not_compile", None),
            ("API", Some(Acronym)),
            ("HTTP", Some(Acronym)),
            ("HTML", Some(Acronym)),
        ]);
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
        // The default profile is unchanged by the logs rules.
        check(&[
            ("TS2322", Some(Acronym)),
            ("TypeError", Some(Identifier)),
            ("SIGKILL", None),
        ]);
    }

    #[test]
    fn shouted_header_words_and_roman_numerals_are_not_acronyms() {
        check(&[
            ("FILTER", None),
            ("SMART", None),
            ("VAN", None),
            ("REPORT", None),
            ("STATUS", None),
            ("TOTAL", None),
            ("INDEX", None),
            ("TABLE", None),
            ("NULL", None),
            ("NONE", None),
            ("DEBUG", None),
            ("TRACE", None),
            ("II", None),
            ("III", None),
            ("IV", None),
            ("VI", None),
            ("VII", None),
            ("VIII", None),
            // Real acronyms are unaffected.
            ("RAM", Some(Acronym)),
            ("CPU", Some(Acronym)),
            ("SIMD", Some(Acronym)),
            ("FPU", Some(Acronym)),
        ]);
        // The built-in list applies with a custom profile too, and to
        // longer words once a profile allows longer acronyms.
        let (m, mut p) = setup();
        p.stopwords.acronyms.clear();
        p.limits.max_acronym_len = 12;
        for word in [
            "FILTER",
            "POSSIBLE",
            "ATTEMPT",
            "ABSTRACT",
            "REFERENCES",
            "III",
        ] {
            assert_eq!(m.classify(word, &p), None, "{word}");
        }
        assert_eq!(m.classify("KUBERNETES", &p), Some(Acronym));
    }

    #[test]
    fn acronym_stopword_table_is_sorted_lowercase_and_unique() {
        assert!(ACRONYM_STOPWORDS.windows(2).all(|w| w[0] < w[1]));
        assert!(
            ACRONYM_STOPWORDS
                .iter()
                .all(|w| w.bytes().all(|b| b.is_ascii_lowercase()))
        );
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
            // Two-letter author initials are not acronyms.
            ("J.R", None),
            ("J.R.", None),
            ("D.A.", None),
            // Lowercase, mixed and digit forms.
            ("e.g", None),
            ("i.e.", None),
            ("a.b.c", None),
            ("A.b.C", None),
            ("v1.0.2", None),
            ("V.1.2", None),
            ("System.IO", None),
            ("AB.CD.EF", None),
            // Malformed dots.
            ("R..A.M", None),
            ("R.A.M..", None),
            (".R.A.M", None),
            // Dotted Roman numerals and over-long chains.
            ("I.I.I", None),
            ("V.I.I", None),
            ("A.B.C.D.E.F.G", None),
        ]);
        let (_, p) = setup();
        assert!(is_dotted_acronym("U.S", &p), "allowlisted despite `US`");
        assert!(!is_dotted_acronym("RAM", &p));
    }

    #[test]
    fn normalize_term_drops_dots_only_for_acronyms() {
        assert_eq!(normalize_term("R.A.M", Acronym), "ram");
        assert_eq!(normalize_term("RAM", Acronym), "ram");
        assert_eq!(normalize_term("I.E.E.E", Acronym), "ieee");
        assert_eq!(
            normalize_term("pkg.method()", FunctionSymbol),
            "pkg.method()"
        );
        assert_eq!(normalize_term("PutObject", Identifier), "putobject");
    }

    #[test]
    fn non_ascii_and_connector_tokens_are_rejected() {
        check(&[
            ("café", None),
            ("ошибка_код", None),
            ("UTF-8", None),
            ("Multi-byte", None),
            ("e.g", None),
            ("", None),
        ]);
    }
}
