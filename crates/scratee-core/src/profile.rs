//! Stage 4: extraction profiles (`profiles/*.toml`).
//!
//! The built-in profiles are embedded with `include_str!`, so
//! [`Profile::default_tech`] and [`Profile::logs`] need no filesystem access.
//! `scratee-core` never reads files itself: callers that accept a custom profile
//! read the file and pass its contents to [`Profile::from_toml_str`].

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::{Result, ScrateeError};
use crate::types::{TermKind, TokenContext};

/// Source of the embedded default profile.
pub const DEFAULT_TECH_TOML: &str = include_str!("../profiles/default-tech.toml");

/// Source of the embedded `logs` profile, for CI/CD, build and platform logs.
pub const LOGS_TOML: &str = include_str!("../profiles/logs.toml");

/// Name of the embedded default profile.
pub const DEFAULT_TECH: &str = "default-tech";

/// Name of the embedded logs profile.
pub const LOGS: &str = "logs";

/// Names accepted by [`Profile::builtin`], in display order.
pub const BUILTIN_PROFILES: [&str; 2] = [DEFAULT_TECH, LOGS];

/// A validated extraction profile.
///
/// Construct with [`Profile::default_tech`], [`Profile::logs`],
/// [`Profile::builtin`] or [`Profile::from_toml_str`]; all validate the
/// profile and normalize its stopwords.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Profile name, reported in every `ExtractionResult`.
    pub name: String,
    /// Profile version.
    pub version: String,
    /// Length limits for matchers.
    pub limits: Limits,
    /// Base score weight per [`TermKind`].
    pub kind_weights: KindWeights,
    /// Score multiplier per [`TokenContext`].
    pub context_boosts: ContextBoosts,
    /// Score normalization settings.
    pub scoring: Scoring,
    /// Words excluded from matching.
    pub stopwords: Stopwords,
    /// Extra tokens classified as [`TermKind::ErrorCode`]. Optional: empty
    /// when the `[error_codes]` table is absent, as in `default-tech`.
    #[serde(default, skip_serializing_if = "ErrorCodeRules::is_empty")]
    pub error_codes: ErrorCodeRules,
}

/// Profile-defined [`TermKind::ErrorCode`] rules, checked right after the
/// built-in error-code matcher, so they keep its precedence (below `CveId`,
/// above `FunctionSymbol`). Stopwords never apply to them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorCodeRules {
    /// Exact, case-sensitive tokens, e.g. `SIGKILL`, `OOMKilled`.
    #[serde(default)]
    pub exact: BTreeSet<String>,
    /// Uppercase ASCII prefixes followed by exactly 4 or 5 ASCII digits,
    /// e.g. `TS` for `TS2322`.
    #[serde(default)]
    pub digit_prefixes: BTreeSet<String>,
    /// Suffixes of ASCII alphanumeric, uppercase-initial names that are
    /// longer than the suffix, e.g. `Error` for `TypeError`.
    #[serde(default)]
    pub pascal_suffixes: BTreeSet<String>,
}

impl ErrorCodeRules {
    /// Returns `true` when no rule is defined.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.digit_prefixes.is_empty() && self.pascal_suffixes.is_empty()
    }

    /// Returns `true` if `text` matches any rule.
    #[must_use]
    pub fn matches(&self, text: &str) -> bool {
        if self.is_empty() || text.is_empty() {
            return false;
        }
        if self.exact.contains(text) {
            return true;
        }
        let bytes = text.as_bytes();
        if !bytes[0].is_ascii_uppercase() || !bytes.iter().all(u8::is_ascii_alphanumeric) {
            return false;
        }
        let digit_code = self.digit_prefixes.iter().any(|prefix| {
            text.strip_prefix(prefix.as_str()).is_some_and(|digits| {
                (4..=5).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
            })
        });
        digit_code
            || self
                .pascal_suffixes
                .iter()
                .any(|suffix| text.len() > suffix.len() && text.ends_with(suffix.as_str()))
    }

    /// Checks that every rule is well-formed.
    fn validate(&self) -> Result<()> {
        let invalid = |msg: String| Err(ScrateeError::InvalidProfile(msg));
        if let Some(code) = self
            .exact
            .iter()
            .find(|c| c.is_empty() || c.chars().any(char::is_whitespace))
        {
            return invalid(format!(
                "`error_codes.exact` entries must be non-empty and contain no whitespace, got {code:?}"
            ));
        }
        if let Some(prefix) = self
            .digit_prefixes
            .iter()
            .find(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_uppercase()))
        {
            return invalid(format!(
                "`error_codes.digit_prefixes` entries must be uppercase ASCII letters, got {prefix:?}"
            ));
        }
        if let Some(suffix) = self.pascal_suffixes.iter().find(|s| {
            !s.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
                || !s.bytes().all(|b| b.is_ascii_alphanumeric())
        }) {
            return invalid(format!(
                "`error_codes.pascal_suffixes` entries must be ASCII alphanumeric and start uppercase, got {suffix:?}"
            ));
        }
        Ok(())
    }
}

/// Length limits, counted in characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Minimum length of an `Identifier`.
    pub min_identifier_len: usize,
    /// Minimum length of an `Acronym`.
    pub min_acronym_len: usize,
    /// Maximum length of an `Acronym`.
    pub max_acronym_len: usize,
}

const fn default_standard_id_weight() -> f64 {
    0.97
}

const fn default_infra_state_weight() -> f64 {
    0.93
}

const fn default_protocol_weight() -> f64 {
    0.91
}

const fn default_config_key_weight() -> f64 {
    0.85
}

const fn default_cli_flag_weight() -> f64 {
    0.82
}

const fn default_technical_phrase_weight() -> f64 {
    0.78
}

/// Base weight per term kind.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KindWeights {
    /// Weight for `CveId`.
    pub cve_id: f64,
    /// Weight for `StandardId` (`EIP-*`, `ERC-*`, `RFC-*`).
    #[serde(default = "default_standard_id_weight")]
    pub standard_id: f64,
    /// Weight for `ErrorCode`.
    pub error_code: f64,
    /// Weight for `InfraState`.
    #[serde(default = "default_infra_state_weight")]
    pub infra_state: f64,
    /// Weight for `Protocol`.
    #[serde(default = "default_protocol_weight")]
    pub protocol: f64,
    /// Weight for `FunctionSymbol`.
    pub function_symbol: f64,
    /// Weight for `ConfigKey`.
    #[serde(default = "default_config_key_weight")]
    pub config_key: f64,
    /// Weight for `CliFlag`.
    #[serde(default = "default_cli_flag_weight")]
    pub cli_flag: f64,
    /// Weight for `Identifier`.
    pub identifier: f64,
    /// Weight for `Acronym`.
    pub acronym: f64,
    /// Weight for `TechnicalPhrase`.
    #[serde(default = "default_technical_phrase_weight")]
    pub technical_phrase: f64,
}

/// Multiplier per Markdown context.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextBoosts {
    /// Boost for tokens on heading lines.
    pub heading: f64,
    /// Boost for tokens in inline code.
    pub inline_code: f64,
    /// Boost for tokens in fenced code blocks.
    pub code_fence: f64,
    /// Boost for tokens in prose.
    pub body: f64,
}

/// Score normalization settings.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scoring {
    /// Saturation constant `k` in `score = raw / (raw + k)`. Must be `> 0`.
    pub saturation_k: f64,
}

/// Stopword lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stopwords {
    /// Uppercase words never classified as `Acronym` (compared uppercase).
    pub acronyms: BTreeSet<String>,
    /// Words never classified as `Identifier` (compared lowercase).
    pub identifiers: BTreeSet<String>,
}

impl Profile {
    /// The embedded `default-tech` profile.
    ///
    /// # Errors
    ///
    /// Only if the embedded TOML is invalid, which the test suite rules out.
    pub fn default_tech() -> Result<Self> {
        Self::from_toml_str(DEFAULT_TECH_TOML)
    }

    /// The embedded `logs` profile for CI/CD, build and platform logs.
    ///
    /// # Errors
    ///
    /// Only if the embedded TOML is invalid, which the test suite rules out.
    pub fn logs() -> Result<Self> {
        Self::from_toml_str(LOGS_TOML)
    }

    /// The embedded profile called `name` (see [`BUILTIN_PROFILES`]).
    ///
    /// # Errors
    ///
    /// [`ScrateeError::UnknownProfile`] if no built-in profile has that name.
    pub fn builtin(name: &str) -> Result<Self> {
        match name {
            DEFAULT_TECH => Self::default_tech(),
            LOGS => Self::logs(),
            _ => Err(ScrateeError::UnknownProfile(name.to_owned())),
        }
    }

    /// Parses, validates, and normalizes a profile from TOML source.
    ///
    /// # Errors
    ///
    /// [`ScrateeError::InvalidProfile`] if the TOML does not parse, has unknown
    /// or missing keys, or fails [`Profile::validate`].
    pub fn from_toml_str(source: &str) -> Result<Self> {
        let profile: Self = toml::from_str(source)
            .map_err(|e| ScrateeError::InvalidProfile(e.message().to_owned()))?;
        profile.into_normalized()
    }

    /// Checks that limits, weights, boosts and `saturation_k` are usable.
    ///
    /// # Errors
    ///
    /// [`ScrateeError::InvalidProfile`] describing the first problem found.
    pub fn validate(&self) -> Result<()> {
        let invalid = |msg: String| Err(ScrateeError::InvalidProfile(msg));

        if self.name.trim().is_empty() {
            return invalid("`name` must not be empty".to_owned());
        }
        let l = &self.limits;
        if l.min_identifier_len == 0 || l.min_acronym_len == 0 {
            return invalid("length limits must be at least 1".to_owned());
        }
        if l.min_acronym_len > l.max_acronym_len {
            return invalid(format!(
                "min_acronym_len ({}) exceeds max_acronym_len ({})",
                l.min_acronym_len, l.max_acronym_len
            ));
        }

        let w = &self.kind_weights;
        let b = &self.context_boosts;
        let factors = [
            ("kind_weights.cve_id", w.cve_id),
            ("kind_weights.standard_id", w.standard_id),
            ("kind_weights.error_code", w.error_code),
            ("kind_weights.infra_state", w.infra_state),
            ("kind_weights.protocol", w.protocol),
            ("kind_weights.function_symbol", w.function_symbol),
            ("kind_weights.config_key", w.config_key),
            ("kind_weights.cli_flag", w.cli_flag),
            ("kind_weights.identifier", w.identifier),
            ("kind_weights.acronym", w.acronym),
            ("kind_weights.technical_phrase", w.technical_phrase),
            ("context_boosts.heading", b.heading),
            ("context_boosts.inline_code", b.inline_code),
            ("context_boosts.code_fence", b.code_fence),
            ("context_boosts.body", b.body),
        ];
        for (key, value) in factors {
            if !value.is_finite() || value < 0.0 {
                return invalid(format!("`{key}` must be a finite number >= 0, got {value}"));
            }
        }

        let k = self.scoring.saturation_k;
        if !k.is_finite() || k <= 0.0 {
            return invalid(format!(
                "`scoring.saturation_k` must be a finite number > 0, got {k}"
            ));
        }
        self.error_codes.validate()
    }

    /// Validates the profile and normalizes stopword case so lookups are
    /// case-consistent (acronyms uppercase, identifiers lowercase).
    ///
    /// # Errors
    ///
    /// Same as [`Profile::validate`].
    pub fn into_normalized(mut self) -> Result<Self> {
        self.validate()?;
        self.stopwords.acronyms = self
            .stopwords
            .acronyms
            .iter()
            .map(|w| w.to_ascii_uppercase())
            .collect();
        self.stopwords.identifiers = self
            .stopwords
            .identifiers
            .iter()
            .map(|w| w.to_ascii_lowercase())
            .collect();
        Ok(self)
    }

    /// Base weight for `kind`.
    #[must_use]
    pub const fn kind_weight(&self, kind: TermKind) -> f64 {
        let w = &self.kind_weights;
        match kind {
            TermKind::CveId => w.cve_id,
            TermKind::StandardId => w.standard_id,
            TermKind::ErrorCode => w.error_code,
            TermKind::InfraState => w.infra_state,
            TermKind::Protocol => w.protocol,
            TermKind::FunctionSymbol => w.function_symbol,
            TermKind::ConfigKey => w.config_key,
            TermKind::CliFlag => w.cli_flag,
            TermKind::Identifier => w.identifier,
            TermKind::Acronym => w.acronym,
            TermKind::TechnicalPhrase => w.technical_phrase,
        }
    }

    /// Boost for `context`.
    #[must_use]
    pub const fn context_boost(&self, context: TokenContext) -> f64 {
        let b = &self.context_boosts;
        match context {
            TokenContext::Heading => b.heading,
            TokenContext::InlineCode => b.inline_code,
            TokenContext::CodeFence => b.code_fence,
            TokenContext::Body => b.body,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_profile() -> Profile {
        match Profile::default_tech() {
            Ok(p) => p,
            Err(e) => panic!("embedded profile must load: {e}"),
        }
    }

    fn with_toml_edit(from: &str, to: &str) -> Result<Profile> {
        assert!(DEFAULT_TECH_TOML.contains(from), "fixture edit {from:?}");
        Profile::from_toml_str(&DEFAULT_TECH_TOML.replacen(from, to, 1))
    }

    fn err_message(r: Result<Profile>) -> String {
        match r {
            Ok(_) => panic!("expected an error"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn embedded_default_loads() {
        let p = default_profile();
        assert_eq!(p.name, "default-tech");
        assert_eq!(p.version, "0.1.0");
        assert_eq!(p.limits.min_identifier_len, 3);
        assert_eq!((p.limits.min_acronym_len, p.limits.max_acronym_len), (2, 6));
        assert!((p.scoring.saturation_k - 1.5).abs() < f64::EPSILON);
        assert!(p.stopwords.acronyms.contains("THE"));
        assert!(p.stopwords.acronyms.contains("TODO"));
        assert!(p.stopwords.identifiers.contains("example"));
    }

    #[test]
    fn embedded_default_matches_profile_file_on_disk() {
        let on_disk = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/profiles/default-tech.toml"
        ));
        let on_disk = match on_disk {
            Ok(s) => s,
            Err(e) => panic!("read profile: {e}"),
        };
        assert_eq!(
            Profile::from_toml_str(&on_disk).ok(),
            Some(default_profile())
        );
    }

    #[test]
    fn weights_follow_kind_precedence() {
        let p = default_profile();
        let kinds = [
            TermKind::CveId,
            TermKind::StandardId,
            TermKind::ErrorCode,
            TermKind::FunctionSymbol,
            TermKind::Identifier,
            TermKind::Acronym,
        ];
        for pair in kinds.windows(2) {
            assert!(p.kind_weight(pair[0]) > p.kind_weight(pair[1]), "{pair:?}");
        }
    }

    #[test]
    fn boosts_follow_context_priority() {
        let p = default_profile();
        let ctxs = [
            TokenContext::Heading,
            TokenContext::InlineCode,
            TokenContext::CodeFence,
            TokenContext::Body,
        ];
        for pair in ctxs.windows(2) {
            assert!(
                p.context_boost(pair[0]) > p.context_boost(pair[1]),
                "{pair:?}"
            );
        }
    }

    #[test]
    fn stopwords_are_case_normalized() {
        let p = match with_toml_edit("\"THE\", ", "\"the\", \"Wow\", ") {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        };
        assert!(p.stopwords.acronyms.contains("THE"));
        assert!(p.stopwords.acronyms.contains("WOW"));
        assert!(!p.stopwords.acronyms.contains("the"));

        let p = match with_toml_edit("\"true\", ", "\"MaxValue\", ") {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        };
        assert!(p.stopwords.identifiers.contains("maxvalue"));
    }

    #[test]
    fn malformed_toml_is_rejected() {
        let msg = err_message(Profile::from_toml_str("name = "));
        assert!(msg.starts_with("invalid profile:"), "{msg}");
    }

    #[test]
    fn unknown_key_is_rejected() {
        let msg = err_message(with_toml_edit(
            "saturation_k = 1.5",
            "saturation_k = 1.5\nsaturaton = 2.0",
        ));
        assert!(msg.contains("saturaton"), "{msg}");
    }

    #[test]
    fn missing_section_is_rejected() {
        let msg = err_message(with_toml_edit("[scoring]", "[scoring_typo]"));
        assert!(msg.starts_with("invalid profile:"), "{msg}");
    }

    #[test]
    fn invalid_numbers_are_rejected() {
        let msg = err_message(with_toml_edit("saturation_k = 1.5", "saturation_k = 0.0"));
        assert!(msg.contains("saturation_k"), "{msg}");

        let msg = err_message(with_toml_edit("acronym = 0.70", "acronym = -0.1"));
        assert!(msg.contains("kind_weights.acronym"), "{msg}");

        let msg = err_message(with_toml_edit("body = 1.00", "body = nan"));
        assert!(msg.contains("context_boosts.body"), "{msg}");

        let msg = err_message(with_toml_edit("max_acronym_len = 6", "max_acronym_len = 1"));
        assert!(msg.contains("min_acronym_len"), "{msg}");

        let msg = err_message(with_toml_edit(
            "min_identifier_len = 3",
            "min_identifier_len = 0",
        ));
        assert!(msg.contains("at least 1"), "{msg}");

        let msg = err_message(with_toml_edit("name = \"default-tech\"", "name = \"  \""));
        assert!(msg.contains("name"), "{msg}");
    }

    fn logs_profile() -> Profile {
        match Profile::logs() {
            Ok(p) => p,
            Err(e) => panic!("embedded logs profile must load: {e}"),
        }
    }

    #[test]
    fn embedded_logs_loads_and_matches_file_on_disk() {
        let p = logs_profile();
        assert_eq!(p.name, LOGS);
        assert!(p.kind_weight(TermKind::ErrorCode) > p.kind_weight(TermKind::CveId));
        for word in [
            "INFO", "WARN", "WARNING", "ERROR", "ERR", "DEBUG", "TRACE", "FATAL", "LOG", "UTC",
            "GMT", "HTTP", "HTTPS", "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS",
            "OK", "EOF", "NULL", "TRUE", "FALSE", "STDOUT", "STDERR", "BUILD", "DONE", "PASS",
            "FAIL", "START", "END", "LINE", "STEP",
        ] {
            assert!(p.stopwords.acronyms.contains(word), "{word}");
        }
        assert!(p.error_codes.exact.contains("SIGKILL"));
        assert!(p.error_codes.exact.contains("OOMKilled"));

        let on_disk =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/profiles/logs.toml"))
                .unwrap_or_default();
        assert_eq!(Profile::from_toml_str(&on_disk).ok(), Some(p));
    }

    #[test]
    fn default_profile_has_no_error_code_rules() {
        assert!(default_profile().error_codes.is_empty());
    }

    #[test]
    fn builtin_lookup_by_name() {
        assert_eq!(
            Profile::builtin("default-tech").ok(),
            Some(default_profile())
        );
        assert_eq!(Profile::builtin("logs").ok(), Some(logs_profile()));
        let msg = err_message(Profile::builtin("Logs"));
        assert!(msg.contains("unknown profile"), "{msg}");
        assert!(msg.contains("default-tech, logs"), "{msg}");
        for name in BUILTIN_PROFILES {
            assert_eq!(
                Profile::builtin(name).map(|p| p.name).ok().as_deref(),
                Some(name)
            );
        }
    }

    #[test]
    fn error_code_rules_match() {
        let rules = logs_profile().error_codes;
        for yes in [
            "SIGKILL",
            "SIGTERM",
            "SIGSEGV",
            "SIGABRT",
            "OOMKilled",
            "CrashLoopBackOff",
            "TS2322",
            "TS18048",
            "CS0246",
            "NullPointerException",
            "TypeError",
            "RuntimeError",
            "TimeoutError",
            "HTTPError",
        ] {
            assert!(rules.matches(yes), "{yes}");
        }
        for no in [
            "",
            "Error",
            "Exception",
            "TS232",
            "TS232200",
            "TSX2322",
            "ts2322",
            "typeError",
            "Type_Error",
            "sigkill",
            "OOMKILLED",
            "TS2322a",
        ] {
            assert!(!rules.matches(no), "{no}");
        }
        assert!(!ErrorCodeRules::default().matches("SIGKILL"));
    }

    #[test]
    fn invalid_error_code_rules_are_rejected() {
        let edit = |from: &str, to: &str| {
            assert!(LOGS_TOML.contains(from), "fixture edit {from:?}");
            err_message(Profile::from_toml_str(&LOGS_TOML.replacen(from, to, 1)))
        };
        let msg = edit("\"CS\", ", "\"cs\", ");
        assert!(msg.contains("digit_prefixes"), "{msg}");
        let msg = edit("\"Error\", ", "\"error\", ");
        assert!(msg.contains("pascal_suffixes"), "{msg}");
        let msg = edit("\"SIGABRT\", ", "\"SIG ABRT\", ");
        assert!(msg.contains("error_codes.exact"), "{msg}");
        let msg = edit("pascal_suffixes", "pascal_sufixes");
        assert!(msg.contains("pascal_sufixes"), "{msg}");
    }
}
