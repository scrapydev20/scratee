//! `scratee-core`: deterministic technical-term extraction from Markdown with
//! exact UTF-8 byte offsets into the original input.
//!
//! The crate is synchronous, performs no I/O or logging, and is deterministic:
//! identical `(input, profile)` always yields identical output.
//!
//! ```
//! # fn main() -> scratee_core::Result<()> {
//! let extractor = scratee_core::Extractor::default_tech()?;
//! let input = "Retry on `ECONNREFUSED` via `retryWithBackoff()`.";
//! let result = extractor.extract(input);
//! for term in &result.terms {
//!     for span in &term.spans {
//!         // `normalized` is the lowercased source text (dotted acronyms such
//!         // as `R.A.M` also drop their dots, so they merge with `RAM`).
//!         assert_eq!(input[span.start..span.end].to_ascii_lowercase(), term.normalized);
//!     }
//! }
//! # Ok(())
//! # }
//! ```

pub mod error;
pub mod filter;
pub mod matchers;
pub mod profile;
pub mod remediation;
pub mod scorer;
pub mod tokenizer;
pub mod types;

pub use error::{Result, ScrateeError};
pub use filter::{FilterConfig, NoiseFilter};
pub use matchers::Matchers;
pub use profile::Profile;
pub use remediation::{RemediationHint, collect_remediations, lookup_remediation};
pub use tokenizer::tokenize;
pub use types::{ExtractedTerm, ExtractionResult, Span, TermKind, Token, TokenContext};

use scorer::Occurrence;

/// Version of the extraction engine, reported in every `ExtractionResult`.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// A reusable extractor: a validated profile, compiled matchers, and noise
/// filter configuration.
///
/// Construction is fallible; [`Extractor::extract`] is not.
#[derive(Debug, Clone)]
pub struct Extractor {
    profile: Profile,
    matchers: Matchers,
    filter_config: FilterConfig,
}

impl Extractor {
    /// Builds an extractor for `profile`, validating and normalizing it, with
    /// [`FilterConfig::default()`].
    ///
    /// # Errors
    ///
    /// [`ScrateeError::InvalidProfile`] if the profile fails validation.
    pub fn new(profile: Profile) -> Result<Self> {
        Ok(Self {
            profile: profile.into_normalized()?,
            matchers: Matchers::new()?,
            filter_config: FilterConfig::default(),
        })
    }

    /// Returns a copy of this extractor using `filter_config`.
    #[must_use]
    pub const fn with_filter_config(mut self, filter_config: FilterConfig) -> Self {
        self.filter_config = filter_config;
        self
    }

    /// The noise-filter configuration this extractor uses.
    #[must_use]
    pub const fn filter_config(&self) -> &FilterConfig {
        &self.filter_config
    }

    /// Builds an extractor for the embedded `default-tech` profile.
    ///
    /// # Errors
    ///
    /// Only if the embedded profile is invalid, which the tests rule out.
    pub fn default_tech() -> Result<Self> {
        Self::new(Profile::default_tech()?)
    }

    /// Builds an extractor for the embedded `logs` profile.
    ///
    /// # Errors
    ///
    /// Only if the embedded profile is invalid, which the tests rule out.
    pub fn logs() -> Result<Self> {
        Self::new(Profile::logs()?)
    }

    /// The profile this extractor uses.
    #[must_use]
    pub const fn profile(&self) -> &Profile {
        &self.profile
    }

    /// Tokenizes, classifies, filters, scores and ranks the terms in `input`.
    #[must_use]
    pub fn extract(&self, input: &str) -> ExtractionResult {
        self.extract_with_filter(input, &self.filter_config)
    }

    /// Tokenizes, classifies, filters with `filter_config`, scores and ranks
    /// the terms in `input`.
    #[must_use]
    pub fn extract_with_filter(
        &self,
        input: &str,
        filter_config: &FilterConfig,
    ) -> ExtractionResult {
        let tokens = tokenize(input);
        let occurrences: Vec<Occurrence<'_>> =
            self.matchers
                .scan(input, &tokens, &self.profile, filter_config);

        let terms = scorer::score(&occurrences, &self.profile);
        let metadata_tags = scorer::metadata_tags(&terms);

        ExtractionResult {
            engine_version: ENGINE_VERSION.to_owned(),
            profile: self.profile.name.clone(),
            input_bytes: input.len(),
            terms,
            metadata_tags,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extractor() -> Extractor {
        match Extractor::default_tech() {
            Ok(e) => e,
            Err(e) => panic!("{e}"),
        }
    }

    #[test]
    fn empty_input() {
        let r = extractor().extract("");
        assert!(r.terms.is_empty());
        assert!(r.metadata_tags.is_empty());
        assert_eq!(r.input_bytes, 0);
        assert_eq!(r.profile, "default-tech");
        assert_eq!(r.engine_version, ENGINE_VERSION);
    }

    #[test]
    fn new_rejects_invalid_profile() {
        let mut p = extractor().profile().clone();
        p.scoring.saturation_k = -1.0;
        assert!(matches!(
            Extractor::new(p),
            Err(ScrateeError::InvalidProfile(_))
        ));
    }

    #[test]
    fn new_normalizes_hand_built_profile_stopwords() {
        let mut p = extractor().profile().clone();
        p.stopwords.acronyms.insert("rag".to_owned());
        let Ok(e) = Extractor::new(p) else {
            panic!("profile should be valid")
        };
        assert!(e.extract("RAG pipeline").terms.is_empty());
    }

    #[test]
    fn shouted_words_and_roman_numerals_are_dropped_from_results() {
        let r = extractor().extract("SMART FILTER REPORT from VAN: see Part III and CPU usage.");
        let terms: Vec<_> = r.terms.iter().map(|t| t.term.as_str()).collect();
        assert_eq!(terms, vec!["CPU"]);
    }

    #[test]
    fn author_initials_are_not_acronyms() {
        let r = extractor().extract("Ongaro, D., and Liskov, J.R. and D.A. Patterson.");
        assert!(r.terms.is_empty(), "{:?}", r.terms);
    }

    #[test]
    fn dotted_acronyms_merge_with_plain_form_and_keep_exact_spans() {
        // Multi-byte characters before every occurrence shift byte offsets
        // away from char offsets.
        let input = "Café → données stored in R.A.M. — 🚀 RAM (R.A.M) then RAM, ÉTÉ R.A.M.";
        let r = extractor().extract(input);
        assert_eq!(r.terms.len(), 1, "{:?}", r.terms);
        let ram = &r.terms[0];
        assert_eq!(ram.normalized, "ram");
        assert_eq!(ram.kind, TermKind::Acronym);
        assert_eq!(ram.count, 5);
        // `R.A.M` (3 occurrences) is more frequent than `RAM` (2).
        assert_eq!(ram.term, "R.A.M");
        assert_eq!(r.metadata_tags, vec!["ram"]);

        let mut expected = Vec::new();
        let mut from = 0;
        while let Some(i) = input[from..].find("R.A.M").map(|i| i + from) {
            expected.push(Span::new(i, i + "R.A.M".len()));
            from = i + 1;
        }
        let mut from = 0;
        while let Some(i) = input[from..].find(" RAM").map(|i| i + from + 1) {
            expected.push(Span::new(i, i + 3));
            from = i;
        }
        expected.sort_unstable();
        assert_eq!(ram.spans, expected);
        let slices: Vec<_> = ram.spans.iter().filter_map(|s| s.slice(input)).collect();
        assert_eq!(slices, vec!["R.A.M", "RAM", "R.A.M", "RAM", "R.A.M"]);
        // The sentence-ending `.` after the last `R.A.M.` is outside the span.
        assert_eq!(ram.spans[4].end, input.len() - 1);
        // `R.A.M.` starts after 2-, 3- and 4-byte characters: byte offsets,
        // not char offsets.
        assert_eq!(ram.spans[0].start, input.find("R.A.M").unwrap_or(0));
        assert_ne!(
            ram.spans[0].start,
            input.chars().position(|c| c == 'R').unwrap_or(0)
        );
    }

    #[test]
    fn display_prefers_undotted_spelling_on_ties() {
        let r = extractor().extract("C.P.U and CPU");
        assert_eq!(r.terms.len(), 1);
        assert_eq!(r.terms[0].term, "CPU");
        assert_eq!(r.terms[0].count, 2);
        let r = extractor().extract("I.E.E.E standards");
        assert_eq!(r.terms[0].term, "I.E.E.E");
        assert_eq!(r.terms[0].normalized, "ieee");
    }

    /// Tiny deterministic PRNG (no extra dependencies).
    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(self.0 >> 33).unwrap_or(0)
        }
    }

    #[test]
    fn phase1_universal_taxonomy_noise_filtering_and_utf8_spans() {
        let input = "Café → 🚀 pod/payment-worker-7f9b8c6d5-x9k2p hit OOMKilled (exitCode=137) \
                     and RUSTSEC-2024-0384 (OSV-2023-1234); SQLSTATE 23505 on connection pool \
                     via HTTP/2.0 502 and TLSv1.3; cargo build --release -Xmx4g @org/pkg \
                     net.ipv4.tcp_keepalive_time psycopg2.errors.UniqueViolation fsync \
                     WAL segment No space left on device. \
                     Noise: 2026-12-24T20:14:02.418Z 1.4ms 45.2MB 99.9% \
                     550e8400-e29b-41d4-a716-446655440000 0x55a9c8f1b240 192.168.1.44 \
                     INFO GET /healthz 200 OK eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let r = extractor().extract(input);
        let names: Vec<&str> = r.terms.iter().map(|t| t.term.as_str()).collect();
        for want in [
            "payment-worker",
            "OOMKilled",
            "exitCode=137",
            "RUSTSEC-2024-0384",
            "OSV-2023-1234",
            "SQLSTATE 23505",
            "connection pool",
            "HTTP/2.0",
            "502",
            "TLSv1.3",
            "--release",
            "-Xmx4g",
            "@org/pkg",
            "net.ipv4.tcp_keepalive_time",
            "psycopg2.errors.UniqueViolation",
            "fsync",
            "WAL segment",
            "No space left on device",
        ] {
            assert!(names.contains(&want), "{want:?} missing from {names:?}");
        }
        for absent in [
            "2026-12-24T20:14:02.418Z",
            "1.4ms",
            "45.2MB",
            "99.9%",
            "550e8400-e29b-41d4-a716-446655440000",
            "7f9b8c6d5-x9k2p",
            "0x55a9c8f1b240",
            "192.168.1.44",
            "INFO",
            "GET",
            "/healthz",
            "200",
            "OK",
        ] {
            assert!(!names.contains(&absent), "{absent:?} leaked into {names:?}");
        }
        for t in &r.terms {
            assert!((0.0..=1.0).contains(&t.signal_score), "{t:?}");
            assert!(t.signal_score > 0.0, "{t:?}");
            for s in &t.spans {
                assert_eq!(
                    s.slice(input),
                    Some(t.term.as_str()),
                    "span drift for {t:?}"
                );
            }
        }
    }

    #[test]
    fn extraction_invariants_on_generated_markdown() {
        const PIECES: &[&str] = &[
            " ",
            " ",
            "\n",
            "\r\n",
            "# ",
            "`",
            "```\n",
            "é",
            "🚀",
            "—",
            ".",
            ",",
            "()",
            "::",
            "-",
            "_",
            "RAG",
            "BM25",
            "THE",
            "CVE-2026-18421",
            "E0382",
            "ECONNREFUSED",
            "ERR_X",
            "HTTP_429",
            "parseFlow",
            "std",
            "mem",
            "state_root",
            "PutObject",
            "However",
            "café",
            "maxRetry",
            "L2",
            "x",
            "R.A.M",
            "R",
            "A",
            "M",
            "FILTER",
            "III",
        ];
        let e = extractor();
        let mut rng = Lcg(0xdec0_de42);
        for _ in 0..2_000 {
            let len = rng.next() % 50;
            let input: String = (0..len)
                .map(|_| PIECES[rng.next() % PIECES.len()])
                .collect();
            let r = e.extract(&input);
            assert_eq!(r, e.extract(&input), "non-deterministic on {input:?}");
            assert_eq!(r.input_bytes, input.len());
            for t in &r.terms {
                assert!((0.0..=1.0).contains(&t.score));
                assert_eq!(t.count, t.spans.len());
                assert!(t.spans.windows(2).all(|w| w[0].start < w[1].start));
                for s in &t.spans {
                    assert!(input.is_char_boundary(s.start) && input.is_char_boundary(s.end));
                    let raw = s.slice(&input).unwrap_or_default();
                    assert!(!raw.is_empty());
                    assert_eq!(
                        matchers::normalize_term(raw, t.kind),
                        t.normalized,
                        "{input:?}"
                    );
                }
            }
        }
    }
}
