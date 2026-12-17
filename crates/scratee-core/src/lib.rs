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
//!         assert_eq!(input[span.start..span.end].to_ascii_lowercase(), term.normalized);
//!     }
//! }
//! # Ok(())
//! # }
//! ```

pub mod error;
pub mod matchers;
pub mod profile;
pub mod scorer;
pub mod tokenizer;
pub mod types;

pub use error::{Result, ScrateeError};
pub use matchers::Matchers;
pub use profile::Profile;
pub use tokenizer::tokenize;
pub use types::{ExtractedTerm, ExtractionResult, Span, TermKind, Token, TokenContext};

use scorer::Occurrence;

/// Version of the extraction engine, reported in every `ExtractionResult`.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// A reusable extractor: a validated profile plus compiled matchers.
///
/// Construction is fallible; [`Extractor::extract`] is not.
#[derive(Debug, Clone)]
pub struct Extractor {
    profile: Profile,
    matchers: Matchers,
}

impl Extractor {
    /// Builds an extractor for `profile`, validating and normalizing it.
    ///
    /// # Errors
    ///
    /// [`ScrateeError::InvalidProfile`] if the profile fails validation.
    pub fn new(profile: Profile) -> Result<Self> {
        Ok(Self {
            profile: profile.into_normalized()?,
            matchers: Matchers::new()?,
        })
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

    /// Tokenizes, classifies, scores and ranks the terms in `input`.
    #[must_use]
    pub fn extract(&self, input: &str) -> ExtractionResult {
        let occurrences: Vec<Occurrence<'_>> = tokenize(input)
            .into_iter()
            .filter_map(|token| {
                let kind = self.matchers.classify(token.text, &self.profile)?;
                Some(Occurrence { token, kind })
            })
            .collect();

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
                    assert_eq!(raw.to_ascii_lowercase(), t.normalized, "{input:?}");
                }
            }
        }
    }
}
