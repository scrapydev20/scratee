//! Comparing a document against a baseline, typically a passing run of the
//! same CI job, so terms that only appear in the failing run stand out.
//!
//! Terms are matched by their normalized form (`econnrefused`), whatever
//! their kind, so a term counts as seen if it appears in the baseline at all.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Result;
use scratee_core::Extractor;

use crate::source::{Options, Source, Term};

/// The terms of a baseline document and how often each occurs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Baseline {
    path: PathBuf,
    name: String,
    /// Normalized term → occurrence count.
    counts: BTreeMap<String, usize>,
}

impl Baseline {
    /// Extracts `source` with `extractor`: the whole document, without
    /// `top_k` or focus-failures, so a term is only "new" if the baseline
    /// never mentions it.
    ///
    /// # Errors
    ///
    /// See [`Source::extract`].
    pub fn new(source: &Source, extractor: &Extractor) -> Result<Self> {
        let doc = source.extract(extractor, Options::default())?;
        let mut counts = BTreeMap::new();
        for term in doc.terms {
            *counts.entry(term.normalized).or_insert(0) += term.count;
        }
        Ok(Self {
            path: source.path().to_path_buf(),
            name: source.display_name(),
            counts,
        })
    }

    /// The baseline file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The file name, for the header.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Number of distinct terms in the baseline.
    #[must_use]
    pub fn len(&self) -> usize {
        self.counts.len()
    }

    /// Whether the baseline has no terms.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }

    /// How often `term` occurs in the baseline, or `None` if it never does.
    #[must_use]
    pub fn count(&self, term: &Term) -> Option<usize> {
        self.counts.get(&term.normalized).copied()
    }

    /// Whether `term` never occurs in the baseline.
    #[must_use]
    pub fn is_new(&self, term: &Term) -> bool {
        !self.counts.contains_key(&term.normalized)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::Format;

    fn extractor() -> Extractor {
        Extractor::logs().unwrap_or_else(|e| panic!("{e}"))
    }

    fn doc_terms(text: &str) -> Vec<Term> {
        Source::from_text(Path::new("fail.log"), Format::Log, text.to_owned())
            .extract(&extractor(), Options::default())
            .unwrap_or_else(|e| panic!("{e}"))
            .terms
    }

    #[test]
    fn terms_absent_from_the_baseline_are_new() {
        let pass = Source::from_text(
            Path::new("ci/pass.log"),
            Format::Log,
            "warn retry after ETIMEDOUT\nok ETIMEDOUT again\nCVE-2026-18421 noted\n".to_owned(),
        );
        let baseline = Baseline::new(&pass, &extractor()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(baseline.name(), "pass.log");
        assert_eq!(baseline.path(), Path::new("ci/pass.log"));
        assert_eq!(baseline.len(), 2);
        assert!(!baseline.is_empty());

        let terms = doc_terms("ERROR upstream ETIMEDOUT then OOMKilled\nCVE-2026-18421\n");
        let find = |name: &str| {
            terms
                .iter()
                .find(|t| t.term == name)
                .unwrap_or_else(|| panic!("{name}: {terms:?}"))
        };
        assert!(baseline.is_new(find("OOMKilled")));
        assert_eq!(baseline.count(find("OOMKilled")), None);
        assert!(!baseline.is_new(find("ETIMEDOUT")));
        assert_eq!(baseline.count(find("ETIMEDOUT")), Some(2));
        assert_eq!(baseline.count(find("CVE-2026-18421")), Some(1));
    }

    #[test]
    fn baseline_ignores_focus_failures_and_top_k_of_the_main_view() {
        // A passing log has no failure lines: with focus-failures it would
        // have no terms, and every failing-run term would look new.
        let pass = Source::from_text(
            Path::new("pass.log"),
            Format::Log,
            "info cache warm via SIGTERM handler\n".to_owned(),
        );
        let baseline = Baseline::new(&pass, &extractor()).unwrap_or_else(|e| panic!("{e}"));
        let terms = doc_terms("ERROR got SIGTERM\n");
        assert!(!baseline.is_new(&terms[0]), "{terms:?}");
    }

    #[test]
    fn empty_baseline_makes_everything_new() {
        let pass = Source::from_text(Path::new("pass.log"), Format::Log, String::new());
        let baseline = Baseline::new(&pass, &extractor()).unwrap_or_else(|e| panic!("{e}"));
        assert!(baseline.is_empty());
        assert!(
            doc_terms("ERROR ECONNREFUSED\n")
                .iter()
                .all(|t| baseline.is_new(t))
        );
    }
}
