//! Stage 3: aggregation, deterministic scoring, and ranking.
//!
//! # Formula
//!
//! Occurrences are grouped by `(normalized, kind)`, where `normalized` is the
//! ASCII-lowercased token text ([`crate::matchers::normalize_term`]; dotted
//! acronyms also lose their dots, so `R.A.M` groups with `RAM`). For each
//! group:
//!
//! ```text
//! raw   = kind_weight(kind) * (1 + ln(count)) * max_context_boost
//! score = round6(raw / (raw + saturation_k))
//! ```
//!
//! * `max_context_boost` is the largest boost over the group's occurrences
//!   (`heading` > `inline_code` > `code_fence` > `body` in the default profile).
//! * `raw / (raw + k)` maps `[0, ∞)` into `[0, 1)` monotonically; `k > 0` is
//!   enforced by profile validation.
//! * `round6` rounds to 6 decimal places, so tiny platform differences in
//!   `ln` cannot change the serialized output.
//!
//! # Ordering
//!
//! Terms sort by `score` descending (`f64::total_cmp`), then `term`
//! ascending, then `kind` ascending. Aggregation uses `BTreeMap`, so no step
//! depends on hash iteration order.

use std::collections::{BTreeMap, BTreeSet};

use crate::matchers::normalize_term;
use crate::profile::Profile;
use crate::types::{ExtractedTerm, Span, TermKind, Token};

/// Scores are rounded to this many decimal places.
pub const SCORE_DECIMALS: i32 = 6;

/// A token that a matcher classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Occurrence<'a> {
    /// The token, with its exact span and context.
    pub token: Token<'a>,
    /// The kind the matchers assigned.
    pub kind: TermKind,
}

/// Unnormalized score: `weight * (1 + ln(count)) * boost`.
///
/// `count` is clamped to at least 1, so the frequency factor is never
/// negative.
#[must_use]
pub fn raw_score(weight: f64, count: usize, boost: f64) -> f64 {
    let frequency = 1.0 + (count.max(1) as f64).ln();
    weight * frequency * boost
}

/// Maps a raw score into `[0.0, 1.0]` with `raw / (raw + k)`, rounded to
/// [`SCORE_DECIMALS`] places. Negative or non-finite input yields `0.0`.
#[must_use]
pub fn normalize(raw: f64, saturation_k: f64) -> f64 {
    let value = raw / (raw + saturation_k);
    if !value.is_finite() || value <= 0.0 {
        return 0.0;
    }
    let scale = 10f64.powi(SCORE_DECIMALS);
    ((value * scale).round() / scale).min(1.0)
}

/// Accumulator for one `(normalized, kind)` group.
#[derive(Default)]
struct Group<'a> {
    /// Raw spellings and how often each appeared.
    variants: BTreeMap<&'a str, usize>,
    spans: Vec<Span>,
    max_boost: f64,
}

impl Group<'_> {
    /// Display form: the most frequent spelling; ties prefer a spelling
    /// without `.` (`RAM` over `R.A.M`), then the lexicographically smallest
    /// (first in `BTreeMap` order).
    fn display_term(&self) -> String {
        let mut best: Option<(&str, usize)> = None;
        for (&text, &n) in &self.variants {
            let better = best.is_none_or(|(best_text, best_n)| {
                n > best_n || (n == best_n && best_text.contains('.') && !text.contains('.'))
            });
            if better {
                best = Some((text, n));
            }
        }
        best.map(|(text, _)| text.to_owned()).unwrap_or_default()
    }
}

/// Deterministic intrinsic signal specificity score in `[0.0, 1.0]` based on
/// [`TermKind`] and structural specificity of `term`.
#[must_use]
pub fn signal_score(term: &str, kind: TermKind) -> f64 {
    let base: f64 = match kind {
        TermKind::CveId => {
            if term.starts_with("CVE-")
                || term.starts_with("RUSTSEC-")
                || term.starts_with("GHSA-")
            {
                1.00
            } else {
                0.96
            }
        }
        TermKind::ErrorCode => {
            if term.starts_with("ERR_")
                || term.starts_with("ERROR_")
                || term.starts_with("FATAL_")
                || term.starts_with("ORA-")
                || term.starts_with("PG::")
                || term.starts_with("SQLSTATE")
                || term.starts_with("SIG")
            {
                0.96
            } else if term.ends_with("Exception") || term.ends_with("Error") {
                0.94
            } else {
                0.92
            }
        }
        TermKind::InfraState => 0.92,
        TermKind::StandardId => 0.90,
        TermKind::Protocol => {
            if term.bytes().any(|b| b.is_ascii_digit()) {
                0.88
            } else {
                0.84
            }
        }
        TermKind::FunctionSymbol => {
            let depth = term.matches("::").count() + term.matches('.').count();
            let call_bonus = if term.ends_with("()") { 0.02 } else { 0.0 };
            (0.80 + (depth.min(4) as f64) * 0.02 + call_bonus).min(0.92)
        }
        TermKind::ConfigKey => {
            let depth = term.matches('.').count() + usize::from(term.starts_with('@'));
            (0.78 + (depth.min(4) as f64) * 0.02).min(0.88)
        }
        TermKind::TechnicalPhrase => {
            let words = term.split_whitespace().count();
            (0.78 + (words.saturating_sub(2).min(3) as f64) * 0.03).min(0.90)
        }
        TermKind::CliFlag => {
            if term.starts_with("--") {
                0.78
            } else {
                0.74
            }
        }
        TermKind::Identifier => {
            if term.contains('_') && term.bytes().all(|b| !b.is_ascii_lowercase()) {
                0.74
            } else if term.contains('_') || term.contains('-') {
                0.70
            } else {
                0.68
            }
        }
        TermKind::Acronym => {
            if term.bytes().any(|b| b.is_ascii_digit()) {
                0.64
            } else {
                0.58
            }
        }
    };
    let scale = 10f64.powi(SCORE_DECIMALS);
    ((base * scale).round() / scale).clamp(0.0, 1.0)
}

/// Aggregates occurrences into scored, ranked terms.
#[must_use]
pub fn score(occurrences: &[Occurrence<'_>], profile: &Profile) -> Vec<ExtractedTerm> {
    let mut groups: BTreeMap<(String, TermKind), Group<'_>> = BTreeMap::new();
    for occ in occurrences {
        let key = (normalize_term(occ.token.text, occ.kind), occ.kind);
        let group = groups.entry(key).or_default();
        *group.variants.entry(occ.token.text).or_insert(0) += 1;
        group.spans.push(occ.token.span);
        group.max_boost = group
            .max_boost
            .max(profile.context_boost(occ.token.context));
    }

    let mut terms: Vec<ExtractedTerm> = groups
        .into_iter()
        .map(|((normalized, kind), mut group)| {
            group.spans.sort_unstable();
            let count = group.spans.len();
            let raw = raw_score(profile.kind_weight(kind), count, group.max_boost);
            let display = group.display_term();
            let sig = signal_score(&display, kind);
            ExtractedTerm {
                term: display,
                normalized,
                kind,
                score: normalize(raw, profile.scoring.saturation_k),
                signal_score: sig,
                count,
                spans: group.spans,
            }
        })
        .collect();

    sort_terms(&mut terms);
    terms
}

/// Sorts by `score` desc (`total_cmp`), then `term` asc, then `kind` asc.
pub fn sort_terms(terms: &mut [ExtractedTerm]) {
    terms.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.term.cmp(&b.term))
            .then_with(|| a.kind.cmp(&b.kind))
    });
}

/// Deduplicated `normalized` tags in rank order.
#[must_use]
pub fn metadata_tags(terms: &[ExtractedTerm]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    terms
        .iter()
        .filter(|t| seen.insert(t.normalized.as_str()))
        .map(|t| t.normalized.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::TokenContext::{self, Body, CodeFence, Heading, InlineCode};

    fn profile() -> Profile {
        match Profile::default_tech() {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        }
    }

    fn occ(text: &str, start: usize, context: TokenContext, kind: TermKind) -> Occurrence<'_> {
        Occurrence {
            token: Token {
                text,
                span: Span::new(start, start + text.len()),
                context,
            },
            kind,
        }
    }

    fn term(name: &str, score: f64, kind: TermKind) -> ExtractedTerm {
        ExtractedTerm {
            term: name.to_owned(),
            normalized: name.to_ascii_lowercase(),
            kind,
            score,
            signal_score: signal_score(name, kind),
            count: 1,
            spans: Vec::new(),
        }
    }

    #[test]
    fn raw_score_formula() {
        assert!((raw_score(0.8, 1, 1.0) - 0.8).abs() < 1e-12);
        let expected = 0.7 * (1.0 + 3f64.ln()) * 1.35;
        assert!((raw_score(0.7, 3, 1.35) - expected).abs() < 1e-12);
        // count 0 is clamped to 1 instead of producing ln(0) = -inf.
        assert!((raw_score(1.0, 0, 1.0) - 1.0).abs() < 1e-12);
    }

    #[test]
    fn normalize_is_bounded_monotonic_and_rounded() {
        assert!((normalize(1.5, 1.5) - 0.5).abs() < 1e-12);
        assert_eq!(normalize(0.0, 1.5), 0.0);
        assert_eq!(normalize(-1.0, 1.5), 0.0);
        assert_eq!(normalize(f64::INFINITY, 1.5), 0.0);
        assert!(normalize(1e300, 1.5) <= 1.0);
        let mut prev = 0.0;
        for i in 1..200 {
            let s = normalize(f64::from(i) * 0.1, 1.5);
            assert!((0.0..=1.0).contains(&s));
            assert!(s >= prev, "not monotonic at {i}");
            prev = s;
        }
        // 1 / (1 + 2) = 0.333333…
        assert_eq!(normalize(1.0, 2.0), 0.333_333);
    }

    #[test]
    fn higher_frequency_scores_higher() {
        let p = profile();
        let occs = [
            occ("RAG", 0, Body, TermKind::Acronym),
            occ("RAG", 10, Body, TermKind::Acronym),
            occ("RAG", 20, Body, TermKind::Acronym),
            occ("TLS", 30, Body, TermKind::Acronym),
        ];
        let terms = score(&occs, &p);
        assert_eq!(terms[0].term, "RAG");
        assert_eq!(terms[0].count, 3);
        assert!(terms[0].score > terms[1].score);
    }

    #[test]
    fn context_boost_uses_max_over_occurrences() {
        let p = profile();
        let mixed = score(
            &[
                occ("TLS", 0, Body, TermKind::Acronym),
                occ("TLS", 10, Heading, TermKind::Acronym),
            ],
            &p,
        );
        let body = score(
            &[
                occ("TLS", 0, Body, TermKind::Acronym),
                occ("TLS", 10, Body, TermKind::Acronym),
            ],
            &p,
        );
        let expected = normalize(
            raw_score(p.kind_weights.acronym, 2, p.context_boosts.heading),
            p.scoring.saturation_k,
        );
        assert_eq!(mixed[0].score, expected);
        assert!(mixed[0].score > body[0].score);
    }

    #[test]
    fn contexts_rank_heading_inline_fence_body() {
        let p = profile();
        let occs = [
            occ("AAA", 0, Body, TermKind::Acronym),
            occ("BBB", 10, CodeFence, TermKind::Acronym),
            occ("CCC", 20, InlineCode, TermKind::Acronym),
            occ("DDD", 30, Heading, TermKind::Acronym),
        ];
        let order: Vec<_> = score(&occs, &p).into_iter().map(|t| t.term).collect();
        assert_eq!(order, vec!["DDD", "CCC", "BBB", "AAA"]);
    }

    #[test]
    fn groups_by_normalized_and_kind_with_sorted_spans() {
        let p = profile();
        let occs = [
            occ("maxRetry", 40, Body, TermKind::Identifier),
            occ("maxretry()", 20, Body, TermKind::FunctionSymbol),
            occ("MaxRetry", 0, Body, TermKind::Identifier),
            occ("maxRetry", 60, Body, TermKind::Identifier),
        ];
        let terms = score(&occs, &p);
        assert_eq!(terms.len(), 2);
        let ident = terms.iter().find(|t| t.kind == TermKind::Identifier);
        let Some(ident) = ident else {
            panic!("identifier group missing")
        };
        // Most frequent spelling wins the display form.
        assert_eq!(ident.term, "maxRetry");
        assert_eq!(ident.normalized, "maxretry");
        assert_eq!(ident.count, 3);
        let starts: Vec<_> = ident.spans.iter().map(|s| s.start).collect();
        assert_eq!(starts, vec![0, 40, 60]);
    }

    #[test]
    fn display_term_ties_pick_smallest_spelling() {
        let p = profile();
        let a = score(
            &[
                occ("fooBar", 0, Body, TermKind::Identifier),
                occ("FooBar", 10, Body, TermKind::Identifier),
            ],
            &p,
        );
        let b = score(
            &[
                occ("FooBar", 0, Body, TermKind::Identifier),
                occ("fooBar", 10, Body, TermKind::Identifier),
            ],
            &p,
        );
        assert_eq!(a[0].term, "FooBar");
        assert_eq!(a, b, "input order must not matter");
    }

    #[test]
    fn sort_ties_break_by_term_then_kind() {
        let mut terms = vec![
            term("beta", 0.5, TermKind::Acronym),
            term("alpha", 0.5, TermKind::Identifier),
            term("alpha", 0.5, TermKind::ErrorCode),
            term("zeta", 0.9, TermKind::Acronym),
        ];
        sort_terms(&mut terms);
        let got: Vec<_> = terms.iter().map(|t| (t.term.as_str(), t.kind)).collect();
        assert_eq!(
            got,
            vec![
                ("zeta", TermKind::Acronym),
                ("alpha", TermKind::ErrorCode),
                ("alpha", TermKind::Identifier),
                ("beta", TermKind::Acronym),
            ]
        );
    }

    #[test]
    fn metadata_tags_dedupe_in_rank_order() {
        let terms = vec![
            term("Zeta", 0.9, TermKind::Identifier),
            term("alpha", 0.8, TermKind::Identifier),
            term("ZETA", 0.7, TermKind::Acronym),
        ];
        assert_eq!(metadata_tags(&terms), vec!["zeta", "alpha"]);
    }

    #[test]
    fn empty_input_scores_nothing() {
        assert!(score(&[], &profile()).is_empty());
        assert!(metadata_tags(&[]).is_empty());
    }
}
