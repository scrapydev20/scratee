//! Milestone 1 integration tests: tokenize `fixtures/sample-doc.md` through
//! the public API and check exact byte offsets and Markdown contexts.

use scratee_core::{Span, Token, TokenContext, tokenize};

use TokenContext::{Body, CodeFence, Heading, InlineCode};

const SAMPLE: &str = include_str!("../../../fixtures/sample-doc.md");

fn assert_spans_slice_original(input: &str, tokens: &[Token<'_>]) {
    let mut prev_end = 0;
    for t in tokens {
        let Span { start, end } = t.span;
        assert!(start < end && end <= input.len(), "bad span {:?}", t.span);
        assert!(input.is_char_boundary(start) && input.is_char_boundary(end));
        assert_eq!(&input[start..end], t.text);
        assert!(start >= prev_end, "tokens must be sorted and disjoint");
        prev_end = end;
    }
}

/// All `(text, context)` occurrences of `text` in the token stream.
fn contexts_of(tokens: &[Token<'_>], text: &str) -> Vec<TokenContext> {
    tokens
        .iter()
        .filter(|t| t.text == text)
        .map(|t| t.context)
        .collect()
}

#[test]
fn fixture_is_multibyte_utf8() {
    // Guard: the fixture must keep exercising multi-byte offsets.
    assert!(SAMPLE.len() > SAMPLE.chars().count());
    for needle in ["café", "résumé", "naïve", "🚀", "—", "→"] {
        assert!(SAMPLE.contains(needle), "fixture lost {needle:?}");
    }
}

#[test]
fn fixture_spans_slice_original_input() {
    let tokens = tokenize(SAMPLE);
    assert!(!tokens.is_empty());
    assert_spans_slice_original(SAMPLE, &tokens);
}

#[test]
fn fixture_tokenization_is_deterministic() {
    assert_eq!(tokenize(SAMPLE), tokenize(SAMPLE));
}

#[test]
fn fixture_key_identifiers_have_expected_context() {
    let tokens = tokenize(SAMPLE);
    let expected: &[(&str, &[TokenContext])] = &[
        // Headings (including words next to `—` and `→`).
        ("Hybrid", &[Heading]),
        ("v2", &[Heading]),
        ("Retries", &[Heading]),
        ("Standards", &[Heading]),
        // Inline code.
        ("CVE-2026-18421", &[InlineCode]),
        ("EIP-8037", &[InlineCode]),
        ("ERR_CONNECTION_RESET", &[InlineCode]),
        ("SlowDown", &[InlineCode]),
        ("PutObject", &[InlineCode]),
        ("retryWithBackoff()", &[InlineCode]),
        ("state_root", &[InlineCode]),
        ("ECONNREFUSED", &[InlineCode]),
        ("E0382", &[InlineCode]),
        ("parseFlow()", &[InlineCode]),
        ("BM25", &[InlineCode]),
        // Fenced code block.
        ("sync_ledger_state", &[CodeFence]),
        ("max_retry_count", &[CodeFence, CodeFence]),
        ("HTTP_429", &[CodeFence]),
        ("ERR_RETRY_EXHAUSTED", &[CodeFence]),
        ("static", &[CodeFence]),
        // Prose, links and bold text.
        ("RAG", &[Heading, Body]),
        ("S3", &[Body]),
        ("However", &[Body]),
        ("PascalCase", &[Body]),
        ("RFC-9110", &[Body]),
        ("CWE-79", &[Body]),
        ("TLS", &[Body]),
        ("L2", &[Body]),
        ("café", &[Body]),
        ("résumé", &[Body]),
        ("naïve", &[Body]),
    ];
    for (text, contexts) in expected {
        assert_eq!(&contexts_of(&tokens, text), contexts, "token {text:?}");
    }
}

#[test]
fn fixture_unique_tokens_point_at_their_first_occurrence() {
    let tokens = tokenize(SAMPLE);
    for text in [
        "CVE-2026-18421",
        "ERR_CONNECTION_RESET",
        "retryWithBackoff()",
        "ECONNREFUSED",
        "café",
        "résumé",
        "naïve",
        "parseFlow()",
        "BM25",
        "sync_ledger_state",
        "HTTP_429",
        "RFC-9110",
        "CWE-79",
        "endpoints",
    ] {
        let token = tokens.iter().find(|t| t.text == text);
        let start = SAMPLE.find(text);
        assert!(start.is_some(), "{text:?} missing from fixture");
        assert_eq!(
            token.map(|t| t.span),
            start.map(|s| Span::new(s, s + text.len())),
            "offset drift for {text:?}"
        );
    }
}

#[test]
fn fixture_offsets_after_emoji_are_not_shifted() {
    let tokens = tokenize(SAMPLE);
    let rocket = SAMPLE.find('🚀');
    let after: Vec<&str> = tokens
        .iter()
        .filter(|t| rocket.is_some_and(|r| t.span.start > r))
        .take(4)
        .map(|t| t.text)
        .collect();
    assert_eq!(after, vec!["should", "never", "shift", "byte"]);
}

#[test]
fn fixture_fence_markers_and_markdown_syntax_are_not_tokens() {
    let tokens = tokenize(SAMPLE);
    for t in &tokens {
        assert_ne!(t.text, "rust", "fence info string must not be tokenized");
        assert!(
            !t.text
                .contains(['`', '#', '*', '[', ']', '(', ' ', '\n', '\r'])
                || t.text.ends_with("()"),
            "markdown syntax leaked into {:?}",
            t.text
        );
    }
}

#[test]
fn fixture_code_fence_tokens_are_exactly_the_fenced_lines() {
    let tokens = tokenize(SAMPLE);
    let open = SAMPLE.find("```rust");
    let close = SAMPLE.rfind("```");
    assert!(open.is_some() && close.is_some());
    let (open, close) = (open.unwrap_or(0), close.unwrap_or(0));
    for t in &tokens {
        let inside = t.span.start > open && t.span.end <= close;
        assert_eq!(
            t.context == CodeFence,
            inside,
            "{:?} at {:?} has context {:?}",
            t.text,
            t.span,
            t.context
        );
    }
}

#[test]
fn fixture_with_crlf_line_endings_keeps_tokens_and_contexts() {
    let crlf = SAMPLE.replace("\r\n", "\n").replace('\n', "\r\n");
    let lf = SAMPLE.replace("\r\n", "\n");
    let lf_tokens = tokenize(&lf);
    let crlf_tokens = tokenize(&crlf);
    assert_spans_slice_original(&crlf, &crlf_tokens);
    let strip = |ts: &[Token<'_>]| -> Vec<(String, TokenContext)> {
        ts.iter().map(|t| (t.text.to_owned(), t.context)).collect()
    };
    assert_eq!(strip(&lf_tokens), strip(&crlf_tokens));
}
