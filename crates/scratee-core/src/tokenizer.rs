//! Stage 1: Markdown-aware tokenizer with exact UTF-8 byte offsets.
//!
//! The tokenizer never builds a modified copy of the input. Every [`Token`]
//! borrows its text from the original `&str`, and its [`Span`] indexes that
//! same string, so `&input[span.start..span.end] == token.text` always holds,
//! including on multi-byte UTF-8 input.
//!
//! # Token shape
//!
//! A token is a maximal run of *word characters* (Unicode alphanumerics and
//! `_`), which may be joined by these connectors when a word character
//! immediately follows the connector:
//!
//! * `-` keeps standards IDs whole: `CVE-2026-18421`, `RFC-9110`
//! * `.` keeps dotted paths whole: `pkg.method`, `rfc9110.html`
//! * `::` keeps Rust paths whole: `std::mem::drop`
//!
//! An immediately following `()` is included, so `parseFlow()` is one token.
//! Leading and trailing punctuation (`.`, `,`, `*`, quotes, brackets, …) is
//! never part of a token.
//!
//! # Markdown context (line based, lightweight)
//!
//! * **Fenced code blocks**: a line indented at most 3 spaces that opens with
//!   3+ backticks or 3+ tildes. The block closes on a line with a run of the
//!   same character at least as long, followed only by whitespace. An unclosed
//!   fence runs to end of input. Fence delimiter lines, including the info
//!   string (e.g. `rust`), emit no tokens.
//! * **Headings**: ATX headings: at most 3 spaces of indent, 1–6 `#`, then a
//!   space, a tab, or end of line. Every token on a heading line is
//!   [`TokenContext::Heading`], including tokens inside inline code there,
//!   because `Heading` carries the highest boost.
//! * **Inline code**: a backtick run of length *n* opens a code span that
//!   closes at the next run of exactly *n* backticks **on the same line**.
//!   An unmatched run is literal text.
//! * Everything else is [`TokenContext::Body`].
//!
//! # Skipped Markdown syntax
//!
//! These regions emit no tokens; the text around them keeps its original
//! offsets because nothing is ever copied or rewritten:
//!
//! * HTML comments `<!-- … -->` outside fences, single- or multi-line.
//! * Reference-link definition lines (`[label]: url`, up to 3 spaces indent).
//! * Inline link destinations `](…)` and reference labels `][…]` in body text.
//! * Bare `http://` and `https://` URLs in body and heading text.
//! * mdBook directive lines (`{{#include …}}`) inside fenced code blocks.
//! * The hex digits of Unicode code points written as `U+10FFFF`.
//!
//! In body and heading text, symmetric `_` emphasis is trimmed from a token
//! (`_RAG_` → `RAG`, `__state_root__` → `state_root`); code keeps `__init__`.
//!
//! Both `\n` and `\r\n` line endings are supported.

use std::collections::BTreeMap;

use crate::types::{Span, Token, TokenContext};

/// Splits `input` into context-tagged tokens in ascending, non-overlapping
/// span order.
///
/// This function is infallible and deterministic, and runs in linear time
/// in the input length.
#[must_use]
pub fn tokenize(input: &str) -> Vec<Token<'_>> {
    let mut tokens = Vec::new();
    let mut open_fence: Option<Fence> = None;
    let mut in_html_comment = false;
    let mut line_start = 0usize;

    for line in input.split_inclusive('\n') {
        let content = strip_line_ending(line);
        let content_end = line_start + content.len();

        if let Some(fence) = open_fence {
            if fence.is_closed_by(content) {
                open_fence = None;
            } else if !is_mdbook_directive(content) {
                push_words(
                    input,
                    line_start,
                    content_end,
                    TokenContext::CodeFence,
                    &mut tokens,
                );
            }
        } else if in_html_comment {
            // Inside a multi-line comment: only text after `-->` is visible,
            // and it is plain inline text (no block structure mid-line).
            if let Some(close) = content.find("-->") {
                let visible = Visible {
                    input,
                    line_start,
                    content,
                    heading: false,
                };
                in_html_comment = visible.push(close + 3, &mut tokens);
            }
        } else if let Some(fence) = Fence::open(content) {
            open_fence = Some(fence);
        } else if !is_reference_definition(content) {
            let visible = Visible {
                input,
                line_start,
                content,
                heading: is_atx_heading(content),
            };
            in_html_comment = visible.push(0, &mut tokens);
        }

        line_start += line.len();
    }

    tokens
}

/// One non-fence line whose text outside HTML comments is tokenized.
struct Visible<'a, 'l> {
    input: &'a str,
    line_start: usize,
    content: &'l str,
    heading: bool,
}

impl<'a> Visible<'a, '_> {
    /// Tokenizes `content[from..]`, skipping `<!-- … -->` comments. Returns
    /// `true` if a comment opens on this line and is still open at its end.
    fn push(&self, from: usize, out: &mut Vec<Token<'a>>) -> bool {
        let mut pos = from;
        loop {
            let Some(rest) = self.content.get(pos..) else {
                return false;
            };
            let Some(open) = rest.find("<!--") else {
                self.emit(pos, self.content.len(), out);
                return false;
            };
            self.emit(pos, pos + open, out);
            let body = pos + open + 4;
            match self.content.get(body..).and_then(|r| r.find("-->")) {
                Some(close) => pos = body + close + 3,
                None => return true,
            }
        }
    }

    /// Tokenizes `content[from..to]` as heading or inline text.
    fn emit(&self, from: usize, to: usize, out: &mut Vec<Token<'a>>) {
        let (start, end) = (self.line_start + from, self.line_start + to);
        if self.heading {
            push_words(self.input, start, end, TokenContext::Heading, out);
        } else {
            push_inline(self.input, start, end, out);
        }
    }
}

/// `[label]: destination` with up to 3 spaces of indent. Footnote
/// definitions (`[^1]: …`) are prose and are not matched.
fn is_reference_definition(line: &str) -> bool {
    let Some(label) = strip_block_indent(line).and_then(|r| r.strip_prefix('[')) else {
        return false;
    };
    let Some(close) = label.find(']') else {
        return false;
    };
    !label.starts_with('^')
        && label.get(..close).is_some_and(|l| !l.trim().is_empty())
        && label.get(close + 1..).is_some_and(|r| r.starts_with(':'))
}

/// mdBook preprocessor directive line, e.g. `{{#include ../a.rs:anchor}}`.
fn is_mdbook_directive(line: &str) -> bool {
    let t = line.trim();
    t.starts_with("{{#") && t.ends_with("}}")
}

/// An open fenced code block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fence {
    marker: u8,
    len: usize,
}

impl Fence {
    /// Minimum number of fence markers.
    const MIN_LEN: usize = 3;

    /// Returns the fence opened by `line`, if any.
    fn open(line: &str) -> Option<Self> {
        let rest = strip_block_indent(line)?;
        let marker = match rest.as_bytes().first() {
            Some(&b @ (b'`' | b'~')) => b,
            _ => return None,
        };
        let len = leading_run(rest, marker);
        if len < Self::MIN_LEN {
            return None;
        }
        // CommonMark: a backtick fence's info string may not contain backticks
        // (otherwise the line is an inline code span, not a fence).
        if marker == b'`' && rest.as_bytes().iter().skip(len).any(|&b| b == b'`') {
            return None;
        }
        Some(Self { marker, len })
    }

    /// Returns `true` if `line` closes this fence.
    fn is_closed_by(self, line: &str) -> bool {
        let Some(rest) = strip_block_indent(line) else {
            return false;
        };
        let run = leading_run(rest, self.marker);
        run >= self.len
            && rest
                .get(run..)
                .is_some_and(|tail| tail.trim_matches([' ', '\t']).is_empty())
    }
}

/// Removes a trailing `\n` or `\r\n`.
fn strip_line_ending(line: &str) -> &str {
    let line = line.strip_suffix('\n').unwrap_or(line);
    line.strip_suffix('\r').unwrap_or(line)
}

/// Strips up to 3 leading spaces (Markdown block indentation). Returns `None`
/// if the line is indented 4+ spaces or starts with a tab.
fn strip_block_indent(line: &str) -> Option<&str> {
    let rest = line.trim_start_matches(' ');
    let indent = line.len() - rest.len();
    (indent <= 3 && !rest.starts_with('\t')).then_some(rest)
}

/// Number of leading bytes of `s` equal to the ASCII `marker`.
fn leading_run(s: &str, marker: u8) -> usize {
    s.bytes().take_while(|&b| b == marker).count()
}

/// Returns `true` if `line` is an ATX heading (`#` through `######`).
fn is_atx_heading(line: &str) -> bool {
    let Some(rest) = strip_block_indent(line) else {
        return false;
    };
    let hashes = leading_run(rest, b'#');
    (1..=6).contains(&hashes)
        && rest
            .get(hashes..)
            .is_some_and(|tail| tail.is_empty() || tail.starts_with([' ', '\t']))
}

/// Tokenizes `input[start..end]` (part of a non-heading, non-fence line),
/// splitting it into `Body` and `InlineCode` segments.
///
/// A backtick run opens a code span closed by the next run of exactly the
/// same length; an unmatched run is literal text. Runs are collected in one
/// pass and each run's next same-length run is found in one reverse pass, so
/// the whole line is processed in `O(L log R)` for `R` runs.
///
/// Backtick is ASCII and UTF-8 continuation bytes are always `>= 0x80`, so
/// byte-level scanning for backticks always lands on `char` boundaries.
fn push_inline<'a>(input: &'a str, start: usize, end: usize, out: &mut Vec<Token<'a>>) {
    let Some(line) = input.get(start..end) else {
        return;
    };
    let bytes = line.as_bytes();
    if !bytes.contains(&b'`') {
        push_body(input, start, end, out);
        return;
    }

    // (offset, length) of every maximal backtick run.
    let mut runs: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let run_start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            runs.push((run_start, i - run_start));
        } else {
            i += 1;
        }
    }

    // next_same_len[k]: index of the next run after k with the same length.
    let mut next_same_len: Vec<Option<usize>> = vec![None; runs.len()];
    let mut nearest: BTreeMap<usize, usize> = BTreeMap::new();
    for (k, &(_, len)) in runs.iter().enumerate().rev() {
        next_same_len[k] = nearest.insert(len, k);
    }

    let mut segment_start = 0usize;
    let mut k = 0usize;
    while k < runs.len() {
        let (open_start, open_len) = runs[k];
        let Some(m) = next_same_len[k] else {
            // Unmatched run: literal text that stays in the body segment;
            // backticks are not word characters, so they split tokens.
            k += 1;
            continue;
        };
        let (close_start, close_len) = runs[m];
        push_body(input, start + segment_start, start + open_start, out);
        push_words(
            input,
            start + open_start + open_len,
            start + close_start,
            TokenContext::InlineCode,
            out,
        );
        segment_start = close_start + close_len;
        k = m + 1;
    }

    push_body(input, start + segment_start, end, out);
}

/// Tokenizes a `Body` segment, skipping inline link destinations `](…)`
/// (balanced parentheses on this segment) and reference labels `][…]`.
fn push_body<'a>(input: &'a str, start: usize, end: usize, out: &mut Vec<Token<'a>>) {
    let Some(segment) = input.get(start..end) else {
        return;
    };
    if !segment.contains("](") && !segment.contains("][") {
        push_words(input, start, end, TokenContext::Body, out);
        return;
    }
    let bytes = segment.as_bytes();
    let close_paren = matching_close_parens(bytes);

    let mut emit_from = 0usize;
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let skip_to = if bytes[i] != b']' {
            None
        } else if bytes[i + 1] == b'(' {
            close_paren.get(i + 1).copied().flatten().map(|c| c + 1)
        } else if bytes[i + 1] == b'[' {
            bytes
                .get(i + 2..)
                .and_then(|r| r.iter().position(|&b| b == b']'))
                .map(|p| i + 2 + p + 1)
        } else {
            None
        };
        if let Some(resume) = skip_to {
            push_words(input, start + emit_from, start + i, TokenContext::Body, out);
            emit_from = resume;
            i = resume;
        } else {
            i += 1;
        }
    }
    push_words(input, start + emit_from, end, TokenContext::Body, out);
}

/// For each `(` in `bytes`, the index of its matching `)`, if balanced.
fn matching_close_parens(bytes: &[u8]) -> Vec<Option<usize>> {
    let mut matches = vec![None; bytes.len()];
    let mut stack: Vec<usize> = Vec::new();
    for (j, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => stack.push(j),
            b')' => {
                if let Some(open) = stack.pop() {
                    matches[open] = Some(j);
                }
            }
            _ => {}
        }
    }
    matches
}

/// Word characters: Unicode alphanumerics and `_`.
fn is_word_char(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

/// The `char` starting at byte `pos` of `s`, if `pos` is an in-bounds
/// `char` boundary.
fn char_at(s: &str, pos: usize) -> Option<char> {
    s.get(pos..)?.chars().next()
}

/// Returns `true` if a word character starts at byte `pos` of `s`.
fn word_char_at(s: &str, pos: usize) -> bool {
    char_at(s, pos).is_some_and(is_word_char)
}

/// Returns `true` if `input[start..end]` is the hex part of a Unicode code
/// point such as `U+10FFFF`: ASCII hex digits right after a standalone `U+`.
fn is_codepoint_hex(input: &str, start: usize, end: usize) -> bool {
    let (Some(before), Some(text)) = (input.get(..start), input.get(start..end)) else {
        return false;
    };
    let Some(prefix) = before.strip_suffix("U+") else {
        return false;
    };
    !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_hexdigit())
        && !prefix.chars().next_back().is_some_and(is_word_char)
}

/// Length in bytes of a bare `http://` or `https://` URL starting at `s`, if
/// at least one URL character follows `://`.
///
/// Stops before whitespace or common enclosing delimiters so surrounding prose
/// tokens keep their exact offsets.
fn bare_url_len(s: &str) -> Option<usize> {
    let prefix_len = if s
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        8
    } else if s
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        7
    } else {
        return None;
    };
    let rest = s.get(prefix_len..)?;
    let len = rest
        .char_indices()
        .find(|&(_, c)| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '`' | ')' | ']'))
        .map_or(rest.len(), |(idx, _)| idx);
    (len > 0).then_some(prefix_len + len)
}

/// Emits every token found in `input[start..end]` with the given context.
fn push_words<'a>(
    input: &'a str,
    start: usize,
    end: usize,
    context: TokenContext,
    out: &mut Vec<Token<'a>>,
) {
    let Some(segment) = input.get(start..end) else {
        return;
    };

    let mut pos = 0usize;
    while let Some(c) = char_at(segment, pos) {
        if !is_word_char(c) {
            pos += c.len_utf8();
            continue;
        }
        if matches!(context, TokenContext::Body | TokenContext::Heading)
            && let Some(url_len) = segment.get(pos..).and_then(bare_url_len)
        {
            pos += url_len;
            continue;
        }

        let token_start = pos;
        pos += c.len_utf8();
        loop {
            match char_at(segment, pos) {
                Some(c) if is_word_char(c) => pos += c.len_utf8(),
                Some('-' | '.') if word_char_at(segment, pos + 1) => pos += 1,
                Some(':')
                    if segment.get(pos..).is_some_and(|r| r.starts_with("::"))
                        && word_char_at(segment, pos + 2) =>
                {
                    pos += 2;
                }
                _ => break,
            }
        }
        if segment.get(pos..).is_some_and(|r| r.starts_with("()")) {
            pos += 2;
        }

        let (mut span_start, mut span_end) = (token_start, pos);
        if matches!(context, TokenContext::Body | TokenContext::Heading) {
            // Symmetric `_emphasis_` in prose; `_` is ASCII, so narrowing by
            // one byte stays on `char` boundaries.
            let b = segment.as_bytes();
            while span_start + 1 < span_end && b[span_start] == b'_' && b[span_end - 1] == b'_' {
                span_start += 1;
                span_end -= 1;
            }
            if span_start == span_end {
                continue;
            }
        }
        if is_codepoint_hex(input, start + span_start, start + span_end) {
            continue;
        }

        let span = Span::new(start + span_start, start + span_end);
        if let Some(text) = span.slice(input) {
            out.push(Token {
                text,
                span,
                context,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use TokenContext::{Body, CodeFence, Heading, InlineCode};

    /// Asserts every invariant a token stream must satisfy for `input`.
    fn assert_invariants(input: &str, tokens: &[Token<'_>]) {
        let mut prev_end = 0usize;
        for t in tokens {
            let Span { start, end } = t.span;
            assert!(start < end, "empty span {:?} in {input:?}", t.span);
            assert!(end <= input.len(), "span out of bounds {:?}", t.span);
            assert!(input.is_char_boundary(start), "start not on boundary");
            assert!(input.is_char_boundary(end), "end not on boundary");
            assert_eq!(&input[start..end], t.text, "span/text drift");
            assert!(start >= prev_end, "overlapping/unsorted tokens");
            assert!(
                !t.text.chars().any(char::is_whitespace),
                "whitespace inside token {:?}",
                t.text
            );
            // Tokens are maximal: never preceded directly by a word char,
            // apart from `_` emphasis markers trimmed from prose tokens.
            let before = input[..start].trim_end_matches('_').chars().next_back();
            assert!(
                !before.is_some_and(is_word_char),
                "token {:?} is not maximal on the left",
                t.text
            );
            prev_end = end;
        }
    }

    fn toks(input: &str) -> Vec<(&str, TokenContext)> {
        let tokens = tokenize(input);
        assert_invariants(input, &tokens);
        tokens.iter().map(|t| (t.text, t.context)).collect()
    }

    fn texts(input: &str) -> Vec<&str> {
        toks(input).into_iter().map(|(t, _)| t).collect()
    }

    // ---- basics -------------------------------------------------------

    #[test]
    fn empty_input_yields_no_tokens() {
        assert!(tokenize("").is_empty());
    }

    #[test]
    fn whitespace_and_punctuation_only_yield_no_tokens() {
        assert!(tokenize("  \n\t\r\n ... ,;!? -- :: () ** \n").is_empty());
        // `_` is a word character, but a bare `__` in prose is an empty
        // emphasis pair; in code it is kept.
        assert!(texts("__").is_empty());
        assert_eq!(texts("`__`"), vec!["__"]);
    }

    #[test]
    fn single_word_at_offset_zero() {
        let tokens = tokenize("hello");
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].text, "hello");
        assert_eq!(tokens[0].span, Span::new(0, 5));
        assert_eq!(tokens[0].context, Body);
    }

    #[test]
    fn sentence_offsets_are_exact() {
        let input = "The quick  brown\tfox";
        let spans: Vec<_> = tokenize(input).iter().map(|t| t.span).collect();
        assert_eq!(
            spans,
            vec![
                Span::new(0, 3),
                Span::new(4, 9),
                Span::new(11, 16),
                Span::new(17, 20),
            ]
        );
    }

    #[test]
    fn tokenize_is_deterministic() {
        let input = "# Head `x`\n```\ny\n```\nz café 🚀 parseFlow()";
        assert_eq!(tokenize(input), tokenize(input));
    }

    // ---- punctuation boundaries ----------------------------------------

    #[test]
    fn surrounding_punctuation_is_stripped() {
        assert_eq!(
            texts("Hello, world. (foo) [bar] {baz} \"qux\" 'quux' *em* **strong**!"),
            vec![
                "Hello", "world", "foo", "bar", "baz", "qux", "quux", "em", "strong"
            ]
        );
    }

    #[test]
    fn trailing_connectors_are_not_included() {
        assert_eq!(
            texts("drop. end- path:: x."),
            vec!["drop", "end", "path", "x"]
        );
        assert_eq!(texts("e.g. i.e."), vec!["e.g", "i.e"]);
    }

    #[test]
    fn hyphen_joins_standard_ids() {
        assert_eq!(
            texts("See CVE-2026-18421, RFC-9110 and CWE-79."),
            vec!["See", "CVE-2026-18421", "RFC-9110", "and", "CWE-79"]
        );
    }

    #[test]
    fn double_or_leading_connectors_split() {
        assert_eq!(texts("foo--bar"), vec!["foo", "bar"]);
        assert_eq!(texts("foo..bar"), vec!["foo", "bar"]);
        assert_eq!(texts("foo:bar"), vec!["foo", "bar"]);
        assert_eq!(texts("foo:::bar"), vec!["foo", "bar"]);
        assert_eq!(
            texts("-flag .hidden ::root"),
            vec!["flag", "hidden", "root"]
        );
    }

    #[test]
    fn rust_paths_and_dotted_paths_stay_whole() {
        assert_eq!(
            texts("std::mem::drop scratee_core::extract() pkg.method() a.b.c"),
            vec![
                "std::mem::drop",
                "scratee_core::extract()",
                "pkg.method()",
                "a.b.c"
            ]
        );
    }

    #[test]
    fn call_parens_are_only_attached_when_empty() {
        assert_eq!(texts("parseFlow()"), vec!["parseFlow()"]);
        assert_eq!(texts("parseFlow ()"), vec!["parseFlow"]);
        assert_eq!(texts("f(x)"), vec!["f", "x"]);
        assert_eq!(texts("f()()"), vec!["f()"]);
        assert_eq!(texts("parseFlow()."), vec!["parseFlow()"]);
    }

    #[test]
    fn underscores_are_word_chars() {
        assert_eq!(
            texts("ERR_CONNECTION_RESET state_root `__init__` HTTP_429"),
            vec!["ERR_CONNECTION_RESET", "state_root", "__init__", "HTTP_429"]
        );
        // In prose, a symmetric `__x__` is bold emphasis and is trimmed.
        assert_eq!(texts("__init__"), vec!["init"]);
    }

    #[test]
    fn markdown_link_and_url_split_sensibly() {
        // Link text is kept; the destination URL is skipped.
        let input = "[RFC-9110](https://httpwg.org/specs/rfc9110.html) next";
        assert_eq!(texts(input), vec!["RFC-9110", "next"]);
        let next = tokenize(input).into_iter().last();
        assert_eq!(next.map(|t| t.span.start), input.find("next"));
        // Bare http(s) URLs in prose are skipped without shifting later offsets.
        assert!(texts("https://httpwg.org/specs").is_empty());
        let bare = "See https://papers.ssrn.com/sol3/papers.cfm?abstract_id=3698410 and (http://eips.ethereum.org/EIPS/eip-1559) <https://example.org/café/foo_bar> RAG";
        let tokens = tokenize(bare);
        assert_invariants(bare, &tokens);
        let bare_texts: Vec<&str> = tokens.iter().map(|t| t.text).collect();
        assert_eq!(bare_texts, vec!["See", "and", "RAG"]);
        assert_eq!(tokens.last().map(|t| t.span.start), bare.find("RAG"));
        // URLs inside inline code or code fences are kept as code tokens.
        assert_eq!(
            toks("`https://example.org/foo_bar`"),
            vec![
                ("https", InlineCode),
                ("example.org", InlineCode),
                ("foo_bar", InlineCode),
            ]
        );
    }

    #[test]
    fn inline_link_destinations_are_skipped() {
        assert_eq!(
            texts("Use [PutObject](https://github.com/KaiserY/repo) now"),
            vec!["Use", "PutObject", "now"]
        );
        // Balanced parentheses inside the destination.
        assert_eq!(
            texts("[a](https://x.org/wiki/Foo_(bar)) tail"),
            vec!["a", "tail"]
        );
        // Unclosed destination is literal text.
        assert_eq!(texts("[a](oops b"), vec!["a", "oops", "b"]);
        // Inline code inside link text keeps its context.
        assert_eq!(
            toks("[`parseFlow()`](api.md#parse) x"),
            vec![("parseFlow()", InlineCode), ("x", Body)]
        );
        // Link destinations in inline code are code, not links.
        assert_eq!(
            toks("`[a](b_c)`"),
            vec![("a", InlineCode), ("b_c", InlineCode)]
        );
    }

    #[test]
    fn reference_links_and_definitions_are_skipped() {
        let input = "See [Appendix A][appendix_a] here.\n\n[appendix_a]: a.md\n   [x]: y\nend";
        assert_eq!(texts(input), vec!["See", "Appendix", "A", "here", "end"]);
        // Four spaces of indent is not a definition; footnotes are prose.
        assert_eq!(texts("    [x]: y"), vec!["x", "y"]);
        assert_eq!(texts("[^1]: note text"), vec!["1", "note", "text"]);
        // A definition-shaped line inside a fence is code.
        assert_eq!(
            toks("```\n[a]: b\n```"),
            vec![("a", CodeFence), ("b", CodeFence)]
        );
    }

    #[test]
    fn symmetric_underscore_emphasis_is_trimmed_in_prose() {
        let input = "_RAG_ and __state_root__ and _PutObject_ and _CVE-2026-18421_";
        assert_eq!(
            texts(input),
            vec![
                "RAG",
                "and",
                "state_root",
                "and",
                "PutObject",
                "and",
                "CVE-2026-18421"
            ]
        );
        let spans: Vec<_> = tokenize(input).iter().map(|t| t.span).collect();
        assert_eq!(spans[0], Span::new(1, 4));
        assert_eq!(texts("# _RAG_ guide"), vec!["RAG", "guide"]);
        // Asymmetric underscores are kept.
        assert_eq!(texts("_private snake_"), vec!["_private", "snake_"]);
        // Code keeps dunder names.
        assert_eq!(
            toks("call `__init__()` or __init__()"),
            vec![
                ("call", Body),
                ("__init__()", InlineCode),
                ("or", Body),
                ("__init__()", Body),
            ]
        );
        assert_eq!(toks("```\n__init__\n```"), vec![("__init__", CodeFence)]);
    }

    #[test]
    fn single_line_html_comments_are_skipped() {
        let input = "before <!-- hidden secret --> after";
        assert_eq!(texts(input), vec!["before", "after"]);
        let after = tokenize(input).into_iter().last();
        assert_eq!(after.map(|t| t.span.start), input.find("after"));
        assert_eq!(texts("a<!---->b <!-- x --> c"), vec!["a", "b", "c"]);
        assert_eq!(
            toks("# Title <!-- note --> `code`"),
            vec![("Title", Heading), ("code", Heading)]
        );
    }

    #[test]
    fn multi_line_html_comments_are_skipped() {
        let input =
            "café <!-- start\n```\nhidden # x\n-->🚀 naïve\r\n<!--\r\nmore\r\n--> tail `x`\r\nend";
        let tokens = tokenize(input);
        assert_invariants(input, &tokens);
        let got: Vec<_> = tokens.iter().map(|t| (t.text, t.context)).collect();
        assert_eq!(
            got,
            vec![
                ("café", Body),
                ("naïve", Body),
                ("tail", Body),
                ("x", InlineCode),
                ("end", Body),
            ]
        );
        let naive = tokens.iter().find(|t| t.text == "naïve").map(|t| t.span);
        let at = input.find("naïve");
        assert_eq!(naive.map(|s| s.start), at);
        // An unclosed comment hides the rest of the input.
        assert_eq!(texts("a <!-- open\nb\nc"), vec!["a"]);
        // Comment markers inside a fence are code.
        assert_eq!(texts("```\n<!-- kept -->\n```"), vec!["kept"]);
    }

    #[test]
    fn mdbook_directives_in_fences_are_skipped() {
        let input = "```rust\n{{#rustdoc_include ../a.rs:inside_for}}\n  {{#include b.rs:first_arm}}  \nlet x = 1;\n```";
        assert_eq!(texts(input), vec!["let", "x", "1"]);
        // Outside a fence the line is ordinary text.
        assert_eq!(texts("{{#include a}}"), vec!["include", "a"]);
    }

    #[test]
    fn unicode_codepoint_hex_is_skipped() {
        let input = "range U+D7FF to U+10FFFF and U+E000.";
        assert_eq!(texts(input), vec!["range", "U", "to", "U", "and", "U"]);
        // Only standalone `U+` with pure hex digits.
        assert_eq!(texts("XU+D7FF"), vec!["XU", "D7FF"]);
        assert_eq!(texts("U+ZZ"), vec!["U", "ZZ"]);
        assert_eq!(texts("U+D7FF_x"), vec!["U", "D7FF_x"]);
    }

    #[test]
    fn many_distinct_unmatched_backtick_runs_are_linear() {
        let mut input = String::new();
        for len in 1..=100 {
            input.push_str(&"`".repeat(len));
            input.push_str(" w ");
        }
        while input.len() < 60_000 {
            input.push_str("tail word ");
        }
        let started = std::time::Instant::now();
        let tokens = tokenize(&input);
        let elapsed = started.elapsed();
        assert_invariants(&input, &tokens);
        assert!(tokens.iter().all(|t| t.context == Body));
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "took {elapsed:?}"
        );
    }

    // ---- headings ------------------------------------------------------

    #[test]
    fn atx_headings_levels_one_through_six() {
        for level in 1..=6 {
            let input = format!("{} Title here", "#".repeat(level));
            assert_eq!(
                toks(&input),
                vec![("Title", Heading), ("here", Heading)],
                "level {level}"
            );
        }
    }

    #[test]
    fn seven_hashes_is_not_a_heading() {
        assert_eq!(toks("####### Nope"), vec![("Nope", Body)]);
    }

    #[test]
    fn hash_without_space_is_not_a_heading() {
        assert_eq!(toks("#hashtag"), vec![("hashtag", Body)]);
    }

    #[test]
    fn heading_indent_rules() {
        assert_eq!(toks("   ## Indented"), vec![("Indented", Heading)]);
        assert_eq!(toks("    ## Code"), vec![("Code", Body)]);
        assert_eq!(toks("#\tTabbed"), vec![("Tabbed", Heading)]);
        assert!(toks("#").is_empty());
    }

    #[test]
    fn heading_with_closing_hashes_and_inline_code() {
        assert_eq!(
            toks("## Use `retryWithBackoff()` now ##"),
            vec![
                ("Use", Heading),
                ("retryWithBackoff()", Heading),
                ("now", Heading)
            ]
        );
    }

    #[test]
    fn heading_context_is_per_line() {
        assert_eq!(
            toks("# Title\nbody text"),
            vec![("Title", Heading), ("body", Body), ("text", Body)]
        );
    }

    // ---- inline code ---------------------------------------------------

    #[test]
    fn single_backtick_inline_code() {
        assert_eq!(
            toks("call `parseFlow()` then `BM25` ok"),
            vec![
                ("call", Body),
                ("parseFlow()", InlineCode),
                ("then", Body),
                ("BM25", InlineCode),
                ("ok", Body),
            ]
        );
    }

    #[test]
    fn double_backtick_span_may_contain_single_backtick() {
        assert_eq!(
            toks("a ``foo ` bar`` b"),
            vec![
                ("a", Body),
                ("foo", InlineCode),
                ("bar", InlineCode),
                ("b", Body),
            ]
        );
    }

    #[test]
    fn unmatched_backtick_is_literal() {
        assert_eq!(
            toks("an `open span"),
            vec![("an", Body), ("open", Body), ("span", Body)]
        );
        assert_eq!(toks("``mismatch`"), vec![("mismatch", Body)]);
    }

    #[test]
    fn inline_code_does_not_cross_lines() {
        assert_eq!(
            toks("start `abc\ndef` end"),
            vec![("start", Body), ("abc", Body), ("def", Body), ("end", Body)]
        );
    }

    #[test]
    fn adjacent_inline_code_and_empty_spans() {
        assert_eq!(
            toks("`a``b` `` x"),
            // The run after `a` is two backticks, so the single-backtick
            // opener closes after `b`; the lone `` run is literal.
            vec![("a", InlineCode), ("b", InlineCode), ("x", Body)]
        );
    }

    #[test]
    fn word_touching_backtick_splits() {
        assert_eq!(
            toks("pre`code`post"),
            vec![("pre", Body), ("code", InlineCode), ("post", Body)]
        );
    }

    // ---- fenced code blocks --------------------------------------------

    #[test]
    fn backtick_fence_contents_are_code_fence() {
        let input = "before\n```rust\nlet max_retry = 1;\n```\nafter";
        assert_eq!(
            toks(input),
            vec![
                ("before", Body),
                ("let", CodeFence),
                ("max_retry", CodeFence),
                ("1", CodeFence),
                ("after", Body),
            ]
        );
    }

    #[test]
    fn fence_info_string_is_not_tokenized() {
        assert!(!texts("```rust ignore\nx\n```").contains(&"rust"));
    }

    #[test]
    fn tilde_fences() {
        assert_eq!(
            toks("~~~\ncode\n~~~\nprose"),
            vec![("code", CodeFence), ("prose", Body)]
        );
    }

    #[test]
    fn closing_fence_must_be_at_least_as_long() {
        let input = "````\na\n```\nb\n`````\nc";
        assert_eq!(
            toks(input),
            vec![("a", CodeFence), ("b", CodeFence), ("c", Body)]
        );
    }

    #[test]
    fn closing_fence_must_use_same_marker() {
        let input = "```\na\n~~~\nb\n```\nc";
        assert_eq!(
            toks(input),
            vec![("a", CodeFence), ("b", CodeFence), ("c", Body)]
        );
    }

    #[test]
    fn closing_fence_with_trailing_text_does_not_close() {
        let input = "```\na\n``` nope\nb\n```\nc";
        assert_eq!(
            toks(input),
            vec![
                ("a", CodeFence),
                ("nope", CodeFence),
                ("b", CodeFence),
                ("c", Body)
            ]
        );
    }

    #[test]
    fn unclosed_fence_runs_to_end_of_input() {
        assert_eq!(
            toks("```\nx\n# not heading\ny"),
            vec![
                ("x", CodeFence),
                ("not", CodeFence),
                ("heading", CodeFence),
                ("y", CodeFence),
            ]
        );
    }

    #[test]
    fn headings_and_backticks_inside_fence_are_code() {
        assert_eq!(
            toks("```\n# comment `x`\n```"),
            vec![("comment", CodeFence), ("x", CodeFence)]
        );
    }

    #[test]
    fn indented_fences() {
        assert_eq!(
            toks("   ```\na\n   ```\nb"),
            vec![("a", CodeFence), ("b", Body)]
        );
        // Four spaces is an indented code block, not a fence.
        assert_eq!(toks("    ```\na"), vec![("a", Body)]);
    }

    #[test]
    fn two_backticks_are_not_a_fence() {
        assert_eq!(toks("``\na"), vec![("a", Body)]);
    }

    #[test]
    fn backtick_fence_info_with_backtick_is_inline_code() {
        // CommonMark: "```a`" is not a fence opener.
        assert_eq!(toks("```a```\nb"), vec![("a", InlineCode), ("b", Body)]);
    }

    #[test]
    fn multiple_fences_in_sequence() {
        let input = "```\na\n```\nmid\n~~~\nb\n~~~\nend";
        assert_eq!(
            toks(input),
            vec![
                ("a", CodeFence),
                ("mid", Body),
                ("b", CodeFence),
                ("end", Body),
            ]
        );
    }

    // ---- line endings ----------------------------------------------------

    #[test]
    fn crlf_line_endings() {
        let input = "# Head\r\nbody `code`\r\n```\r\nfenced\r\n```\r\ntail\r\n";
        assert_eq!(
            toks(input),
            vec![
                ("Head", Heading),
                ("body", Body),
                ("code", InlineCode),
                ("fenced", CodeFence),
                ("tail", Body),
            ]
        );
        let tail = tokenize(input).into_iter().last();
        assert_eq!(tail.map(|t| t.span.start), input.find("tail"));
    }

    #[test]
    fn heading_with_only_crlf_after_hashes() {
        assert_eq!(toks("##\r\nx"), vec![("x", Body)]);
    }

    // ---- multi-byte UTF-8 ---------------------------------------------

    #[test]
    fn accented_words_have_exact_byte_spans() {
        let input = "café résumé naïve";
        let tokens = tokenize(input);
        assert_invariants(input, &tokens);
        let spans: Vec<_> = tokens.iter().map(|t| (t.text, t.span)).collect();
        assert_eq!(
            spans,
            vec![
                ("café", Span::new(0, 5)),
                ("résumé", Span::new(6, 14)),
                ("naïve", Span::new(15, 21)),
            ]
        );
    }

    #[test]
    fn emoji_is_a_separator_and_does_not_shift_offsets() {
        let input = "🚀rocket 🚀 `BM25`🚀parseFlow()";
        let tokens = tokenize(input);
        assert_invariants(input, &tokens);
        let got: Vec<_> = tokens
            .iter()
            .map(|t| (t.text, t.span.start, t.context))
            .collect();
        assert_eq!(
            got,
            vec![
                ("rocket", 4, Body),
                ("BM25", 17, InlineCode),
                ("parseFlow()", 26, Body),
            ]
        );
    }

    #[test]
    fn cjk_and_other_scripts() {
        let input = "日本語 テスト Ελληνικά кириллица `ошибка_код`";
        assert_eq!(
            toks(input),
            vec![
                ("日本語", Body),
                ("テスト", Body),
                ("Ελληνικά", Body),
                ("кириллица", Body),
                ("ошибка_код", InlineCode),
            ]
        );
    }

    #[test]
    fn multibyte_neighbours_of_connectors() {
        // `→` (3 bytes) and em dash `—` are separators, not connectors.
        assert_eq!(
            texts("Handling → Retries — v2 é-è x::ÿ"),
            vec!["Handling", "Retries", "v2", "é-è", "x::ÿ"]
        );
    }

    #[test]
    fn multibyte_heading_and_fence() {
        let input = "# Ünïcödé — 🚀 `naïve`\n```\nlet café = \"🚀\";\n```";
        assert_eq!(
            toks(input),
            vec![
                ("Ünïcödé", Heading),
                ("naïve", Heading),
                ("let", CodeFence),
                ("café", CodeFence),
            ]
        );
    }

    #[test]
    fn combining_marks_and_zero_width_chars_keep_boundaries() {
        // Decomposed "é" (e + U+0301), ZWJ emoji sequence, BOM, NBSP.
        let input = "\u{feff}cafe\u{301} 👩\u{200d}💻dev a\u{a0}b";
        let tokens = tokenize(input);
        assert_invariants(input, &tokens);
        assert!(tokens.iter().any(|t| t.text == "dev"));
    }

    // ---- invariant / property-style test -------------------------------

    /// Tiny deterministic PRNG (no extra dependencies).
    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 >> 33
        }
    }

    #[test]
    fn invariants_hold_on_generated_markdown() {
        const PIECES: &[&str] = &[
            "a",
            "Z",
            "_",
            "9",
            "é",
            "ï",
            "🚀",
            "日",
            "\u{301}",
            "-",
            ".",
            ":",
            "::",
            "()",
            "(",
            ")",
            "`",
            "``",
            "```",
            "~~~",
            "#",
            "# ",
            "###### ",
            " ",
            "   ",
            "\t",
            "\n",
            "\r\n",
            "\r",
            ",",
            "*",
            "**",
            "[",
            "]",
            "/",
            "\"",
            "'",
            "→",
            "CVE-2026-1",
            "std::mem",
            "parseFlow()",
            "ERR_X",
            "<!--",
            "-->",
            "](",
            "][",
            "]: ",
            "U+",
            "{{#x}}",
        ];
        let mut rng = Lcg(0x5c7a_7ee0);
        for _ in 0..3_000 {
            let len = (rng.next() % 40) as usize;
            let mut input = String::new();
            for _ in 0..len {
                input.push_str(PIECES[(rng.next() as usize) % PIECES.len()]);
            }
            let first = tokenize(&input);
            assert_invariants(&input, &first);
            assert_eq!(first, tokenize(&input), "non-deterministic on {input:?}");
        }
    }
}
