//! Pre-extraction normalization of raw page text.
//!
//! Normalization runs **before** term extraction, so every `Span` in a
//! [`crate::PdfPageResult`] indexes into the *normalized* page text (see
//! [`crate::read_pdf_text`]), never into an intermediate buffer.
//!
//! Passes, in order (each can be turned off in [`NormalizeOptions`]):
//!
//! 1. **Line endings:** `\r\n` and lone `\r` become `\n`.
//! 2. **Control characters:** `\0` and other non-printable control
//!    characters are removed; whitespace controls such as form feed become a
//!    space. `\n` and `\t` are kept (and `\r` while pass 1 is off).
//! 3. **Wrapped identifiers:** a technical identifier split at a line break
//!    right after a `-` or `_` is rejoined, e.g. `CVE-2026-\n18421` becomes
//!    `CVE-2026-18421` and `ERR_CONNECTION_\nRESET` becomes
//!    `ERR_CONNECTION_RESET`. Prose hyphenation such as `well-\nknown` is
//!    left alone. A break is `\n`, optionally preceded by `\r`, so this pass
//!    also works while pass 1 is off.
//!
//! Every pass only cuts at ASCII bytes, so multi-byte UTF-8 characters are
//! never split, and every pass runs in linear time.

use serde::{Deserialize, Serialize};

/// Which normalization passes to run. All are enabled by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)] // Independent on/off switches.
pub struct NormalizeOptions {
    /// Convert `\r\n` and lone `\r` to `\n`.
    pub normalize_line_endings: bool,
    /// Remove `\0` and other non-printable control characters.
    pub strip_control_chars: bool,
    /// Rejoin identifiers wrapped across lines after a `-` or `_`.
    pub rejoin_wrapped_identifiers: bool,
}

impl Default for NormalizeOptions {
    fn default() -> Self {
        Self {
            normalize_line_endings: true,
            strip_control_chars: true,
            rejoin_wrapped_identifiers: true,
        }
    }
}

impl NormalizeOptions {
    /// Options with every pass disabled: text is used exactly as decoded.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            normalize_line_endings: false,
            strip_control_chars: false,
            rejoin_wrapped_identifiers: false,
        }
    }
}

/// Applies the enabled passes of `options` to `text`.
#[must_use]
pub fn normalize_text(text: &str, options: &NormalizeOptions) -> String {
    let mut out = text.to_owned();
    if options.normalize_line_endings {
        out = normalize_line_endings(&out);
    }
    if options.strip_control_chars {
        out = strip_control_chars(&out, !options.normalize_line_endings);
    }
    if options.rejoin_wrapped_identifiers {
        out = rejoin_wrapped_identifiers(&out);
    }
    out
}

/// `\r\n` and lone `\r` become `\n`.
fn normalize_line_endings(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// Removes non-printable control characters. Whitespace controls other than
/// `\n` and `\t` (form feed, vertical tab, NEL) become a single space so the
/// words on either side stay separate.
fn strip_control_chars(text: &str, keep_cr: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' | '\t' => out.push(c),
            '\r' if keep_cr => out.push(c),
            c if c.is_control() && c.is_whitespace() => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Longest identifier fragment [`is_wrapped_fragment`] looks at. Real CVE
/// IDs and error codes are far shorter; the cap keeps chains of joins (such
/// as `"A_\n"` repeated) linear instead of rescanning an ever-growing run.
pub const MAX_FRAGMENT_BYTES: usize = 128;

/// Rejoins identifiers that a line break split right after `-` or `_`.
///
/// At each `\n`, the text before it (minus trailing spaces, tabs and `\r`)
/// must end in a wrapped identifier fragment (see [`is_wrapped_fragment`])
/// and the next line (minus leading spaces/tabs) must start with an ASCII
/// letter or digit. The break and the surrounding horizontal whitespace are
/// then removed.
///
/// Each `\n` costs at most the whitespace around it plus
/// [`MAX_FRAGMENT_BYTES`], so the pass is linear in the input length.
fn rejoin_wrapped_identifiers(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    // `text[copied..]` has not been appended to `out` yet.
    let mut copied = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\n' {
            i += 1;
            continue;
        }
        out.push_str(&text[copied..i]);
        copied = i;

        let head_len = out.trim_end_matches([' ', '\t', '\r']).len();
        let mut next = i + 1;
        while next < bytes.len() && matches!(bytes[next], b' ' | b'\t') {
            next += 1;
        }
        let continues = bytes.get(next).is_some_and(u8::is_ascii_alphanumeric);
        if continues && is_wrapped_fragment(&out[..head_len]) {
            // All cut points are ASCII, so these are char boundaries.
            out.truncate(head_len);
            copied = next;
            i = next;
        } else {
            i += 1;
        }
    }
    out.push_str(&text[copied..]);
    out
}

/// Whether `head` ends with the first half of a wrapped technical identifier.
///
/// The fragment is the longest ASCII `[A-Za-z0-9_-]` suffix of `head`. It
/// must be at most [`MAX_FRAGMENT_BYTES`] long, start with a letter or digit
/// (so `_RAG_` and `__init__` are not joined), and have a letter or digit
/// right before its final `-` or `_` (so `HTTP--` and `ERR__` are not).
/// Then:
///
/// * ending in `_`: any such fragment (`ERR_RETRY_`, `max_retry_`);
/// * ending in `-`: its first `-`-separated segment must be two or more
///   uppercase ASCII letters (`CVE-2026-`, `EIP-`, `GHSA-jfh8-`), so ordinary
///   hyphenated prose (`well-`) is not joined.
fn is_wrapped_fragment(head: &str) -> bool {
    let bytes = head.as_bytes();
    let is_part = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    // Look back at most one byte past the cap: finding no delimiter there
    // means the fragment is too long.
    let window = bytes.len().saturating_sub(MAX_FRAGMENT_BYTES + 1);
    let start = match bytes[window..].iter().rposition(|&b| !is_part(b)) {
        Some(p) => window + p + 1,
        None if window == 0 => 0,
        None => return false,
    };
    let fragment = &bytes[start..];
    if fragment.len() > MAX_FRAGMENT_BYTES {
        return false;
    }
    let (Some(&first), [.., before_last, last]) = (fragment.first(), fragment) else {
        return false;
    };
    if !first.is_ascii_alphanumeric() || !before_last.is_ascii_alphanumeric() {
        return false;
    }
    match last {
        b'_' => true,
        b'-' => fragment
            .split(|&b| b == b'-')
            .next()
            .is_some_and(|prefix| prefix.len() >= 2 && prefix.iter().all(u8::is_ascii_uppercase)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn norm(text: &str) -> String {
        normalize_text(text, &NormalizeOptions::default())
    }

    #[test]
    fn crlf_and_lone_cr_become_lf() {
        assert_eq!(norm("a\r\nb\rc\n"), "a\nb\nc\n");
        let keep = NormalizeOptions {
            normalize_line_endings: false,
            ..NormalizeOptions::default()
        };
        assert_eq!(normalize_text("a\r\nb", &keep), "a\r\nb");
    }

    #[test]
    fn control_chars_are_stripped_or_spaced() {
        assert_eq!(norm("C\0V\0E"), "CVE");
        assert_eq!(norm("a\u{1}b\u{7f}c\u{9b}d"), "abcd");
        assert_eq!(
            norm("page\u{c}two\u{b}three\u{85}four"),
            "page two three four"
        );
        assert_eq!(norm("tab\tkept"), "tab\tkept");
        assert_eq!(norm("\0"), "");
    }

    #[test]
    fn rejoins_wrapped_identifiers() {
        assert_eq!(norm("see CVE-2026-\n18421 now"), "see CVE-2026-18421 now");
        assert_eq!(norm("EIP-\n8037"), "EIP-8037");
        assert_eq!(norm("ERR_RETRY_\nEXHAUSTED"), "ERR_RETRY_EXHAUSTED");
        assert_eq!(norm("ERR_CONNECTION_\nRESET"), "ERR_CONNECTION_RESET");
        assert_eq!(norm("max_retry_\ncount"), "max_retry_count");
        assert_eq!(norm("GHSA-jfh8-\nc2jp-5v3q"), "GHSA-jfh8-c2jp-5v3q");
    }

    #[test]
    fn rejoin_tolerates_horizontal_whitespace_and_crlf() {
        assert_eq!(norm("CVE-2026- \t\r\n   18421"), "CVE-2026-18421");
        assert_eq!(norm("x ERR_A_  \n  B y"), "x ERR_A_B y");
    }

    #[test]
    fn rejoins_chains_across_several_lines() {
        assert_eq!(norm("ERR_A_\nB_\nC"), "ERR_A_B_C");
        assert_eq!(norm("CVE-\n2026-\n18421"), "CVE-2026-18421");
    }

    #[test]
    fn leaves_prose_and_paragraph_breaks_alone() {
        for text in [
            "a well-\nknown fix",
            "X-\n1",
            "-\nfoo",
            "_\nfoo",
            "CVE-2026-\n\n18421",
            "CVE-2026-\n(18421)",
            "ERR_\n",
            "end of line\nnext",
            "café-\nau-lait",
        ] {
            assert_eq!(norm(text), text, "{text:?}");
        }
    }

    #[test]
    fn multibyte_text_is_never_split() {
        let text = "café → CVE-2026-\n18421 — résumé ERR_X_\nY 🚀";
        assert_eq!(norm(text), "café → CVE-2026-18421 — résumé ERR_X_Y 🚀");
        assert_eq!(norm("é_\nx"), "é_\nx");
        assert_eq!(norm("→ERR_\nX"), "→ERR_X");
    }

    #[test]
    fn rejects_fragments_without_alphanumeric_edges() {
        for text in [
            "_RAG_\nnext",
            "__init__\nfoo",
            "HTTP--\nfoo",
            "ERR__\nX",
            "-ERR_\nX",
            "x _\ny",
        ] {
            assert_eq!(norm(text), text, "{text:?}");
        }
        assert_eq!(norm("A_\nB"), "A_B");
        assert_eq!(norm("9-\n1"), "9-\n1");
    }

    #[test]
    fn rejoins_crlf_breaks_when_line_endings_are_kept() {
        let keep_cr = NormalizeOptions {
            normalize_line_endings: false,
            ..NormalizeOptions::default()
        };
        assert_eq!(
            normalize_text("CVE-2026-\r\n18421", &keep_cr),
            "CVE-2026-18421"
        );
        assert_eq!(
            normalize_text("ERR_A_ \r\n B and\r\nnext", &keep_cr),
            "ERR_A_B and\r\nnext"
        );
    }

    #[test]
    fn fragment_length_is_capped() {
        let fits = format!("{}_", "A".repeat(MAX_FRAGMENT_BYTES - 1));
        assert_eq!(norm(&format!("x {fits}\ny")), format!("x {fits}y"));
        let too_long = format!("{}_", "A".repeat(MAX_FRAGMENT_BYTES));
        let text = format!("x {too_long}\ny");
        assert_eq!(norm(&text), text);
        // Same at the very start of the text (no delimiter before it).
        assert_eq!(norm(&format!("{fits}\ny")), format!("{fits}y"));
        assert_eq!(norm(&format!("{too_long}\ny")), format!("{too_long}\ny"));
    }

    #[test]
    fn chained_joins_stop_at_the_cap() {
        let text = "A_\n".repeat(1_000);
        let out = norm(&text);
        assert!(
            out.split('\n')
                .all(|line| line.len() <= MAX_FRAGMENT_BYTES + 2)
        );
        assert_eq!(out.replace('\n', ""), text.replace('\n', ""));
    }

    #[test]
    fn passes_can_be_disabled() {
        let text = "CVE-2026-\r\n18421\0";
        assert_eq!(normalize_text(text, &NormalizeOptions::none()), text);
        let no_rejoin = NormalizeOptions {
            rejoin_wrapped_identifiers: false,
            ..NormalizeOptions::default()
        };
        assert_eq!(normalize_text(text, &no_rejoin), "CVE-2026-\n18421");
    }

    #[test]
    fn empty_and_whitespace_input() {
        assert_eq!(norm(""), "");
        assert_eq!(norm("\r\n\r\n"), "\n\n");
        assert_eq!(norm("  \n\t"), "  \n\t");
    }
}
