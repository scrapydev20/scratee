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
//! 4. **LaTeX small caps:** PDFs typeset with small caps (USENIX, ACM, SOSP
//!    and OSDI bibliographies and headings) often extract as a full-size
//!    capital, a space, and the small capitals: `O NGARO`, `L ISKOV`,
//!    `E UROSYS`. Left alone, the tails (`NGARO`, `ISKOV`, `UROSYS`) look
//!    like acronyms. The pass rejoins `<capital> <2+ capitals>` into title
//!    case (`Ongaro`, `Liskov`, `Eurosys`); see [`small_caps_split_len`] for
//!    the guards that keep `A TCP`, `I O` and `C API` intact.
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
    /// Rejoin LaTeX small-caps words split after their first letter
    /// (`O NGARO` becomes `Ongaro`).
    #[serde(default = "enabled")]
    pub rejoin_small_caps: bool,
}

/// Serde default for passes added after the first release.
const fn enabled() -> bool {
    true
}

impl Default for NormalizeOptions {
    fn default() -> Self {
        Self {
            normalize_line_endings: true,
            strip_control_chars: true,
            rejoin_wrapped_identifiers: true,
            rejoin_small_caps: true,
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
            rejoin_small_caps: false,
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
    if options.rejoin_small_caps {
        out = rejoin_small_caps(&out);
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

/// Uppercase fragments never rejoined with a preceding capital, because
/// `<letter> <fragment>` is far more often real text than a small-caps
/// split: `C API`, `A GPU`, `X ML`. Sorted for `binary_search`.
const KEEP_SEPARATE: &[&[u8]] = &[
    b"ABI", b"API", b"AWS", b"CLI", b"CPU", b"CSS", b"CSV", b"CUDA", b"DNS", b"FFI", b"GPU",
    b"GUI", b"HTML", b"HTTP", b"HTTPS", b"IDE", b"ISA", b"JSON", b"JVM", b"LLVM", b"ML", b"OS",
    b"PDF", b"RAM", b"REST", b"RPC", b"SDK", b"SIMD", b"SQL", b"SSD", b"SSH", b"TCP", b"TLS",
    b"TPU", b"UDP", b"UI", b"URI", b"URL", b"VM", b"XML", b"YAML",
];

/// Rejoins LaTeX small-caps words that PDF text extraction split after
/// their first letter: `O NGARO` becomes `Ongaro`, `E UROSYS` becomes
/// `Eurosys`. Linear: every byte is looked at a bounded number of times.
///
/// Only ASCII bytes are cut or rewritten (the space is dropped and the
/// fragment lowercased in place), so multi-byte characters are never split.
fn rejoin_small_caps(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    // `text[copied..]` has not been appended to `out` yet.
    let mut copied = 0;
    let mut i = 0;
    while i < bytes.len() {
        let Some(len) = small_caps_split_len(bytes, i) else {
            i += 1;
            continue;
        };
        // The capital at `i`, then the fragment without the space.
        out.push_str(text.get(copied..=i).unwrap_or_default());
        let fragment = text.get(i + 2..i + 2 + len).unwrap_or_default();
        out.push_str(&fragment.to_ascii_lowercase());
        i += 2 + len;
        copied = i;
    }
    out.push_str(text.get(copied..).unwrap_or_default());
    out
}

/// Whether ASCII byte `b` can be part of a word: a letter, digit, `_`, or
/// any byte of a multi-byte UTF-8 character.
const fn is_wordish(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

/// If `b[i..]` is a small-caps split, the length of its uppercase fragment
/// (the part after the space).
///
/// A split is a standalone ASCII capital, exactly one space, then a word of
/// 2+ ASCII capitals: `O NGARO`. The capital must not follow a word
/// character, `.`, `-`, `'` or `/` (so `U.S. NAVY` and `x-A BC` are left
/// alone), and the fragment must end the word (not followed by a word
/// character or `-`). The fragment must not be in [`KEEP_SEPARATE`].
///
/// `A` and `I` are also English words and common acronym prefixes
/// (`A TCP`, `A GPU`, `I O`), so after them the fragment must have at least
/// 4 letters and either be followed by citation punctuation `, X.`
/// (`A GRAWAL , M.`) or have 5+ letters with at least one vowel in three
/// (`I NTRODUCTION`).
#[must_use]
pub fn small_caps_split_len(b: &[u8], i: usize) -> Option<usize> {
    let initial = *b.get(i)?;
    if !initial.is_ascii_uppercase() || b.get(i + 1) != Some(&b' ') {
        return None;
    }
    if let Some(&prev) = i.checked_sub(1).and_then(|p| b.get(p))
        && (is_wordish(prev) || matches!(prev, b'.' | b'-' | b'\'' | b'/'))
    {
        return None;
    }
    let start = i + 2;
    let len = b
        .get(start..)?
        .iter()
        .take_while(|c| c.is_ascii_uppercase())
        .count();
    if len < 2 {
        return None;
    }
    let end = start + len;
    if b.get(end).is_some_and(|&c| is_wordish(c) || c == b'-') {
        return None;
    }
    let fragment = b.get(start..end)?;
    if KEEP_SEPARATE.binary_search(&fragment).is_ok() {
        return None;
    }
    if matches!(initial, b'A' | b'I') {
        let vowels = fragment
            .iter()
            .filter(|c| matches!(c, b'A' | b'E' | b'I' | b'O' | b'U'))
            .count();
        let word_tail = len >= 5 && vowels * 3 >= len && len - vowels >= 2;
        if len < 4 || !(citation_follows(b, end) || word_tail) {
            return None;
        }
    }
    Some(len)
}

/// Whether `b[at..]` starts with bibliography punctuation after a surname:
/// optional spaces, `,`, optional spaces, a capital initial and `.`
/// (`" , M."`, `", J."`).
fn citation_follows(b: &[u8], at: usize) -> bool {
    let rest = b.get(at..).unwrap_or_default();
    let skip = |r: &[u8]| r.iter().take_while(|&&c| c == b' ').count();
    let r = rest.get(skip(rest)..).unwrap_or_default();
    let Some(r) = r.strip_prefix(b",") else {
        return false;
    };
    let r = r.get(skip(r)..).unwrap_or_default();
    matches!(r, [c, b'.', ..] if c.is_ascii_uppercase())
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
    fn rejoins_latex_small_caps_splits() {
        assert_eq!(
            norm("O NGARO , D., AND O USTERHOUT , J. In Proc. E UROSYS"),
            "Ongaro , D., AND Ousterhout , J. In Proc. Eurosys"
        );
        for (split, joined) in [
            ("L ISKOV", "Liskov"),
            ("R UMBLE", "Rumble"),
            ("P OWELL", "Powell"),
            ("H UANG", "Huang"),
            ("D OUCEUR", "Douceur"),
            ("B OLOSKY", "Bolosky"),
            ("M ORARU", "Moraru"),
            ("C HAIKEN", "Chaiken"),
            ("L AMPORT", "Lamport"),
            ("W ANG", "Wang"),
            ("K IM", "Kim"),
        ] {
            assert_eq!(norm(split), joined, "{split}");
            assert_eq!(
                norm(&format!("[3] {split}, X.")),
                format!("[3] {joined}, X.")
            );
        }
    }

    #[test]
    fn small_caps_guard_a_and_i() {
        // Citation punctuation or a long word tail allows the merge.
        assert_eq!(norm("A GRAWAL , M. K."), "Agrawal , M. K.");
        assert_eq!(norm("AND A GRAWAL, M."), "AND Agrawal, M.");
        assert_eq!(norm("1 I NTRODUCTION"), "1 Introduction");
        // Real acronyms after the article `A` or the pronoun `I` stay.
        for text in [
            "A TCP connection",
            "A GPU kernel",
            "A RPC",
            "I O",
            "I/O and A I",
            "A DRAM bank",
            "A HTTPS proxy",
            "A JSON body",
            "A REST call",
            "A NVME drive",
            "I MPLS",
        ] {
            assert_eq!(norm(text), text, "{text:?}");
        }
    }

    #[test]
    fn small_caps_leave_other_text_alone() {
        for text in [
            "the C API and C FFI",
            "U.S. NAVY",
            "x-A BC",
            "O N",
            "O NGAROx",
            "O NGARO_x",
            "O NGARO-x",
            "O  NGARO",
            "Ö NGARO",
            "éO NGARO",
            "AB CD",
            "a BC",
            "O Ngaro",
            "O\nNGARO",
        ] {
            assert_eq!(norm(text), text, "{text:?}");
        }
        let off = NormalizeOptions {
            rejoin_small_caps: false,
            ..NormalizeOptions::default()
        };
        assert_eq!(normalize_text("O NGARO", &off), "O NGARO");
    }

    #[test]
    fn small_caps_keep_multibyte_text_intact() {
        let text = "Café → O NGARO — résumé 🚀 L ISKOV ü";
        assert_eq!(norm(text), "Café → Ongaro — résumé 🚀 Liskov ü");
        assert_eq!(norm("→O NGARO"), "→O NGARO");
        assert_eq!(norm("— O NGARO"), "— Ongaro");
    }

    #[test]
    fn options_deserialize_without_small_caps_field() {
        let json = r#"{"normalize_line_endings":true,"strip_control_chars":true,"rejoin_wrapped_identifiers":true}"#;
        let options: NormalizeOptions =
            serde_json::from_str(json).unwrap_or(NormalizeOptions::none());
        assert_eq!(options, NormalizeOptions::default());
    }

    #[test]
    fn empty_and_whitespace_input() {
        assert_eq!(norm(""), "");
        assert_eq!(norm("\r\n\r\n"), "\n\n");
        assert_eq!(norm("  \n\t"), "  \n\t");
    }
}
