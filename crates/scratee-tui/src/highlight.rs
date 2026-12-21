//! Splitting a line of source text into highlighted segments by exact UTF-8
//! byte spans.
//!
//! Spans are byte offsets into the whole text, and a line is a slice of it
//! that starts at a known offset. Every cut goes through [`str::get`], so a
//! span that is out of range or not on a `char` boundary never panics: the
//! line is then shown without highlighting.

use std::borrow::Cow;

use scratee_core::Span;

/// How a segment is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// Ordinary text.
    Plain,
    /// The selected occurrence.
    Current,
    /// Another occurrence of the selected term.
    Other,
}

/// Splits `line`, which starts at byte `line_start` of its text, into
/// segments: the parts covered by `current` and `others` are marked, the rest
/// is [`Mark::Plain`]. Spans are clipped to the line; overlapping spans keep
/// the first, with `current` winning ties.
///
/// If any cut would fall outside the line or inside a character, the whole
/// line comes back as one plain segment.
#[must_use]
pub fn segments<'a>(
    line: &'a str,
    line_start: usize,
    current: Option<Span>,
    others: &[Span],
) -> Vec<(&'a str, Mark)> {
    let line_end = line_start.saturating_add(line.len());
    let clip = |span: Span| -> Option<(usize, usize)> {
        let start = span.start.max(line_start);
        let end = span.end.min(line_end);
        (start < end).then(|| (start - line_start, end - line_start))
    };

    let mut marks: Vec<(usize, usize, Mark)> = current
        .and_then(clip)
        .map(|(s, e)| (s, e, Mark::Current))
        .into_iter()
        .chain(
            others
                .iter()
                .filter(|span| Some(**span) != current)
                .filter_map(|&span| clip(span))
                .map(|(s, e)| (s, e, Mark::Other)),
        )
        .collect();
    // `Current` sorts before `Other` at the same start (stable sort).
    marks.sort_by_key(|&(start, _, _)| start);

    let mut out = Vec::with_capacity(marks.len() * 2 + 1);
    let mut pos = 0;
    for (start, end, mark) in marks {
        if start < pos {
            continue;
        }
        let (Some(before), Some(hit)) = (line.get(pos..start), line.get(start..end)) else {
            return vec![(line, Mark::Plain)];
        };
        if !before.is_empty() {
            out.push((before, Mark::Plain));
        }
        out.push((hit, mark));
        pos = end;
    }
    match line.get(pos..) {
        Some("") => {}
        Some(rest) => out.push((rest, Mark::Plain)),
        None => return vec![(line, Mark::Plain)],
    }
    out
}

/// Drops the first `skip` characters of a segment list (for horizontal
/// scrolling), keeping each segment's mark.
#[must_use]
pub fn skip_chars<'a>(segments: &[(&'a str, Mark)], skip: usize) -> Vec<(&'a str, Mark)> {
    let mut left = skip;
    let mut out = Vec::with_capacity(segments.len());
    for &(text, mark) in segments {
        if left == 0 {
            out.push((text, mark));
            continue;
        }
        match text.char_indices().nth(left) {
            Some((byte, _)) => {
                if let Some(rest) = text.get(byte..) {
                    out.push((rest, mark));
                }
                left = 0;
            }
            None => left -= text.chars().count(),
        }
    }
    out
}

/// Character column of byte `offset` in `line`, or `None` if `offset` is
/// not a `char` boundary of it.
#[must_use]
pub fn char_column(line: &str, offset: usize) -> Option<usize> {
    line.get(..offset).map(|prefix| prefix.chars().count())
}

/// Characters to skip so that a match at columns `[start, end)` is visible
/// in `width` columns: none if it already fits, otherwise just enough to
/// show its end plus a small margin (keeping as much text before it as
/// possible), and never past its start.
#[must_use]
pub fn horizontal_offset(start: usize, end: usize, width: usize) -> usize {
    if end <= width {
        return 0;
    }
    let margin = (width / 4).min(8);
    (end + margin).saturating_sub(width).min(start)
}

/// `text` made safe to draw: tabs become four spaces and other control
/// characters a space, so they cannot move the cursor or break alignment.
#[must_use]
pub fn display_text(text: &str) -> Cow<'_, str> {
    if !text.chars().any(char::is_control) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        match c {
            '\t' => out.push_str("    "),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span_of(text: &str, needle: &str) -> Span {
        let start = text.find(needle).unwrap_or_else(|| panic!("{needle}"));
        Span::new(start, start + needle.len())
    }

    #[test]
    fn marks_current_and_other_hits() {
        let line = "foo ERR_X bar ERR_X";
        let first = span_of(line, "ERR_X");
        let second = Span::new(14, 19);
        let segs = segments(line, 0, Some(first), &[first, second]);
        assert_eq!(
            segs,
            vec![
                ("foo ", Mark::Plain),
                ("ERR_X", Mark::Current),
                (" bar ", Mark::Plain),
                ("ERR_X", Mark::Other),
            ]
        );
    }

    #[test]
    fn multi_byte_text_highlights_exact_bytes() {
        // 2-, 3- and 4-byte characters before, between and after the hit.
        let text = "première ligne\nÜñï — 🚀 `ECONNREFUSED` ✓ fin";
        let span = span_of(text, "ECONNREFUSED");
        let line_start = text.find('\n').unwrap_or(0) + 1;
        let line = &text[line_start..];
        let segs = segments(line, line_start, Some(span), &[]);
        assert_eq!(
            segs,
            vec![
                ("Üñï — 🚀 `", Mark::Plain),
                ("ECONNREFUSED", Mark::Current),
                ("` ✓ fin", Mark::Plain),
            ]
        );
        let joined: String = segs.iter().map(|s| s.0).collect();
        assert_eq!(joined, line);
        // Byte and char columns differ on this line.
        let byte_col = span.start - line_start;
        assert_eq!(char_column(line, byte_col), Some(9));
        assert_ne!(byte_col, 9);
    }

    #[test]
    fn spans_inside_a_character_fall_back_to_plain() {
        let line = "café ERR";
        // Byte 4 is inside the two-byte `é`.
        let segs = segments(line, 0, Some(Span::new(4, 8)), &[]);
        assert_eq!(segs, vec![(line, Mark::Plain)]);
        let segs = segments(line, 0, Some(Span::new(1, 4)), &[]);
        assert_eq!(segs, vec![(line, Mark::Plain)]);
        assert_eq!(char_column(line, 4), None);
    }

    #[test]
    fn out_of_range_and_foreign_spans_are_ignored() {
        let line = "abc";
        assert_eq!(
            segments(line, 10, Some(Span::new(0, 5)), &[Span::new(99, 120)]),
            vec![(line, Mark::Plain)]
        );
        assert_eq!(
            segments(line, 0, Some(Span::new(usize::MAX - 1, usize::MAX)), &[]),
            vec![(line, Mark::Plain)]
        );
        // Inverted span.
        assert_eq!(
            segments(line, 0, Some(Span::new(2, 1)), &[]),
            vec![(line, Mark::Plain)]
        );
        assert!(segments("", 0, Some(Span::new(0, 3)), &[]).is_empty());
    }

    #[test]
    fn spans_running_past_the_line_are_clipped() {
        let segs = segments("tail ERR", 100, Some(Span::new(105, 120)), &[]);
        assert_eq!(segs, vec![("tail ", Mark::Plain), ("ERR", Mark::Current)]);
    }

    #[test]
    fn overlapping_spans_keep_current() {
        let segs = segments(
            "abcdef",
            0,
            Some(Span::new(1, 4)),
            &[Span::new(1, 3), Span::new(2, 5)],
        );
        assert_eq!(
            segs,
            vec![
                ("a", Mark::Plain),
                ("bcd", Mark::Current),
                ("ef", Mark::Plain)
            ]
        );
    }

    #[test]
    fn skipping_chars_respects_boundaries_and_marks() {
        let segs = vec![
            ("éé", Mark::Plain),
            ("🚀X", Mark::Current),
            ("z", Mark::Plain),
        ];
        assert_eq!(skip_chars(&segs, 0), segs);
        assert_eq!(
            skip_chars(&segs, 3),
            vec![("X", Mark::Current), ("z", Mark::Plain)]
        );
        assert_eq!(
            skip_chars(&segs, 2),
            vec![("🚀X", Mark::Current), ("z", Mark::Plain)]
        );
        assert!(skip_chars(&segs, 99).is_empty());
    }

    #[test]
    fn horizontal_offset_keeps_match_visible() {
        assert_eq!(horizontal_offset(5, 10, 40), 0);
        assert_eq!(horizontal_offset(0, 40, 40), 0);
        // End plus a 7-column margin lands at the right edge.
        assert_eq!(horizontal_offset(100, 112, 30), 89);
        assert_eq!(horizontal_offset(70, 75, 61), 22);
        // A match wider than the pane starts at its first column.
        assert_eq!(horizontal_offset(3, 50, 10), 3);
        assert_eq!(horizontal_offset(10, 20, 0), 10);
    }

    #[test]
    fn display_text_neutralizes_control_characters() {
        assert!(matches!(display_text("plain ✓"), Cow::Borrowed(_)));
        assert_eq!(display_text("a\tb\u{1b}[31mc\r"), "a    b [31mc ");
    }

    /// Every span over every char boundary of a multi-byte line either
    /// highlights exactly that slice or falls back; it never panics and the
    /// segments always rebuild the line.
    #[test]
    fn exhaustive_spans_never_panic_or_drift() {
        let text = "x\né🚀 — Ünï ✓ `E0382`\n";
        let line_start = 2;
        let line = text.get(line_start..text.len() - 1).unwrap_or_default();
        for start in 0..=text.len() + 2 {
            for end in start..=text.len() + 2 {
                let span = Span::new(start, end);
                let segs = segments(line, line_start, Some(span), &[span]);
                let joined: String = segs.iter().map(|s| s.0).collect();
                assert_eq!(joined, line, "{span:?}");
                if let Some((hit, _)) = segs.iter().find(|s| s.1 == Mark::Current) {
                    let s = start.max(line_start);
                    let e = end.min(line_start + line.len());
                    assert_eq!(Some(*hit), text.get(s..e), "{span:?}");
                }
            }
        }
    }
}
