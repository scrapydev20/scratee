//! Drawing the explorer: header, ranked terms, source context, footer and
//! the key help.
//!
//! Colors are foreground-only (plus reverse video for selection), so the
//! terminal's own background and theme show through. With colors off
//! (`NO_COLOR`, `--color never`), bold, dim, reverse and underline carry the
//! same distinctions.

use std::ffi::OsStr;

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, Clear, Paragraph, Row, Table, Wrap};
use scratee_core::TermKind;

use crate::app::{App, KINDS, Mode, Sort, context_window, kind_name};
use crate::highlight::{self, Mark};
use crate::source::{Document, Format, Occurrence, Term};

const CORAL: Color = Color::Indexed(203);
const AMBER: Color = Color::Indexed(214);
const CYAN: Color = Color::Indexed(80);
const BLUE: Color = Color::Indexed(110);
const SLATE: Color = Color::Indexed(103);
const GREEN: Color = Color::Indexed(114);
const MUTED: Color = Color::DarkGray;

/// Below this size only a "window too small" note is drawn.
pub const MIN_WIDTH: u16 = 30;
/// Below this size only a "window too small" note is drawn.
pub const MIN_HEIGHT: u16 = 6;
/// From this width the panes sit side by side; below it they stack.
pub const SIDE_BY_SIDE_WIDTH: u16 = 72;
/// Terms pane widths below this drop the `kind` and `score` columns.
const COMPACT_TABLE_WIDTH: u16 = 46;

/// `--color` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorChoice {
    /// Color unless `NO_COLOR` is set and not empty; a `CLICOLOR_FORCE`
    /// other than `0` forces it on.
    Auto,
    /// Always color.
    Always,
    /// Never color.
    Never,
}

/// Whether to draw with colors, given `--color` and the `NO_COLOR` and
/// `CLICOLOR_FORCE` variables (the same rules as the `scratee` CLI).
#[must_use]
pub fn color_enabled(
    choice: ColorChoice,
    no_color: Option<&OsStr>,
    clicolor_force: Option<&OsStr>,
) -> bool {
    match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => {
            clicolor_force.is_some_and(|v| v != "0") || no_color.is_none_or(OsStr::is_empty)
        }
    }
}

/// Foreground color for a term kind.
#[must_use]
pub const fn kind_color(kind: TermKind) -> Color {
    match kind {
        TermKind::ErrorCode | TermKind::InfraState => CORAL,
        TermKind::CveId => AMBER,
        TermKind::StandardId | TermKind::Protocol | TermKind::Identifier | TermKind::CliFlag => {
            CYAN
        }
        TermKind::FunctionSymbol | TermKind::ConfigKey => BLUE,
        TermKind::Acronym | TermKind::TechnicalPhrase => SLATE,
    }
}

/// Styles for one frame, in color or monochrome.
#[derive(Debug, Clone, Copy)]
struct Palette {
    color: bool,
}

impl Palette {
    /// `color` as foreground, or no style without colors.
    fn fg(self, color: Color) -> Style {
        if self.color {
            Style::new().fg(color)
        } else {
            Style::new()
        }
    }

    /// Borders, line numbers and hints.
    fn muted(self) -> Style {
        if self.color {
            Style::new().fg(MUTED)
        } else {
            Style::new().add_modifier(Modifier::DIM)
        }
    }

    /// Something to notice (failure lines, errors, the hit gutter).
    fn alert(self, color: Color) -> Style {
        if self.color {
            Style::new().fg(color)
        } else {
            Style::new().add_modifier(Modifier::BOLD)
        }
    }

    fn kind(self, kind: TermKind) -> Style {
        self.fg(kind_color(kind))
    }

    fn bold() -> Style {
        Style::new().add_modifier(Modifier::BOLD)
    }
}

fn digits(n: usize) -> usize {
    n.checked_ilog10().map_or(1, |d| d as usize + 1)
}

fn to_u16(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}

/// Draws the whole explorer into `frame`.
pub fn draw(frame: &mut Frame<'_>, app: &mut App) {
    let p = Palette { color: app.color() };
    let area = frame.area();
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        let note = Paragraph::new(format!(
            "window too small ({}×{}); need {MIN_WIDTH}×{MIN_HEIGHT} · q quits",
            area.width, area.height
        ))
        .wrap(Wrap { trim: true });
        frame.render_widget(note, area);
        return;
    }
    let [header, body, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Fill(1),
        Constraint::Length(1),
    ])
    .areas(area);
    draw_header(frame, header, app, p);
    if app.zoomed() {
        app.context_height = body.height.saturating_sub(2) as usize;
        draw_context(frame, body, app, p);
    } else {
        let [terms, context] = if area.width >= SIDE_BY_SIDE_WIDTH {
            Layout::horizontal([Constraint::Percentage(38), Constraint::Percentage(62)]).areas(body)
        } else {
            Layout::vertical([Constraint::Percentage(45), Constraint::Percentage(55)]).areas(body)
        };
        app.context_height = context.height.saturating_sub(2) as usize;
        draw_terms(frame, terms, app, p);
        draw_context(frame, context, app, p);
    }
    draw_footer(frame, footer, app, p);
    if app.help_open() {
        draw_help(frame, area, app, p);
    }
}

fn draw_header(frame: &mut Frame<'_>, area: Rect, app: &App, p: Palette) {
    let doc = app.doc();
    let source = app.source();
    let sep = || Span::styled(" · ", p.muted());
    let mut spans = vec![
        Span::styled(" scratee ", Palette::bold()),
        Span::styled(
            highlight::display_text(&source.display_name()).into_owned(),
            Palette::bold(),
        ),
        sep(),
        Span::raw(source.format().label()),
    ];
    let implied = if source.format() == Format::Log {
        scratee_core::profile::LOGS
    } else {
        scratee_core::profile::DEFAULT_TECH
    };
    if doc.profile != implied {
        spans.push(Span::styled(format!(" ({})", doc.profile), p.muted()));
    }
    spans.extend([sep(), Span::raw(doc.extent.clone()), sep()]);
    let total = doc.terms.len();
    let terms = if app.is_narrowed() {
        format!("{}/{total} terms", app.visible().len())
    } else {
        crate::source::plural(total, "term")
    };
    spans.push(Span::raw(terms));
    if app.options().focus_failures {
        spans.extend([sep(), Span::styled("focus-failures", p.alert(AMBER))]);
    }
    if let (Some(baseline), Some(new)) = (app.baseline(), app.new_term_count()) {
        spans.extend([
            sep(),
            Span::styled(
                format!("vs {}: ", highlight::display_text(baseline.name())),
                p.muted(),
            ),
            Span::styled(
                format!("{new} new"),
                p.alert(CORAL).add_modifier(Modifier::BOLD),
            ),
        ]);
    }
    frame.render_widget(Line::from(spans), area);
}

/// ` sort: count · hidden: acronym ` when either is not the default.
fn list_settings(app: &App) -> Option<String> {
    let mut parts = Vec::new();
    if app.sort() != Sort::Score {
        parts.push(format!("sort: {}", app.sort().label()));
    }
    if !app.hidden_kinds().is_empty() {
        let names: Vec<&str> = app.hidden_kinds().iter().map(|&k| kind_name(k)).collect();
        parts.push(format!("hidden: {}", names.join(", ")));
    }
    if app.new_only() {
        parts.push("new only".to_owned());
    }
    (!parts.is_empty()).then(|| format!(" {} ", parts.join(" · ")))
}

fn draw_terms(frame: &mut Frame<'_>, area: Rect, app: &mut App, p: Palette) {
    let mut block = Block::bordered()
        .border_style(p.muted())
        .title(Span::styled(" terms ", Palette::bold()));
    if !app.filter().is_empty() || app.mode() == Mode::Filter {
        block = block.title(Span::styled(
            format!("/{} ", highlight::display_text(app.filter())),
            p.alert(AMBER),
        ));
    }
    if let Some(settings) = list_settings(app) {
        block = block.title_bottom(Line::styled(settings, p.muted()));
    }
    if app.visible().is_empty() {
        let message = if app.doc().terms.is_empty() {
            if app.options().focus_failures {
                "no terms (no failure lines?)"
            } else {
                "no terms"
            }
        } else if app.filter().is_empty() {
            if app.new_only() && app.hidden_kinds().is_empty() {
                "nothing new since the baseline · b lists all terms"
            } else {
                "every listed kind is hidden · 1–6 show kinds"
            }
        } else {
            "no terms match the filter · Esc clears it"
        };
        frame.render_widget(Paragraph::new(message).style(p.muted()).block(block), area);
        return;
    }

    let doc = app.doc();
    // The `base` column needs 5 more columns before the full layout fits.
    let full_width = COMPACT_TABLE_WIDTH + if app.baseline().is_some() { 5 } else { 0 };
    let compact = area.width.saturating_sub(2) < full_width;
    let rank_w = to_u16(digits(doc.terms.len()));
    let count_w = to_u16(
        app.visible()
            .iter()
            .filter_map(|&i| doc.terms.get(i))
            .map(|t| digits(t.count))
            .max()
            .unwrap_or(1)
            .max("count".len()),
    );
    // With a baseline: a `base` column (its count, or `new`), or a `+`
    // marker before the term in the compact layout.
    let baseline = app.baseline();
    let base_w = to_u16(
        baseline
            .map(|b| {
                app.visible()
                    .iter()
                    .filter_map(|&i| doc.terms.get(i))
                    .filter_map(|t| b.count(t))
                    .map(digits)
                    .max()
                    .unwrap_or(1)
                    .max("base".len())
            })
            .unwrap_or(0),
    );
    let new_style = p.alert(CORAL).add_modifier(Modifier::BOLD);
    let rows: Vec<Row<'_>> = app
        .visible()
        .iter()
        .filter_map(|&i| Some((i, doc.terms.get(i)?)))
        .map(|(i, t)| {
            let term = highlight::display_text(&t.term).into_owned();
            let mut cells = vec![Cell::from(format!("{}", i + 1)).style(p.muted())];
            let base = baseline.map(|b| b.count(t));
            if compact {
                if base.is_some() {
                    cells.push(match base {
                        Some(None) => Cell::from("+").style(new_style),
                        _ => Cell::from(" "),
                    });
                }
                cells.push(Cell::from(term).style(p.kind(t.kind)));
            } else {
                cells.extend([
                    Cell::from(term),
                    Cell::from(kind_name(t.kind)).style(p.kind(t.kind)),
                    Cell::from(format!("{:.3}", t.score)),
                ]);
            }
            cells.push(Cell::from(format!("{:>w$}", t.count, w = count_w as usize)));
            if !compact {
                match base {
                    Some(Some(n)) => cells
                        .push(Cell::from(format!("{n:>w$}", w = base_w as usize)).style(p.muted())),
                    Some(None) => cells.push(Cell::from("new").style(new_style)),
                    None => {}
                }
            }
            Row::new(cells)
        })
        .collect();
    let mut header = vec!["#"];
    let mut widths = vec![Constraint::Length(rank_w)];
    if compact {
        if baseline.is_some() {
            header.push("");
            widths.push(Constraint::Length(1));
        }
        header.push("term");
        widths.push(Constraint::Fill(1));
    } else {
        header.extend(["term", "kind", "score"]);
        widths.extend([
            Constraint::Fill(1),
            Constraint::Length(15),
            Constraint::Length(5),
        ]);
    }
    header.push("count");
    widths.push(Constraint::Length(count_w));
    if !compact && baseline.is_some() {
        header.push("base");
        widths.push(Constraint::Length(base_w));
    }
    let header = Row::new(header);
    let table = Table::new(rows, widths)
        .header(header.style(p.muted()))
        .block(block)
        .row_highlight_style(Style::new().add_modifier(Modifier::REVERSED | Modifier::BOLD));
    frame.render_stateful_widget(table, area, &mut app.table);
}

fn draw_context(frame: &mut Frame<'_>, area: Rect, app: &App, p: Palette) {
    let block = Block::bordered().border_style(p.muted());
    let (Some(term), Some(occ)) = (app.selected_term(), app.current_occurrence()) else {
        let message = if app.selected_term().is_some() {
            "no occurrences"
        } else {
            "select a term to see where it occurs"
        };
        let block = block.title(" context ");
        frame.render_widget(Paragraph::new(message).style(p.muted()).block(block), area);
        return;
    };
    let doc = app.doc();
    let Some(text) = doc.texts.get(occ.text) else {
        frame.render_widget(Paragraph::new("text unavailable").block(block), area);
        return;
    };
    let hit_line = text.line_index(occ.span.start);
    let page = text.page().map_or_default(|p| format!("p.{p} · "));
    let scrolled = if app.context_scroll() == 0 {
        ""
    } else {
        " · scrolled"
    };
    let block = block
        .title(Span::styled(
            format!(" {} ", highlight::display_text(&term.term)),
            p.kind(term.kind).add_modifier(Modifier::BOLD),
        ))
        .title_top(
            Line::from(format!(
                " {page}hit {}/{} · line {}{scrolled} ",
                app.occurrence_index() + 1,
                term.occurrences.len(),
                text.line_number(hit_line)
            ))
            .right_aligned(),
        )
        .title_bottom(Line::from({
            let mut parts = vec![Span::styled(
                format!(
                    " {} · score {:.3} · {}× ",
                    kind_name(term.kind),
                    term.score,
                    term.count
                ),
                p.muted(),
            )];
            match app.baseline().map(|b| b.count(term)) {
                Some(Some(n)) => parts.push(Span::styled(format!("· baseline {n}× "), p.muted())),
                Some(None) => parts.push(Span::styled(
                    "· new since baseline ",
                    p.alert(CORAL).add_modifier(Modifier::BOLD),
                )),
                None => {}
            }
            parts
        }));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let lines = context_lines(doc, term, occ, inner, app.context_scroll(), p);
    frame.render_widget(Paragraph::new(lines), inner);
}

/// The lines of `term`'s text around `occ` that fit in `area` (moved by
/// `scroll` lines), each with a line number and gutter, the hit highlighted
/// and the term's other occurrences underlined. Long lines scroll so the hit
/// stays visible; lines that fit are not moved.
fn context_lines<'a>(
    doc: &'a Document,
    term: &Term,
    occ: Occurrence,
    area: Rect,
    scroll: isize,
    p: Palette,
) -> Vec<Line<'a>> {
    let height = area.height as usize;
    let Some(text) = doc.texts.get(occ.text) else {
        return Vec::new();
    };
    if height == 0 || area.width == 0 {
        return Vec::new();
    }
    let hit_line = text.line_index(occ.span.start);
    let (first, last) = context_window(hit_line, text.line_count(), height, scroll);
    let number_w = (first..last)
        .map(|i| digits(text.line_number(i)))
        .max()
        .unwrap_or(1);
    let text_w = (area.width as usize).saturating_sub(number_w + 3);

    // Scroll horizontally so the hit is visible on long lines.
    let skip = text.line(hit_line).map_or(0, |(start, line)| {
        let rel_start = occ.span.start.saturating_sub(start);
        let rel_end = occ.span.end.saturating_sub(start).min(line.len());
        match (
            highlight::char_column(line, rel_start),
            highlight::char_column(line, rel_end),
        ) {
            (Some(s), Some(e)) => highlight::horizontal_offset(s, e, text_w),
            _ => 0,
        }
    });

    let others: Vec<scratee_core::Span> = term
        .occurrences
        .iter()
        .filter(|o| o.text == occ.text)
        .map(|o| o.span)
        .collect();
    let current_style = p
        .fg(AMBER)
        .add_modifier(Modifier::REVERSED | Modifier::BOLD);
    let other_style = p.kind(term.kind).add_modifier(Modifier::UNDERLINED);

    (first..last)
        .filter_map(|i| {
            let (start, line) = text.line(i)?;
            let number = text.line_number(i);
            let number_style = if doc.is_failure_line(number) {
                p.alert(CORAL)
            } else {
                p.muted()
            };
            let mut spans = vec![Span::styled(format!("{number:>number_w$} "), number_style)];
            spans.push(if i == hit_line {
                Span::styled("┃ ", p.alert(AMBER))
            } else {
                Span::styled("│ ", p.muted())
            });
            let segments = highlight::segments(line, start, Some(occ.span), &others);
            // Only lines too long to fit move; the others are shown whole.
            let segments = if skip == 0 || line.chars().nth(text_w).is_none() {
                segments
            } else if line.chars().nth(skip).is_some() {
                spans.push(Span::styled("…", p.muted()));
                highlight::skip_chars(&segments, skip + 1)
            } else {
                Vec::new()
            };
            spans.extend(segments.into_iter().map(|(part, mark)| {
                let style = match mark {
                    Mark::Plain => Style::new(),
                    Mark::Current => current_style,
                    Mark::Other => other_style,
                };
                Span::styled(highlight::display_text(part).into_owned(), style)
            }));
            Some(Line::from(spans))
        })
        .collect()
}

fn draw_footer(frame: &mut Frame<'_>, area: Rect, app: &App, p: Palette) {
    let key = |k: &'static str| Span::styled(k, Palette::bold());
    let desc = |d: &'static str| Span::styled(d, p.muted());
    let line = if app.mode() == Mode::Filter {
        Line::from(vec![
            Span::styled(" /", p.alert(AMBER).add_modifier(Modifier::BOLD)),
            Span::raw(highlight::display_text(app.filter()).into_owned()),
            Span::styled("▏", p.alert(AMBER)),
            desc("  "),
            key("Enter"),
            desc(" confirm · "),
            key("Esc"),
            desc(" clear · "),
            key("↑/↓"),
            desc(" move"),
        ])
    } else {
        let mut spans = Vec::new();
        if let Some(status) = app.status() {
            let style = if status.is_error {
                p.alert(CORAL)
            } else {
                p.fg(GREEN)
            };
            spans.push(Span::styled(
                format!(" {} ", highlight::display_text(&status.text)),
                style,
            ));
            spans.push(desc("│"));
        }
        spans.extend([desc(" "), key("j/k"), desc(" navigate · ")]);
        if app.zoomed() {
            spans.extend([
                key("J/K"),
                desc(" scroll · "),
                key("Enter"),
                desc(" back · "),
            ]);
        } else {
            spans.extend([key("/"), desc(" filter · ")]);
        }
        if app.source().format() == Format::Log {
            spans.extend([key("f"), desc(" focus-failures · ")]);
        }
        if app.baseline().is_some() {
            spans.extend([key("b"), desc(" new only · ")]);
        }
        spans.extend([
            key("n/N"),
            desc(" next/prev hit · "),
            key("e"),
            desc(" export JSON · "),
            key("?"),
            desc(" help · "),
            key("q"),
            desc(" quit"),
        ]);
        Line::from(spans)
    };
    frame.render_widget(line, area);
}

/// Key help rows: `(keys, what they do)`; an empty `keys` starts a section.
const HELP: &[(&str, &str)] = &[
    ("", "Terms"),
    ("j / k   ↓ / ↑", "move the selection"),
    ("PgDn / PgUp", "move 10 rows"),
    ("g / G   Home / End", "first / last term"),
    ("/", "filter as you type · Enter keeps · Esc clears"),
    ("s", "sort: score → count → first seen"),
    ("b", "only terms new since --baseline"),
    ("", "Source"),
    ("n / N   → / ←", "next / previous hit"),
    ("J / K", "scroll one line"),
    ("Ctrl-d / Ctrl-u", "scroll half a page"),
    ("Enter", "full-screen source (Enter or Esc to return)"),
    ("", "Other"),
    ("f", "focus-failures: failure lines ± 3 (.log)"),
    ("e", "export listed terms to <stem>.scratee.json"),
    ("Esc", "back: full screen → filter → quit"),
    ("q   Ctrl-C", "quit"),
];

fn draw_help(frame: &mut Frame<'_>, area: Rect, app: &App, p: Palette) {
    let key_w = HELP
        .iter()
        .map(|(k, _)| k.chars().count())
        .max()
        .unwrap_or(0);
    let mut lines: Vec<Line<'_>> = Vec::new();
    for &(keys, what) in HELP {
        if keys.is_empty() {
            if !lines.is_empty() {
                lines.push(Line::raw(""));
            }
            lines.push(Line::styled(what, Palette::bold()));
        } else {
            lines.push(Line::from(vec![
                Span::styled(format!("  {keys:<key_w$}  "), Palette::bold()),
                Span::raw(what),
            ]));
        }
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled("Kinds (1–6 hide or show)", Palette::bold()));
    for (n, &kind) in (1..).zip(KINDS.iter()) {
        let shown = !app.hidden_kinds().contains(&kind);
        lines.push(Line::from(vec![
            Span::styled(format!("  {n}  "), Palette::bold()),
            Span::styled(if shown { "● " } else { "○ " }, p.kind(kind)),
            Span::styled(kind_name(kind), p.kind(kind)),
            Span::styled(if shown { "" } else { "  hidden" }, p.muted()),
        ]));
    }

    let width = to_u16(key_w + 52).min(area.width);
    let height = to_u16(lines.len() + 2).min(area.height);
    let popup = Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    };
    let block = Block::bordered()
        .border_style(p.muted())
        .title(Span::styled(" keys ", Palette::bold()))
        .title_bottom(Line::styled(" any key closes ", p.muted()).right_aligned());
    frame.render_widget(Clear, popup);
    frame.render_widget(Paragraph::new(lines).block(block), popup);
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;
    use scratee_core::Extractor;

    use super::*;
    use crate::source::{Options, Source};

    fn app(path: &str, format: Format, text: &str) -> App {
        let extractor = match format {
            Format::Log => Extractor::logs(),
            _ => Extractor::default_tech(),
        }
        .unwrap_or_else(|e| panic!("{e}"));
        let source = Source::from_text(Path::new(path), format, text.to_owned());
        App::new(source, extractor, Options::default()).unwrap_or_else(|e| panic!("{e}"))
    }

    fn render(app: &mut App, width: u16, height: u16) -> Buffer {
        let mut terminal =
            Terminal::new(TestBackend::new(width, height)).unwrap_or_else(|e| panic!("{e}"));
        terminal
            .draw(|frame| draw(frame, app))
            .unwrap_or_else(|e| panic!("{e}"));
        terminal.backend().buffer().clone()
    }

    fn screen(buffer: &Buffer) -> String {
        let area = buffer.area;
        let mut out = String::new();
        for y in 0..area.height {
            for x in 0..area.width {
                out.push_str(buffer[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    const DOC: &str = "# Héllo `ECONNREFUSED`\n\nÜñï 🚀 call `retryWithBackoff()` → ECONNREFUSED\n";

    #[test]
    fn renders_all_panes() {
        let mut app = app("doc.md", Format::Markdown, DOC);
        let text = screen(&render(&mut app, 120, 20));
        assert!(text.contains("doc.md"), "{text}");
        assert!(text.contains("markdown · 3 lines"), "{text}");
        assert!(text.contains("error_code"), "{text}");
        assert!(text.contains("hit 1/2 · line 1"), "{text}");
        assert!(text.contains("┃ # Héllo `ECONNREFUSED`"), "{text}");
        assert!(text.contains("j/k navigate"), "{text}");
    }

    #[test]
    fn highlights_the_exact_multi_byte_hit() {
        let mut app = app("doc.md", Format::Markdown, DOC);
        app.on_key(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
        let buffer = render(&mut app, 120, 20);
        let text = screen(&buffer);
        assert!(text.contains("hit 2/2 · line 3"), "{text}");
        // Find the reversed cells on the hit line: exactly the term.
        let area = buffer.area;
        let mut highlighted = String::new();
        for y in 0..area.height {
            for x in 0..area.width {
                let cell = &buffer[(x, y)];
                if cell.fg == AMBER && cell.modifier.contains(Modifier::REVERSED) {
                    highlighted.push_str(cell.symbol());
                }
            }
        }
        assert_eq!(highlighted, "ECONNREFUSED");
    }

    #[test]
    fn long_lines_scroll_to_the_hit() {
        let line = format!("{}ERR_CONNECTION_RESET tail", "é ".repeat(150));
        let mut long = app("doc.txt", Format::Text, &line);
        let text = screen(&render(&mut long, 100, 12));
        assert!(text.contains("┃ …"), "{text}");
        assert!(text.contains("ERR_CONNECTION_RESET"), "{text}");

        // Short lines beside a scrolled one are shown whole.
        let mixed = format!("short line\n{line}\nend");
        let mut mixed_app = app("doc.txt", Format::Text, &mixed);
        let text = screen(&render(&mut mixed_app, 100, 12));
        assert!(text.contains("1 │ short line"), "{text}");
        assert!(text.contains("2 ┃ …"), "{text}");
        assert!(text.contains("3 │ end"), "{text}");
    }

    #[test]
    fn any_window_size_renders_without_panicking() {
        let mut log = String::new();
        for i in 0..40 {
            log.push_str(&format!("line {i} 🚀 state_root ok\n"));
        }
        log.push_str("ERROR upstream ERR_CONNECTION_RESET ünï\n");
        let mut apps = vec![
            app("doc.md", Format::Markdown, DOC),
            app("ci.log", Format::Log, &log),
            app("empty.md", Format::Markdown, ""),
        ];
        for app in &mut apps {
            for (w, h) in [
                (0, 0),
                (1, 1),
                (10, 3),
                (29, 40),
                (30, 6),
                (31, 7),
                (45, 10),
                (71, 12),
                (72, 12),
                (80, 24),
                (250, 70),
            ] {
                let text = screen(&render(app, w, h));
                if (w < MIN_WIDTH || h < MIN_HEIGHT) && w >= 10 && h >= 3 {
                    assert!(text.contains("window"), "{w}x{h}: {text}");
                }
            }
        }
    }

    #[test]
    fn log_failure_lines_and_focus_indicator() {
        let mut log = String::from("boot\n");
        for i in 0..8 {
            log.push_str(&format!("step {i}\n"));
        }
        log.push_str("ERROR upstream ERR_CONNECTION_RESET\n");
        let mut app = app("ci.log", Format::Log, &log);
        app.on_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
        let text = screen(&render(&mut app, 120, 20));
        assert!(text.contains("logs · 4 of 10 lines"), "{text}");
        assert!(text.contains("focus-failures on"), "{text}");
        assert!(text.contains("· focus-failures"), "{text}");
        assert!(
            text.contains("10 ┃ ERROR upstream ERR_CONNECTION_RESET"),
            "{text}"
        );
    }

    #[test]
    fn filter_prompt_and_empty_states() {
        let mut app = app("doc.md", Format::Markdown, DOC);
        for c in "/zz".chars() {
            app.on_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
        }
        let text = screen(&render(&mut app, 100, 12));
        assert!(text.contains("/zz▏"), "{text}");
        assert!(text.contains("no terms match"), "{text}");
        assert!(text.contains("0/2 terms"), "{text}");
        assert!(text.contains("select a term"), "{text}");
    }

    #[test]
    fn narrow_terms_pane_is_compact() {
        let mut app = app("doc.md", Format::Markdown, DOC);
        let text = screen(&render(&mut app, 80, 12));
        assert!(text.contains("│# term"), "{text}");
        assert!(!text.contains(" kind "), "{text}");
        assert!(text.contains("ECONNREFUSED"), "{text}");
        // Stacked layout below the side-by-side width.
        let text = screen(&render(&mut app, 50, 20));
        assert!(text.contains("hit 1/2"), "{text}");
    }

    #[test]
    fn digits_counts() {
        assert_eq!(digits(0), 1);
        assert_eq!(digits(9), 1);
        assert_eq!(digits(10), 2);
        assert_eq!(digits(12_345), 5);
    }

    fn press(app: &mut App, c: char) {
        app.on_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
    }

    #[test]
    fn help_popup_lists_keys_and_kind_state() {
        let mut app = app("doc.md", Format::Markdown, DOC);
        press(&mut app, '6');
        press(&mut app, '?');
        let text = screen(&render(&mut app, 120, 40));
        assert!(text.contains(" keys "), "{text}");
        assert!(text.contains("Ctrl-d / Ctrl-u"), "{text}");
        assert!(text.contains("1  ● cve_id"), "{text}");
        assert!(text.contains("6  ○ acronym  hidden"), "{text}");
        assert!(text.contains("any key closes"), "{text}");
        // Small windows clip the popup instead of panicking.
        for (w, h) in [(30, 6), (40, 10), (60, 15)] {
            render(&mut app, w, h);
        }
    }

    #[test]
    fn enter_shows_the_source_full_screen() {
        let mut app = app("doc.md", Format::Markdown, DOC);
        app.on_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        let text = screen(&render(&mut app, 100, 12));
        assert!(!text.contains("┌ terms"), "{text}");
        assert!(text.contains("┌ ECONNREFUSED "), "{text}");
        assert!(text.contains("Enter back"), "{text}");
        assert_eq!(app.context_height, 8);
    }

    #[test]
    fn scrolling_moves_the_window_and_marks_the_title() {
        let mut text = String::from("ECONNREFUSED first\n");
        for i in 0..40 {
            text.push_str(&format!("filler {i}\n"));
        }
        let mut app = app("long.md", Format::Markdown, &text);
        render(&mut app, 100, 12);
        assert_eq!(app.context_height, 8);
        app.on_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL));
        let shown = screen(&render(&mut app, 100, 12));
        assert!(shown.contains("line 1 · scrolled"), "{shown}");
        assert!(shown.contains(" 5 │ filler 3"), "{shown}");
        assert!(!shown.contains("┃"), "hit scrolled out: {shown}");
    }

    #[test]
    fn monochrome_uses_no_colors_but_keeps_the_hit_visible() {
        let mut app = app("doc.md", Format::Markdown, DOC).with_color(false);
        press(&mut app, '?');
        render(&mut app, 120, 40);
        press(&mut app, 'x');
        let buffer = render(&mut app, 120, 20);
        let area = buffer.area;
        let mut hit = String::new();
        for y in 0..area.height {
            for x in 0..area.width {
                let cell = &buffer[(x, y)];
                assert_eq!(cell.fg, Color::Reset, "{x},{y} {:?}", cell.symbol());
                if cell.modifier.contains(Modifier::REVERSED) && x > 50 {
                    hit.push_str(cell.symbol());
                }
            }
        }
        assert_eq!(hit, "ECONNREFUSED");
    }

    #[test]
    fn list_settings_show_in_the_terms_pane() {
        let mut app = app("doc.md", Format::Markdown, DOC);
        let text = screen(&render(&mut app, 120, 20));
        assert!(!text.contains("sort:"), "{text}");
        press(&mut app, 's');
        press(&mut app, '4');
        let text = screen(&render(&mut app, 120, 20));
        assert!(
            text.contains("sort: count · hidden: function_symbol"),
            "{text}"
        );
        assert!(text.contains("1/2 terms"), "{text}");
        press(&mut app, '3');
        let text = screen(&render(&mut app, 120, 20));
        assert!(text.contains("every listed kind is hidden"), "{text}");
    }

    #[test]
    fn footer_offers_focus_failures_for_logs_only() {
        let mut md = app("doc.md", Format::Markdown, DOC);
        let text = screen(&render(&mut md, 140, 12));
        assert!(!text.contains("focus-failures"), "{text}");
        assert!(text.contains("? help"), "{text}");
        let mut log = app(
            "ci.log",
            Format::Log,
            "ERROR upstream ERR_CONNECTION_RESET\n",
        );
        let text = screen(&render(&mut log, 140, 12));
        assert!(text.contains("f focus-failures"), "{text}");
    }

    #[test]
    fn color_rules_match_the_cli() {
        use std::ffi::OsStr;
        let set = Some(OsStr::new("1"));
        let empty = Some(OsStr::new(""));
        let zero = Some(OsStr::new("0"));
        assert!(color_enabled(ColorChoice::Auto, None, None));
        assert!(!color_enabled(ColorChoice::Auto, set, None));
        assert!(color_enabled(ColorChoice::Auto, empty, None));
        assert!(color_enabled(ColorChoice::Auto, set, set));
        assert!(!color_enabled(ColorChoice::Auto, set, zero));
        assert!(color_enabled(ColorChoice::Always, set, None));
        assert!(!color_enabled(ColorChoice::Never, None, set));
    }

    fn compared() -> App {
        let extractor = Extractor::logs().unwrap_or_else(|e| panic!("{e}"));
        let pass = Source::from_text(
            Path::new("pass.log"),
            Format::Log,
            "warn retry after ETIMEDOUT\n".to_owned(),
        );
        let baseline =
            crate::baseline::Baseline::new(&pass, &extractor).unwrap_or_else(|e| panic!("{e}"));
        app(
            "fail.log",
            Format::Log,
            "ERROR upstream ECONNREFUSED after ETIMEDOUT\nwarn retry after ETIMEDOUT\n",
        )
        .with_baseline(baseline)
    }

    #[test]
    fn baseline_marks_new_terms_in_every_pane() {
        let mut app = compared();
        let text = screen(&render(&mut app, 140, 14));
        assert!(text.contains("vs pass.log: 1 new"), "{text}");
        assert!(text.contains("count base"), "{text}");
        let new_row = text
            .lines()
            .find(|l| l.contains("ECONNREFUSED") && l.contains("error_code"))
            .unwrap_or_else(|| panic!("{text}"));
        assert!(new_row.contains(" new "), "{new_row}");
        let old_row = text
            .lines()
            .find(|l| l.contains("ETIMEDOUT") && l.contains("error_code"))
            .unwrap_or_else(|| panic!("{text}"));
        assert!(!old_row.contains(" new "), "{old_row}");
        assert!(text.contains("b new only"), "{text}");
        // ETIMEDOUT ranks first (twice, once on the failure line); the
        // passing run had it once.
        assert!(text.contains("2× · baseline 1×"), "{text}");
        press(&mut app, 'j');
        let text = screen(&render(&mut app, 140, 14));
        assert!(text.contains("1× · new since baseline"), "{text}");
    }

    #[test]
    fn compact_layout_marks_new_terms_with_a_plus() {
        let mut app = compared();
        let text = screen(&render(&mut app, 100, 14));
        assert!(!text.contains("count base"), "{text}");
        assert!(text.contains("+ ECONNREFUSED"), "{text}");
        assert!(!text.contains("+ ETIMEDOUT"), "{text}");
    }

    #[test]
    fn new_only_view_and_empty_state() {
        let mut cmp = compared();
        press(&mut cmp, 'b');
        let text = screen(&render(&mut cmp, 140, 14));
        assert!(text.contains("1/2 terms"), "{text}");
        assert!(text.contains("new only"), "{text}");
        assert!(!text.contains("│2  ETIMEDOUT"), "{text}");
        press(&mut cmp, '3');
        let text = screen(&render(&mut cmp, 140, 14));
        assert!(text.contains("every listed kind is hidden"), "{text}");

        // A baseline that already has every term: nothing new.
        let extractor = Extractor::logs().unwrap_or_else(|e| panic!("{e}"));
        let pass = Source::from_text(Path::new("p.log"), Format::Log, "ETIMEDOUT".to_owned());
        let baseline =
            crate::baseline::Baseline::new(&pass, &extractor).unwrap_or_else(|e| panic!("{e}"));
        let mut app = app("f.log", Format::Log, "ERROR ETIMEDOUT\n").with_baseline(baseline);
        press(&mut app, 'b');
        let text = screen(&render(&mut app, 140, 14));
        assert!(text.contains("vs p.log: 0 new"), "{text}");
        assert!(text.contains("nothing new since the baseline"), "{text}");
    }

    #[test]
    fn no_baseline_no_comparison_ui() {
        let mut app = app("ci.log", Format::Log, "ERROR upstream ECONNREFUSED\n");
        let text = screen(&render(&mut app, 140, 14));
        assert!(!text.contains("base"), "{text}");
        assert!(!text.contains(" vs "), "{text}");
        assert!(!text.contains("b new only"), "{text}");
    }
}
