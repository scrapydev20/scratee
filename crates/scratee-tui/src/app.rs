//! Application state and key handling, independent of drawing.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::Result;
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::widgets::TableState;
use scratee_core::{Extractor, TermKind};

use crate::baseline::Baseline;
use crate::export::{self, BaselineExport, ExportContext};
use crate::source::{Document, Format, Occurrence, Options, Source, Term, plural};

/// How long a status message stays in the footer.
pub const STATUS_TTL: Duration = Duration::from_secs(4);

/// Rows moved by `PageUp` / `PageDown`.
const PAGE_ROWS: usize = 10;

/// Every kind, in matcher precedence order: keys `1` to `6` toggle them.
pub const KINDS: [TermKind; 6] = [
    TermKind::CveId,
    TermKind::StandardId,
    TermKind::ErrorCode,
    TermKind::FunctionSymbol,
    TermKind::Identifier,
    TermKind::Acronym,
];

/// The kind as it appears in JSON.
#[must_use]
pub const fn kind_name(kind: TermKind) -> &'static str {
    match kind {
        TermKind::CveId => "cve_id",
        TermKind::StandardId => "standard_id",
        TermKind::ErrorCode => "error_code",
        TermKind::FunctionSymbol => "function_symbol",
        TermKind::Identifier => "identifier",
        TermKind::Acronym => "acronym",
    }
}

/// Whether keys go to the term list or to the filter prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Navigation keys.
    Normal,
    /// Typing a filter after `/`.
    Filter,
}

/// Order of the term list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Sort {
    /// Rank order: score desc, then term, then kind.
    #[default]
    Score,
    /// Occurrence count desc, then rank.
    Count,
    /// Where the term first appears (page, then offset), then rank.
    First,
}

impl Sort {
    /// Name shown in the UI.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Score => "score",
            Self::Count => "count",
            Self::First => "first seen",
        }
    }

    /// The next order in the `s` cycle.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Score => Self::Count,
            Self::Count => Self::First,
            Self::First => Self::Score,
        }
    }
}

/// A message in the footer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// The message.
    pub text: String,
    /// Whether it reports a failure.
    pub is_error: bool,
    /// When it was set.
    pub at: Instant,
}

/// The `[first, last)` lines shown in a context pane of `height` lines:
/// centered on `hit_line`, moved by `scroll` lines, and kept inside a text
/// of `line_count` lines.
#[must_use]
pub fn context_window(
    hit_line: usize,
    line_count: usize,
    height: usize,
    scroll: isize,
) -> (usize, usize) {
    let max_first = line_count.saturating_sub(height);
    let centered = hit_line.saturating_sub(height / 2).min(max_first);
    let first = centered.saturating_add_signed(scroll).min(max_first);
    (first, first.saturating_add(height).min(line_count))
}

/// The explorer's state.
#[derive(Debug)]
pub struct App {
    source: Source,
    extractor: Extractor,
    options: Options,
    doc: Document,
    mode: Mode,
    filter: String,
    hidden: BTreeSet<TermKind>,
    sort: Sort,
    /// Indices into `doc.terms` that pass the filter and kind toggles, in
    /// `sort` order.
    visible: Vec<usize>,
    /// Index into `visible`.
    selected: usize,
    /// Index into the selected term's occurrences.
    occurrence: usize,
    /// Lines the context view is moved from its position centered on the hit.
    context_scroll: isize,
    zoom: bool,
    help: bool,
    color: bool,
    baseline: Option<Baseline>,
    /// Show only terms the baseline never mentions.
    new_only: bool,
    status: Option<Status>,
    quit: bool,
    /// Scroll position of the term table, kept between frames.
    pub table: TableState,
    /// Lines in the context pane at the last draw, for half-page scrolling.
    pub context_height: usize,
}

impl App {
    /// Extracts `source` and selects the top term.
    ///
    /// # Errors
    ///
    /// See [`Source::extract`].
    pub fn new(source: Source, extractor: Extractor, options: Options) -> Result<Self> {
        let doc = source.extract(&extractor, options)?;
        let mut app = Self {
            source,
            extractor,
            options,
            doc,
            mode: Mode::Normal,
            filter: String::new(),
            hidden: BTreeSet::new(),
            sort: Sort::default(),
            visible: Vec::new(),
            selected: 0,
            occurrence: 0,
            context_scroll: 0,
            zoom: false,
            help: false,
            baseline: None,
            new_only: false,
            color: true,
            status: None,
            quit: false,
            table: TableState::default(),
            context_height: PAGE_ROWS * 2,
        };
        app.refilter(None);
        Ok(app)
    }

    /// Turns colors on or off (text styles stay).
    #[must_use]
    pub const fn with_color(mut self, color: bool) -> Self {
        self.color = color;
        self
    }

    /// Whether to draw with colors.
    #[must_use]
    pub const fn color(&self) -> bool {
        self.color
    }

    /// The input file.
    #[must_use]
    pub const fn source(&self) -> &Source {
        &self.source
    }

    /// The current extraction.
    #[must_use]
    pub const fn doc(&self) -> &Document {
        &self.doc
    }

    /// The current options.
    #[must_use]
    pub const fn options(&self) -> Options {
        self.options
    }

    /// Normal or filter input.
    #[must_use]
    pub const fn mode(&self) -> Mode {
        self.mode
    }

    /// The filter text (may be empty).
    #[must_use]
    pub fn filter(&self) -> &str {
        &self.filter
    }

    /// Kinds hidden with `1` to `6`.
    #[must_use]
    pub const fn hidden_kinds(&self) -> &BTreeSet<TermKind> {
        &self.hidden
    }

    /// The list order.
    #[must_use]
    pub const fn sort(&self) -> Sort {
        self.sort
    }

    /// Whether the list is narrowed by the filter or the kind toggles.
    #[must_use]
    pub fn is_narrowed(&self) -> bool {
        !self.filter.is_empty() || !self.hidden.is_empty() || self.new_only
    }

    /// Compares every term against `baseline` (see [`Self::is_new`]).
    #[must_use]
    pub fn with_baseline(mut self, baseline: Baseline) -> Self {
        let keep = self.selected_key();
        self.baseline = Some(baseline);
        self.refilter(keep);
        self
    }

    /// The baseline, if one was given.
    #[must_use]
    pub const fn baseline(&self) -> Option<&Baseline> {
        self.baseline.as_ref()
    }

    /// Whether only terms new since the baseline are listed.
    #[must_use]
    pub const fn new_only(&self) -> bool {
        self.new_only
    }

    /// Whether `term` is absent from the baseline; `None` without one.
    #[must_use]
    pub fn is_new(&self, term: &Term) -> Option<bool> {
        self.baseline.as_ref().map(|b| b.is_new(term))
    }

    /// Number of terms in the document that the baseline never mentions;
    /// `None` without a baseline.
    #[must_use]
    pub fn new_term_count(&self) -> Option<usize> {
        let baseline = self.baseline.as_ref()?;
        Some(self.doc.terms.iter().filter(|t| baseline.is_new(t)).count())
    }

    /// Whether the source is shown full-screen.
    #[must_use]
    pub const fn zoomed(&self) -> bool {
        self.zoom
    }

    /// Whether the key help is open.
    #[must_use]
    pub const fn help_open(&self) -> bool {
        self.help
    }

    /// Lines the context view is moved from its centered position.
    #[must_use]
    pub const fn context_scroll(&self) -> isize {
        self.context_scroll
    }

    /// Indices into `doc().terms` of the listed terms, in list order.
    #[must_use]
    pub fn visible(&self) -> &[usize] {
        &self.visible
    }

    /// Position of the selection in [`Self::visible`], if any term is listed.
    #[must_use]
    pub fn selected(&self) -> Option<usize> {
        (!self.visible.is_empty()).then_some(self.selected)
    }

    /// The selected term.
    #[must_use]
    pub fn selected_term(&self) -> Option<&Term> {
        let index = *self.visible.get(self.selected)?;
        self.doc.terms.get(index)
    }

    /// Index of the shown occurrence of the selected term.
    #[must_use]
    pub const fn occurrence_index(&self) -> usize {
        self.occurrence
    }

    /// The shown occurrence of the selected term.
    #[must_use]
    pub fn current_occurrence(&self) -> Option<Occurrence> {
        self.selected_term()?
            .occurrences
            .get(self.occurrence)
            .copied()
    }

    /// The footer message, if any.
    #[must_use]
    pub const fn status(&self) -> Option<&Status> {
        self.status.as_ref()
    }

    /// Whether the user asked to quit.
    #[must_use]
    pub const fn should_quit(&self) -> bool {
        self.quit
    }

    /// Clears a status message older than [`STATUS_TTL`].
    pub fn tick(&mut self, now: Instant) {
        if self
            .status
            .as_ref()
            .is_some_and(|s| now.saturating_duration_since(s.at) >= STATUS_TTL)
        {
            self.status = None;
        }
    }

    fn set_status(&mut self, text: impl Into<String>, is_error: bool) {
        self.status = Some(Status {
            text: text.into(),
            is_error,
            at: Instant::now(),
        });
    }

    /// `12/40 terms` when narrowed, otherwise `40 terms`.
    fn term_summary(&self) -> String {
        let total = self.doc.terms.len();
        if self.is_narrowed() {
            format!("{}/{total} terms", self.visible.len())
        } else {
            plural(total, "term")
        }
    }

    // -- navigation --------------------------------------------------------

    fn select(&mut self, position: usize) {
        let last = self.visible.len().saturating_sub(1);
        let position = position.min(last);
        if position != self.selected {
            self.occurrence = 0;
            self.context_scroll = 0;
        }
        self.selected = position;
        self.table.select(self.selected());
    }

    /// Moves the selection down by `rows`, stopping at the last term.
    pub fn select_next(&mut self, rows: usize) {
        self.select(self.selected.saturating_add(rows));
    }

    /// Moves the selection up by `rows`, stopping at the first term.
    pub fn select_prev(&mut self, rows: usize) {
        self.select(self.selected.saturating_sub(rows));
    }

    /// Selects the first listed term.
    pub fn select_first(&mut self) {
        self.select(0);
    }

    /// Selects the last listed term.
    pub fn select_last(&mut self) {
        self.select(usize::MAX);
    }

    /// Shows the next occurrence of the selected term, wrapping around.
    pub fn next_occurrence(&mut self) {
        let len = self.selected_term().map_or(0, |t| t.occurrences.len());
        if len > 0 {
            self.occurrence = (self.occurrence + 1) % len;
            self.context_scroll = 0;
        }
    }

    /// Shows the previous occurrence of the selected term, wrapping around.
    pub fn prev_occurrence(&mut self) {
        let len = self.selected_term().map_or(0, |t| t.occurrences.len());
        if len > 0 {
            self.occurrence = self.occurrence.checked_sub(1).unwrap_or(len - 1);
            self.context_scroll = 0;
        }
    }

    /// The hit's line and the line count of its text.
    fn hit_position(&self) -> Option<(usize, usize)> {
        let occ = self.current_occurrence()?;
        let text = self.doc.texts.get(occ.text)?;
        Some((text.line_index(occ.span.start), text.line_count()))
    }

    /// Moves the context view by `lines` (negative is up), stopping at the
    /// start and end of the text.
    pub fn scroll_context(&mut self, lines: isize) {
        let Some((hit_line, line_count)) = self.hit_position() else {
            return;
        };
        let height = self.context_height.max(1);
        let (centered, _) = context_window(hit_line, line_count, height, 0);
        let max_first = line_count.saturating_sub(height);
        let up = isize::try_from(centered).unwrap_or(isize::MAX);
        let down = isize::try_from(max_first - centered).unwrap_or(isize::MAX);
        self.context_scroll = self.context_scroll.saturating_add(lines).clamp(-up, down);
    }

    fn half_page(&self) -> isize {
        isize::try_from((self.context_height / 2).max(1)).unwrap_or(1)
    }

    // -- filter, kinds and sort --------------------------------------------

    /// Recomputes the listed terms. If the term `keep` (normalized form and
    /// kind) is still listed it stays selected, on the same occurrence when
    /// that still exists; otherwise the first term is selected.
    fn refilter(&mut self, keep: Option<(String, TermKind)>) {
        let occurrence = self.occurrence;
        let needle = self.filter.to_lowercase();
        let terms = &self.doc.terms;
        let mut visible: Vec<usize> = terms
            .iter()
            .enumerate()
            .filter(|(_, t)| {
                !self.hidden.contains(&t.kind)
                    && (!self.new_only || self.baseline.as_ref().is_some_and(|b| b.is_new(t)))
                    && (needle.is_empty()
                        || t.term.to_lowercase().contains(&needle)
                        || t.normalized.contains(&needle))
            })
            .map(|(i, _)| i)
            .collect();
        // Stable sorts: ties keep rank order.
        match self.sort {
            Sort::Score => {}
            Sort::Count => {
                visible.sort_by_key(|&i| std::cmp::Reverse(terms.get(i).map_or(0, |t| t.count)));
            }
            Sort::First => visible.sort_by_key(|&i| {
                terms
                    .get(i)
                    .and_then(|t| t.occurrences.first())
                    .map_or((usize::MAX, usize::MAX), |o| (o.text, o.span.start))
            }),
        }
        self.visible = visible;
        let kept = keep.and_then(|(normalized, kind)| {
            self.visible.iter().position(|&i| {
                self.doc
                    .terms
                    .get(i)
                    .is_some_and(|t| t.kind == kind && t.normalized == normalized)
            })
        });
        self.selected = kept.unwrap_or(0).min(self.visible.len().saturating_sub(1));
        self.occurrence = 0;
        self.context_scroll = 0;
        self.table.select(self.selected());
        if kept.is_some() {
            self.occurrence = occurrence;
            if self.current_occurrence().is_none() {
                self.occurrence = 0;
            }
        }
    }

    fn selected_key(&self) -> Option<(String, TermKind)> {
        self.selected_term().map(|t| (t.normalized.clone(), t.kind))
    }

    /// Replaces the filter and narrows the list.
    pub fn set_filter(&mut self, filter: &str) {
        let keep = self.selected_key();
        filter.clone_into(&mut self.filter);
        self.refilter(keep);
    }

    fn start_filter(&mut self) {
        self.mode = Mode::Filter;
    }

    fn clear_filter(&mut self) {
        self.mode = Mode::Normal;
        self.set_filter("");
    }

    /// Hides `kind` if it is shown, shows it if it is hidden.
    pub fn toggle_kind(&mut self, kind: TermKind) {
        let keep = self.selected_key();
        let state = if self.hidden.remove(&kind) {
            "shown"
        } else {
            self.hidden.insert(kind);
            "hidden"
        };
        self.refilter(keep);
        let summary = self.term_summary();
        self.set_status(format!("{} {state} · {summary}", kind_name(kind)), false);
    }

    /// Lists only the terms new since the baseline, or all terms again.
    pub fn toggle_new_only(&mut self) {
        if self.baseline.is_none() {
            self.set_status("no baseline: start with --baseline <PASSING_LOG>", true);
            return;
        }
        let keep = self.selected_key();
        self.new_only = !self.new_only;
        self.refilter(keep);
        let summary = self.term_summary();
        let what = if self.new_only {
            "new since baseline only"
        } else {
            "all terms"
        };
        self.set_status(format!("{what} · {summary}"), false);
    }

    /// Switches to the next list order, keeping the selection.
    pub fn cycle_sort(&mut self) {
        let keep = self.selected_key();
        self.sort = self.sort.next();
        self.refilter(keep);
        self.set_status(format!("sorted by {}", self.sort.label()), false);
    }

    // -- actions -----------------------------------------------------------

    /// Toggles focus-failures and extracts again (logs only).
    pub fn toggle_focus(&mut self) {
        if self.source.format() != Format::Log {
            self.set_status("focus-failures applies to .log files only", true);
            return;
        }
        let options = Options {
            focus_failures: !self.options.focus_failures,
            ..self.options
        };
        match self.source.extract(&self.extractor, options) {
            Ok(doc) => {
                let keep = self.selected_key();
                self.options = options;
                self.doc = doc;
                self.refilter(keep);
                let state = if options.focus_failures { "on" } else { "off" };
                let summary = self.term_summary();
                self.set_status(format!("focus-failures {state} · {summary}"), false);
            }
            Err(err) => self.set_status(format!("re-extraction failed: {err:#}"), true),
        }
    }

    /// Writes the listed terms to `<input_stem>.scratee.json` next to the
    /// input and reports the outcome in the footer.
    pub fn export(&mut self) -> Option<PathBuf> {
        let path = self.source.export_path();
        let hidden: Vec<TermKind> = self.hidden.iter().copied().collect();
        let context = ExportContext {
            source: self.source.path(),
            focus_failures: self.options.focus_failures,
            top_k: self.options.top_k,
            filter: Some(self.filter.as_str()),
            hidden_kinds: &hidden,
            baseline: self.baseline.as_ref().map(|b| BaselineExport {
                source: b.path(),
                new_only: self.new_only,
                new_terms: self
                    .visible
                    .iter()
                    .filter_map(|&i| self.doc.terms.get(i))
                    .filter(|t| b.is_new(t))
                    .map(|t| t.normalized.as_str())
                    .collect(),
            }),
        };
        match export::write(&path, &self.doc, &self.visible, &context) {
            Ok(terms) => {
                let terms = plural(terms, "term");
                self.set_status(format!("exported {terms} to {}", path.display()), false);
                Some(path)
            }
            Err(err) => {
                self.set_status(format!("export failed: {err:#}"), true);
                None
            }
        }
    }

    // -- keys --------------------------------------------------------------

    /// Applies one key event.
    pub fn on_key(&mut self, key: KeyEvent) {
        // Windows also reports releases; act on presses (and repeats) only.
        if key.kind == KeyEventKind::Release {
            return;
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && key.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        if self.help {
            // Any key closes the help.
            self.help = false;
            return;
        }
        match self.mode {
            Mode::Filter => self.on_filter_key(key),
            Mode::Normal if ctrl => self.on_ctrl_key(key),
            Mode::Normal => self.on_normal_key(key),
        }
    }

    fn on_filter_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Enter => self.mode = Mode::Normal,
            KeyCode::Esc => self.clear_filter(),
            KeyCode::Backspace => {
                let mut filter = self.filter.clone();
                filter.pop();
                self.set_filter(&filter);
            }
            KeyCode::Down => self.select_next(1),
            KeyCode::Up => self.select_prev(1),
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                let mut filter = self.filter.clone();
                filter.push(c);
                self.set_filter(&filter);
            }
            _ => {}
        }
    }

    fn on_ctrl_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('d') => self.scroll_context(self.half_page()),
            KeyCode::Char('u') => self.scroll_context(-self.half_page()),
            _ => {}
        }
    }

    fn on_normal_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            // Esc backs out one level: full-screen source, then the filter,
            // then the program.
            KeyCode::Esc if self.zoom => self.zoom = false,
            KeyCode::Esc if !self.filter.is_empty() => self.clear_filter(),
            KeyCode::Esc => self.quit = true,
            KeyCode::Char('?') => self.help = true,
            KeyCode::Enter => self.zoom = !self.zoom,
            KeyCode::Char('j') | KeyCode::Down => self.select_next(1),
            KeyCode::Char('k') | KeyCode::Up => self.select_prev(1),
            KeyCode::PageDown => self.select_next(PAGE_ROWS),
            KeyCode::PageUp => self.select_prev(PAGE_ROWS),
            KeyCode::Char('g') | KeyCode::Home => self.select_first(),
            KeyCode::Char('G') | KeyCode::End => self.select_last(),
            KeyCode::Char('n') | KeyCode::Right => self.next_occurrence(),
            KeyCode::Char('N') | KeyCode::Left => self.prev_occurrence(),
            KeyCode::Char('J') => self.scroll_context(1),
            KeyCode::Char('K') => self.scroll_context(-1),
            KeyCode::Char('/') => self.start_filter(),
            KeyCode::Char('s') => self.cycle_sort(),
            KeyCode::Char('f') => self.toggle_focus(),
            KeyCode::Char('b') => self.toggle_new_only(),
            KeyCode::Char('e') => {
                self.export();
            }
            KeyCode::Char(c @ '1'..='6') => {
                let index = c as usize - '1' as usize;
                if let Some(&kind) = KINDS.get(index) {
                    self.toggle_kind(kind);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    const DOC: &str = "# Retry `ECONNREFUSED`\n\n\
        Call `retryWithBackoff()` on ECONNREFUSED or E0382.\n\
        See CVE-2026-18421, RFC-9110 and the TLS docs.\n\
        Ünïcödé 🚀 ECONNREFUSED again; state_root and SIGKILL.\n";

    fn app_for(path: &str, format: Format, text: &str) -> App {
        let extractor = match format {
            Format::Log => Extractor::logs(),
            _ => Extractor::default_tech(),
        }
        .unwrap_or_else(|e| panic!("{e}"));
        let source = Source::from_text(Path::new(path), format, text.to_owned());
        App::new(source, extractor, Options::default()).unwrap_or_else(|e| panic!("{e}"))
    }

    fn app() -> App {
        app_for("doc.md", Format::Markdown, DOC)
    }

    fn press(app: &mut App, code: KeyCode) {
        app.on_key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    fn typed(app: &mut App, text: &str) {
        for c in text.chars() {
            press(app, KeyCode::Char(c));
        }
    }

    fn selected_term(app: &App) -> String {
        app.selected_term()
            .map(|t| t.term.clone())
            .unwrap_or_default()
    }

    #[test]
    fn starts_on_the_top_term() {
        let app = app();
        assert!(app.doc().terms.len() >= 5, "{:?}", app.doc().terms);
        assert_eq!(app.visible().len(), app.doc().terms.len());
        assert_eq!(app.selected(), Some(0));
        assert_eq!(app.table.selected(), Some(0));
        assert_eq!(selected_term(&app), app.doc().terms[0].term);
    }

    #[test]
    fn navigation_stays_in_bounds() {
        let mut app = app();
        let last = app.visible().len() - 1;
        press(&mut app, KeyCode::Char('k'));
        assert_eq!(app.selected(), Some(0));
        press(&mut app, KeyCode::Char('j'));
        press(&mut app, KeyCode::Down);
        assert_eq!(app.selected(), Some(2));
        press(&mut app, KeyCode::Up);
        assert_eq!(app.selected(), Some(1));
        press(&mut app, KeyCode::Char('G'));
        assert_eq!(app.selected(), Some(last));
        press(&mut app, KeyCode::Char('j'));
        press(&mut app, KeyCode::PageDown);
        assert_eq!(app.selected(), Some(last));
        assert_eq!(app.table.selected(), Some(last));
        press(&mut app, KeyCode::Char('g'));
        assert_eq!(app.selected(), Some(0));
        press(&mut app, KeyCode::PageUp);
        assert_eq!(app.selected(), Some(0));
    }

    #[test]
    fn releases_are_ignored() {
        let mut app = app();
        let mut key = KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE);
        key.kind = KeyEventKind::Release;
        app.on_key(key);
        assert_eq!(app.selected(), Some(0));
    }

    #[test]
    fn occurrences_cycle_both_ways() {
        let mut app = app();
        typed(&mut app, "/econn");
        press(&mut app, KeyCode::Enter);
        assert_eq!(selected_term(&app), "ECONNREFUSED");
        let spans: Vec<_> = app
            .selected_term()
            .map(|t| t.occurrences.clone())
            .unwrap_or_default();
        assert_eq!(spans.len(), 3);
        assert_eq!(app.current_occurrence(), Some(spans[0]));
        press(&mut app, KeyCode::Char('n'));
        assert_eq!(app.current_occurrence(), Some(spans[1]));
        press(&mut app, KeyCode::Right);
        assert_eq!(app.current_occurrence(), Some(spans[2]));
        press(&mut app, KeyCode::Char('n'));
        assert_eq!(app.occurrence_index(), 0, "wraps forward");
        press(&mut app, KeyCode::Char('N'));
        assert_eq!(app.occurrence_index(), 2, "wraps backward");
        press(&mut app, KeyCode::Left);
        assert_eq!(app.occurrence_index(), 1);
        // Every occurrence slices the text to the term.
        let text = app.doc().texts[0].content();
        for occ in &spans {
            assert_eq!(occ.span.slice(text), Some("ECONNREFUSED"));
        }
    }

    #[test]
    fn moving_the_selection_resets_the_occurrence() {
        let mut app = app();
        press(&mut app, KeyCode::Char('n'));
        press(&mut app, KeyCode::Char('j'));
        assert_eq!(app.occurrence_index(), 0);
        // Staying on the first row keeps it.
        press(&mut app, KeyCode::Char('g'));
        press(&mut app, KeyCode::Char('n'));
        press(&mut app, KeyCode::Char('k'));
        let expected = usize::from(app.selected_term().is_some_and(|t| t.count > 1));
        assert_eq!(app.occurrence_index(), expected);
    }

    #[test]
    fn filter_is_live_case_insensitive_and_confirmable() {
        let mut app = app();
        let total = app.visible().len();
        press(&mut app, KeyCode::Char('/'));
        assert_eq!(app.mode(), Mode::Filter);
        typed(&mut app, "CVE");
        assert_eq!(app.filter(), "CVE");
        assert_eq!(app.visible().len(), 1);
        assert_eq!(selected_term(&app), "CVE-2026-18421");
        // `j` is text while filtering, not navigation.
        typed(&mut app, "j");
        assert!(app.visible().is_empty());
        assert_eq!(app.selected(), None);
        assert!(app.selected_term().is_none());
        assert!(app.current_occurrence().is_none());
        press(&mut app, KeyCode::Backspace);
        assert_eq!(app.visible().len(), 1);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.mode(), Mode::Normal);
        assert_eq!(app.filter(), "CVE");
        // Navigation keys work again and stay in the narrowed list.
        press(&mut app, KeyCode::Char('j'));
        assert_eq!(app.selected(), Some(0));
        // Esc in normal mode clears the filter before it quits.
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.filter(), "");
        assert_eq!(app.visible().len(), total);
        assert!(!app.should_quit());
        assert_eq!(selected_term(&app), "CVE-2026-18421", "selection kept");
        press(&mut app, KeyCode::Esc);
        assert!(app.should_quit());
    }

    #[test]
    fn esc_while_filtering_clears() {
        let mut app = app();
        typed(&mut app, "/zzz");
        assert!(app.visible().is_empty());
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.mode(), Mode::Normal);
        assert_eq!(app.filter(), "");
        assert_eq!(app.visible().len(), app.doc().terms.len());
        assert!(!app.should_quit());
    }

    #[test]
    fn filter_accepts_multi_byte_input() {
        let mut app = app();
        typed(&mut app, "/é🚀");
        assert_eq!(app.filter(), "é🚀");
        press(&mut app, KeyCode::Backspace);
        assert_eq!(app.filter(), "é");
    }

    #[test]
    fn quit_keys() {
        let mut a = app();
        press(&mut a, KeyCode::Char('q'));
        assert!(a.should_quit());
        let mut a = app();
        typed(&mut a, "/q");
        assert!(!a.should_quit(), "q is text while filtering");
        a.on_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(a.should_quit());
    }

    #[test]
    fn focus_failures_toggles_for_logs_only() {
        let mut app = app();
        press(&mut app, KeyCode::Char('f'));
        assert!(!app.options().focus_failures);
        assert!(app.status().is_some_and(|s| s.is_error));

        let mut log = String::from("boot\n");
        for i in 0..8 {
            log.push_str(&format!("step {i} with state_root\n"));
        }
        log.push_str("ERROR upstream ERR_CONNECTION_RESET\n");
        let mut app = app_for("ci.log", Format::Log, &log);
        assert_eq!(app.doc().extent, "10 lines");
        assert_eq!(selected_term(&app), "ERR_CONNECTION_RESET");
        press(&mut app, KeyCode::Char('f'));
        assert!(app.options().focus_failures);
        assert_eq!(app.doc().extent, "4 of 10 lines");
        assert_eq!(selected_term(&app), "ERR_CONNECTION_RESET");
        assert!(app.status().is_some_and(|s| !s.is_error));
        press(&mut app, KeyCode::Char('f'));
        assert!(!app.options().focus_failures);
        assert_eq!(app.doc().extent, "10 lines");
    }

    #[test]
    fn export_writes_filtered_json_next_to_input() {
        let dir = std::env::temp_dir().join(format!("scratee-tui-app-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        let input = dir.join("notes ünï.md");
        let extractor = Extractor::default_tech().unwrap_or_else(|e| panic!("{e}"));
        let source = Source::from_text(&input, Format::Markdown, DOC.to_owned());
        let mut app =
            App::new(source, extractor, Options::default()).unwrap_or_else(|e| panic!("{e}"));
        typed(&mut app, "/econn");
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('e'));
        let path = dir.join("notes ünï.scratee.json");
        let written = std::fs::read_to_string(&path);
        let _ = std::fs::remove_dir_all(&dir);
        let status = app.status().cloned().unwrap_or_else(|| panic!("no status"));
        assert!(!status.is_error, "{}", status.text);
        assert!(
            status.text.starts_with("exported 1 term to "),
            "{}",
            status.text
        );
        let json = written.unwrap_or_else(|e| panic!("{e}"));
        let value: serde_json::Value =
            serde_json::from_str(&json).unwrap_or_else(|e| panic!("{e}: {json}"));
        assert_eq!(value["filter"], "econn");
        assert_eq!(value["result"]["terms"][0]["term"], "ECONNREFUSED");
        assert_eq!(value["result"]["terms"].as_array().map(Vec::len), Some(1));
    }

    #[test]
    fn export_failure_is_reported() {
        // The parent directory does not exist.
        let input = std::env::temp_dir()
            .join("scratee-tui-missing-dir")
            .join("x")
            .join("a.md");
        let extractor = Extractor::default_tech().unwrap_or_else(|e| panic!("{e}"));
        let source = Source::from_text(&input, Format::Markdown, DOC.to_owned());
        let mut app =
            App::new(source, extractor, Options::default()).unwrap_or_else(|e| panic!("{e}"));
        assert!(app.export().is_none());
        assert!(
            app.status()
                .is_some_and(|s| s.is_error && s.text.starts_with("export failed"))
        );
    }

    #[test]
    fn status_expires() {
        let mut app = app();
        press(&mut app, KeyCode::Char('f'));
        let at = app.status().map_or_else(Instant::now, |s| s.at);
        app.tick(at);
        assert!(app.status().is_some());
        app.tick(at + STATUS_TTL);
        assert!(app.status().is_none());
    }

    #[test]
    fn empty_document_is_safe_to_drive() {
        let mut app = app_for("empty.md", Format::Markdown, "");
        for code in [
            KeyCode::Char('j'),
            KeyCode::Char('k'),
            KeyCode::Char('g'),
            KeyCode::Char('G'),
            KeyCode::Char('n'),
            KeyCode::Char('N'),
            KeyCode::PageDown,
        ] {
            press(&mut app, code);
        }
        assert_eq!(app.selected(), None);
        assert!(app.current_occurrence().is_none());
    }

    fn ctrl(app: &mut App, c: char) {
        app.on_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL));
    }

    fn kinds(app: &App) -> Vec<TermKind> {
        app.visible()
            .iter()
            .map(|&i| app.doc().terms[i].kind)
            .collect()
    }

    #[test]
    fn number_keys_toggle_kinds() {
        let mut app = app();
        assert!(kinds(&app).contains(&TermKind::ErrorCode));
        let total = app.visible().len();
        press(&mut app, KeyCode::Char('3'));
        assert!(app.hidden_kinds().contains(&TermKind::ErrorCode));
        assert!(!kinds(&app).contains(&TermKind::ErrorCode));
        assert!(app.is_narrowed());
        let status = app.status().map(|s| s.text.clone()).unwrap_or_default();
        assert!(status.starts_with("error_code hidden · "), "{status}");
        assert!(status.ends_with(&format!("/{total} terms")), "{status}");
        press(&mut app, KeyCode::Char('3'));
        assert!(app.hidden_kinds().is_empty());
        assert_eq!(app.visible().len(), total);
        // Kinds and the text filter combine.
        typed(&mut app, "/e");
        press(&mut app, KeyCode::Enter);
        let filtered = app.visible().len();
        press(&mut app, KeyCode::Char('1'));
        assert!(app.visible().len() < filtered);
        // Digits are text while filtering.
        typed(&mut app, "/1");
        assert_eq!(app.filter(), "e1");
        assert_eq!(app.hidden_kinds().len(), 1);
    }

    #[test]
    fn hiding_every_kind_empties_the_list_safely() {
        let mut app = app();
        typed(&mut app, "123456");
        assert!(app.visible().is_empty());
        assert!(app.current_occurrence().is_none());
        press(&mut app, KeyCode::Char('j'));
        press(&mut app, KeyCode::Char('J'));
        ctrl(&mut app, 'd');
        typed(&mut app, "6");
        assert!(kinds(&app).iter().all(|&k| k == TermKind::Acronym));
    }

    #[test]
    fn toggling_a_kind_keeps_the_selection_when_it_stays() {
        let mut app = app();
        typed(&mut app, "/econn");
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Esc);
        assert_eq!(selected_term(&app), "ECONNREFUSED");
        press(&mut app, KeyCode::Char('n'));
        press(&mut app, KeyCode::Char('6'));
        assert_eq!(selected_term(&app), "ECONNREFUSED");
        assert_eq!(app.occurrence_index(), 1);
    }

    #[test]
    fn sort_cycles_through_count_and_first_seen() {
        let mut app = app();
        let rank: Vec<usize> = app.visible().to_vec();
        let before = selected_term(&app);
        press(&mut app, KeyCode::Char('s'));
        assert_eq!(app.sort(), Sort::Count);
        let counts: Vec<usize> = app
            .visible()
            .iter()
            .map(|&i| app.doc().terms[i].count)
            .collect();
        assert!(counts.windows(2).all(|w| w[0] >= w[1]), "{counts:?}");
        assert_eq!(selected_term(&app), before, "selection kept");
        press(&mut app, KeyCode::Char('s'));
        assert_eq!(app.sort(), Sort::First);
        let firsts: Vec<usize> = app
            .visible()
            .iter()
            .map(|&i| app.doc().terms[i].occurrences[0].span.start)
            .collect();
        assert!(firsts.windows(2).all(|w| w[0] <= w[1]), "{firsts:?}");
        assert_eq!(
            app.status().map(|s| s.text.as_str()),
            Some("sorted by first seen")
        );
        press(&mut app, KeyCode::Char('s'));
        assert_eq!(app.sort(), Sort::Score);
        assert_eq!(app.visible(), rank.as_slice());
    }

    #[test]
    fn context_window_centers_and_clamps() {
        // Centered on line 50 of 100, 10 lines high.
        assert_eq!(context_window(50, 100, 10, 0), (45, 55));
        assert_eq!(context_window(50, 100, 10, -3), (42, 52));
        assert_eq!(context_window(50, 100, 10, -99), (0, 10));
        assert_eq!(context_window(50, 100, 10, 99), (90, 100));
        // Near the edges and in short texts.
        assert_eq!(context_window(1, 100, 10, 0), (0, 10));
        assert_eq!(context_window(99, 100, 10, 0), (90, 100));
        assert_eq!(context_window(2, 3, 10, 5), (0, 3));
        assert_eq!(context_window(0, 1, 0, 0), (0, 0));
    }

    fn long_app() -> App {
        let mut text = String::new();
        for i in 0..60 {
            if i == 30 || i == 55 {
                text.push_str("ECONNREFUSED here\n");
            } else {
                text.push_str(&format!("plain line {i}\n"));
            }
        }
        let mut app = app_for("long.md", Format::Markdown, &text);
        app.context_height = 10;
        app
    }

    #[test]
    fn context_scrolls_within_the_text() {
        let mut app = long_app();
        assert_eq!(selected_term(&app), "ECONNREFUSED");
        // The hit is line 31 (index 30): centered window starts at 25.
        press(&mut app, KeyCode::Char('J'));
        assert_eq!(app.context_scroll(), 1);
        press(&mut app, KeyCode::Char('K'));
        press(&mut app, KeyCode::Char('K'));
        assert_eq!(app.context_scroll(), -1);
        ctrl(&mut app, 'd');
        assert_eq!(app.context_scroll(), 4);
        for _ in 0..20 {
            ctrl(&mut app, 'd');
        }
        assert_eq!(app.context_scroll(), 25, "stops at the last line");
        press(&mut app, KeyCode::Char('K'));
        assert_eq!(app.context_scroll(), 24, "moves back at once");
        for _ in 0..20 {
            ctrl(&mut app, 'u');
        }
        assert_eq!(app.context_scroll(), -25, "stops at the first line");
        // A new hit re-centers.
        press(&mut app, KeyCode::Char('n'));
        assert_eq!(app.context_scroll(), 0);
        ctrl(&mut app, 'u');
        press(&mut app, KeyCode::Char('N'));
        assert_eq!(app.context_scroll(), 0);
    }

    #[test]
    fn enter_zooms_and_esc_backs_out_in_order() {
        let mut app = app();
        typed(&mut app, "/e");
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Enter);
        assert!(app.zoomed());
        press(&mut app, KeyCode::Esc);
        assert!(!app.zoomed());
        assert_eq!(app.filter(), "e");
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.filter(), "");
        assert!(!app.should_quit());
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Enter);
        assert!(!app.zoomed());
        press(&mut app, KeyCode::Esc);
        assert!(app.should_quit());
    }

    #[test]
    fn help_opens_and_any_key_closes_it() {
        let mut app = app();
        press(&mut app, KeyCode::Char('?'));
        assert!(app.help_open());
        // The closing key does nothing else.
        press(&mut app, KeyCode::Char('j'));
        assert!(!app.help_open());
        assert_eq!(app.selected(), Some(0));
        press(&mut app, KeyCode::Char('?'));
        press(&mut app, KeyCode::Char('q'));
        assert!(!app.help_open());
        assert!(!app.should_quit());
        press(&mut app, KeyCode::Char('?'));
        ctrl(&mut app, 'c');
        assert!(app.should_quit(), "Ctrl-C still quits");
    }

    #[test]
    fn export_records_hidden_kinds() {
        let dir = std::env::temp_dir().join(format!("scratee-tui-kinds-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        let extractor = Extractor::default_tech().unwrap_or_else(|e| panic!("{e}"));
        let source = Source::from_text(&dir.join("k.md"), Format::Markdown, DOC.to_owned());
        let mut app =
            App::new(source, extractor, Options::default()).unwrap_or_else(|e| panic!("{e}"));
        typed(&mut app, "65");
        let listed = app.visible().len();
        let path = app.export();
        let json = path.map(std::fs::read_to_string);
        let _ = std::fs::remove_dir_all(&dir);
        let json = json
            .unwrap_or_else(|| panic!("{:?}", app.status()))
            .unwrap_or_else(|e| panic!("{e}"));
        let value: serde_json::Value =
            serde_json::from_str(&json).unwrap_or_else(|e| panic!("{e}: {json}"));
        assert_eq!(
            value["hidden_kinds"],
            serde_json::json!(["identifier", "acronym"])
        );
        assert_eq!(
            value["result"]["terms"].as_array().map(Vec::len),
            Some(listed)
        );
    }

    #[test]
    fn color_is_on_unless_turned_off() {
        assert!(app().color());
        assert!(!app().with_color(false).color());
    }

    const FAIL_LOG: &str = "boot ok\n\
        warn retry after ETIMEDOUT\n\
        ERROR upstream ECONNREFUSED\n\
        pod was OOMKilled after ETIMEDOUT\n";
    const PASS_LOG: &str = "boot ok\nwarn retry after ETIMEDOUT\nall green\n";

    fn baseline_for(text: &str) -> Baseline {
        let extractor = Extractor::logs().unwrap_or_else(|e| panic!("{e}"));
        let source = Source::from_text(Path::new("pass.log"), Format::Log, text.to_owned());
        Baseline::new(&source, &extractor).unwrap_or_else(|e| panic!("{e}"))
    }

    fn compared() -> App {
        app_for("fail.log", Format::Log, FAIL_LOG).with_baseline(baseline_for(PASS_LOG))
    }

    fn listed(app: &App) -> Vec<String> {
        app.visible()
            .iter()
            .map(|&i| app.doc().terms[i].term.clone())
            .collect()
    }

    #[test]
    fn baseline_marks_terms_the_passing_run_never_had() {
        let app = compared();
        let doc_terms: Vec<&str> = app.doc().terms.iter().map(|t| t.term.as_str()).collect();
        assert_eq!(doc_terms.len(), 3, "{doc_terms:?}");
        assert_eq!(app.new_term_count(), Some(2));
        for term in &app.doc().terms {
            let expected = term.term != "ETIMEDOUT";
            assert_eq!(app.is_new(term), Some(expected), "{}", term.term);
        }
        assert!(!app.new_only());
        assert!(!app.is_narrowed());
        // Without a baseline there is nothing to compare.
        let plain = app_for("fail.log", Format::Log, FAIL_LOG);
        assert_eq!(plain.new_term_count(), None);
        assert_eq!(plain.is_new(&plain.doc().terms[0]), None);
    }

    #[test]
    fn b_lists_only_new_terms_and_keeps_the_selection() {
        let mut app = compared();
        typed(&mut app, "/oom");
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Esc);
        assert_eq!(selected_term(&app), "OOMKilled");
        press(&mut app, KeyCode::Char('b'));
        assert!(app.new_only());
        assert!(app.is_narrowed());
        assert!(!listed(&app).contains(&"ETIMEDOUT".to_owned()));
        assert_eq!(listed(&app).len(), 2);
        assert_eq!(selected_term(&app), "OOMKilled");
        let status = app.status().map(|s| s.text.clone()).unwrap_or_default();
        assert_eq!(status, "new since baseline only · 2/3 terms");
        // Combines with the filter and the kind toggles.
        typed(&mut app, "/etim");
        assert!(app.visible().is_empty());
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('3'));
        assert!(app.visible().is_empty());
        press(&mut app, KeyCode::Char('3'));
        press(&mut app, KeyCode::Char('b'));
        assert!(!app.new_only());
        assert_eq!(listed(&app).len(), 3);
    }

    #[test]
    fn b_without_a_baseline_explains_itself() {
        let mut app = app();
        press(&mut app, KeyCode::Char('b'));
        assert!(!app.new_only());
        let status = app.status().cloned().unwrap_or_else(|| panic!("no status"));
        assert!(status.is_error);
        assert!(status.text.contains("--baseline"), "{}", status.text);
    }

    #[test]
    fn baseline_survives_focus_failures() {
        let mut log = String::from("warn retry after ETIMEDOUT\n");
        for i in 0..10 {
            log.push_str(&format!("step {i} uses state_root\n"));
        }
        log.push_str("ERROR upstream ECONNREFUSED after ETIMEDOUT\n");
        let mut app = app_for("fail.log", Format::Log, &log).with_baseline(baseline_for(PASS_LOG));
        let before = app.new_term_count();
        press(&mut app, KeyCode::Char('b'));
        press(&mut app, KeyCode::Char('f'));
        assert!(app.options().focus_failures);
        assert!(app.new_only());
        assert!(app.baseline().is_some());
        assert!(
            listed(&app).contains(&"ECONNREFUSED".to_owned()),
            "{:?}",
            listed(&app)
        );
        assert!(!listed(&app).contains(&"ETIMEDOUT".to_owned()));
        press(&mut app, KeyCode::Char('f'));
        assert_eq!(app.new_term_count(), before);
    }

    #[test]
    fn export_records_the_baseline_and_new_terms() {
        let dir = std::env::temp_dir().join(format!("scratee-tui-base-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        let extractor = Extractor::logs().unwrap_or_else(|e| panic!("{e}"));
        let source = Source::from_text(&dir.join("fail.log"), Format::Log, FAIL_LOG.to_owned());
        let mut app = App::new(source, extractor, Options::default())
            .unwrap_or_else(|e| panic!("{e}"))
            .with_baseline(baseline_for(PASS_LOG));
        let all = app.export().map(std::fs::read_to_string);
        press(&mut app, KeyCode::Char('b'));
        let new = app.export().map(std::fs::read_to_string);
        let _ = std::fs::remove_dir_all(&dir);
        let parse = |json: Option<std::io::Result<String>>| -> serde_json::Value {
            let json = json
                .unwrap_or_else(|| panic!("export failed"))
                .unwrap_or_else(|e| panic!("{e}"));
            serde_json::from_str(&json).unwrap_or_else(|e| panic!("{e}: {json}"))
        };
        let all = parse(all);
        assert_eq!(all["baseline"]["source"], "pass.log");
        assert_eq!(all["baseline"]["new_only"], false);
        let mut new_terms: Vec<String> = all["baseline"]["new_terms"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        new_terms.sort();
        assert_eq!(new_terms, ["econnrefused", "oomkilled"]);
        assert_eq!(all["result"]["terms"].as_array().map(Vec::len), Some(3));
        let new = parse(new);
        assert_eq!(new["baseline"]["new_only"], true);
        assert_eq!(new["result"]["terms"].as_array().map(Vec::len), Some(2));
        assert!(app.status().is_some_and(|s| !s.is_error));
    }
}
