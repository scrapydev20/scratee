//! Renders the repository fixtures through the whole stack (file loading,
//! extraction, app state, drawing) and checks that every highlighted hit is
//! exactly the text its span covers.

use std::path::{Path, PathBuf};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::style::{Color, Modifier};
use scratee_core::Extractor;
use scratee_tui::{App, Format, Options, Source, ui};

/// Terms and occurrences checked per fixture, to keep the test fast.
const MAX_TERMS: usize = 25;
const MAX_HITS: usize = 4;

fn workspace_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative)
}

fn open(relative: &str) -> App {
    let source = Source::load(
        &workspace_path(relative),
        Some(scratee_tui::source::DEFAULT_MAX_MB << 20),
    )
    .unwrap_or_else(|e| panic!("{e:#}"));
    let extractor = if source.format() == Format::Log {
        Extractor::logs()
    } else {
        Extractor::default_tech()
    }
    .unwrap_or_else(|e| panic!("{e}"));
    App::new(source, extractor, Options::default()).unwrap_or_else(|e| panic!("{e:#}"))
}

fn press(app: &mut App, code: KeyCode) {
    app.on_key(KeyEvent::new(code, KeyModifiers::NONE));
}

fn render(app: &mut App) -> Buffer {
    let mut terminal = Terminal::new(TestBackend::new(220, 30)).unwrap_or_else(|e| panic!("{e}"));
    terminal
        .draw(|frame| ui::draw(frame, app))
        .unwrap_or_else(|e| panic!("{e}"));
    terminal.backend().buffer().clone()
}

/// The reverse-video text on the row with the amber `┃` hit gutter.
fn highlighted_hit(buffer: &Buffer) -> Option<String> {
    let area = buffer.area;
    (0..area.height).find_map(|y| {
        let gutter = (0..area.width).find(|&x| {
            let cell = &buffer[(x, y)];
            cell.symbol() == "┃" && cell.fg == Color::Indexed(214)
        })?;
        Some(
            (gutter + 1..area.width)
                .map(|x| &buffer[(x, y)])
                .filter(|c| c.modifier.contains(Modifier::REVERSED))
                .map(ratatui::buffer::Cell::symbol)
                .collect(),
        )
    })
}

/// Walks the top terms and their first hits, checking each highlight.
fn check_hits(relative: &str) -> usize {
    let mut app = open(relative);
    assert!(!app.visible().is_empty(), "{relative}: no terms");
    let mut checked = 0;
    for _ in 0..app.visible().len().min(MAX_TERMS) {
        let hits = app.selected_term().map_or(0, |t| t.occurrences.len());
        for _ in 0..hits.min(MAX_HITS) {
            let occ = app
                .current_occurrence()
                .unwrap_or_else(|| panic!("{relative}: no occurrence"));
            let text = app.doc().texts[occ.text].content();
            let expected = occ
                .span
                .slice(text)
                .unwrap_or_else(|| panic!("{relative}: span {:?} off a boundary", occ.span))
                .to_owned();
            let buffer = render(&mut app);
            let shown = highlighted_hit(&buffer)
                .unwrap_or_else(|| panic!("{relative}: no hit line for {expected}"));
            assert_eq!(shown, expected, "{relative}");
            checked += 1;
            press(&mut app, KeyCode::Char('n'));
        }
        press(&mut app, KeyCode::Char('j'));
    }
    checked
}

#[test]
fn markdown_fixture_hits_are_exact() {
    assert!(check_hits("fixtures/sample-doc.md") > 10);
}

#[test]
fn log_fixture_hits_are_exact() {
    assert!(check_hits("crates/scratee-log/tests/fixtures/ci-failure.log") > 5);
}

#[test]
fn pdf_fixture_hits_are_exact() {
    assert!(check_hits("apps/web/samples/sample-spec.pdf") > 5);
}

#[test]
fn pdf_without_terms_shows_the_empty_state() {
    // A known 0-term PDF (see docs/GOOD_FIRST_ISSUES.md).
    let mut app = open("crates/scratee-pdf/SCRATEE Sample Test Fixture.pdf");
    assert!(app.visible().is_empty());
    for code in [KeyCode::Char('j'), KeyCode::Char('n'), KeyCode::Char('G')] {
        press(&mut app, code);
    }
    let buffer = render(&mut app);
    assert!(highlighted_hit(&buffer).is_none());
}

#[test]
fn log_fixture_focus_failures_round_trip() {
    let mut app = open("crates/scratee-log/tests/fixtures/ci-failure.log");
    let before = app.doc().clone();
    press(&mut app, KeyCode::Char('f'));
    assert!(app.options().focus_failures);
    assert!(!app.doc().failure_lines.is_empty());
    press(&mut app, KeyCode::Char('f'));
    assert_eq!(app.doc(), &before);
}

#[test]
fn baseline_fixture_flags_only_failing_run_terms() {
    let pass = Source::load(
        &workspace_path("crates/scratee-tui/tests/fixtures/ci-pass.log"),
        None,
    )
    .unwrap_or_else(|e| panic!("{e:#}"));
    let extractor = Extractor::logs().unwrap_or_else(|e| panic!("{e}"));
    let baseline =
        scratee_tui::baseline::Baseline::new(&pass, &extractor).unwrap_or_else(|e| panic!("{e:#}"));
    let mut app = open("crates/scratee-log/tests/fixtures/ci-failure.log").with_baseline(baseline);
    let mut common: Vec<&str> = app
        .doc()
        .terms
        .iter()
        .filter(|t| app.is_new(t) == Some(false))
        .map(|t| t.term.as_str())
        .collect();
    common.sort_unstable();
    // The flaky timeout, the standing advisory and the smoke-tested
    // function also appear in the passing run.
    assert_eq!(
        common,
        ["CVE-2026-18421", "CWE-79", "ETIMEDOUT", "getPaymentIntent"]
    );
    assert_eq!(app.new_term_count(), Some(app.doc().terms.len() - 4));
    press(&mut app, KeyCode::Char('b'));
    assert_eq!(app.visible().len(), app.doc().terms.len() - 4);
    for &i in app.visible() {
        assert_eq!(app.is_new(&app.doc().terms[i]), Some(true));
    }
    // Hits are still exact in the narrowed view.
    let buffer = render(&mut app);
    let occ = app.current_occurrence().unwrap_or_else(|| panic!("no hit"));
    let expected = occ
        .span
        .slice(app.doc().texts[occ.text].content())
        .map(str::to_owned);
    assert_eq!(highlighted_hit(&buffer), expected);
}
