//! `scratee-tui <PATH>`: explore the terms scratee extracts from a Markdown,
//! PDF, log or text file in a full-screen terminal UI.

use std::io::{self, Stdout};
use std::panic;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use crossterm::event::{self, Event};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use scratee_core::{Extractor, Profile};
use scratee_tui::baseline::Baseline;
use scratee_tui::source::DEFAULT_MAX_MB;
use scratee_tui::ui::ColorChoice;
use scratee_tui::{App, Format, Options, Source, ui};

/// How long to wait for input before redrawing (status messages expire).
const POLL_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Debug, Parser)]
#[command(
    name = "scratee-tui",
    version,
    about = "Explore the technical terms scratee extracts from a Markdown, PDF, log or text file"
)]
struct Args {
    /// File to open: .md/.mdx, .pdf, .log, or any UTF-8 text file.
    path: PathBuf,

    /// Built-in profile (`default-tech` or `logs`) or a custom TOML file.
    /// Default: `logs` for .log files, `default-tech` otherwise.
    #[arg(long, value_name = "NAME|FILE")]
    profile: Option<String>,

    /// Keep at most N terms.
    #[arg(long, alias = "top", value_name = "N")]
    top_k: Option<usize>,

    /// Start with focus-failures on (.log files): only failure lines and the
    /// 3 lines on either side. Toggle with `f`.
    #[arg(long)]
    focus_failures: bool,

    /// A passing run to compare against (usually a .log): terms it never
    /// mentions are marked `new`, and `b` lists only those.
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,

    /// Refuse files larger than N MiB before reading them; 0 removes the limit.
    #[arg(long, value_name = "N", default_value_t = DEFAULT_MAX_MB)]
    max_mb: u64,

    /// When to use colors: `auto` honors NO_COLOR and CLICOLOR_FORCE.
    #[arg(long, value_enum, default_value_t = ColorWhen::Auto, value_name = "WHEN")]
    color: ColorWhen,
}

/// `--color` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ColorWhen {
    /// Color unless NO_COLOR is set (CLICOLOR_FORCE forces it on).
    Auto,
    /// Always use colors.
    Always,
    /// Never use colors; bold, dim, reverse and underline remain.
    Never,
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Args) -> Result<()> {
    // Load and extract before touching the terminal, so errors print plainly.
    let max_bytes = (args.max_mb > 0).then(|| args.max_mb.saturating_mul(1024 * 1024));
    let source = Source::load(&args.path, max_bytes)?;
    let extractor = load_extractor(args.profile.as_deref(), source.format())?;
    let options = Options {
        top_k: args.top_k,
        focus_failures: args.focus_failures,
    };
    let choice = match args.color {
        ColorWhen::Auto => ColorChoice::Auto,
        ColorWhen::Always => ColorChoice::Always,
        ColorWhen::Never => ColorChoice::Never,
    };
    let color = ui::color_enabled(
        choice,
        std::env::var_os("NO_COLOR").as_deref(),
        std::env::var_os("CLICOLOR_FORCE").as_deref(),
    );
    // The baseline uses the same extractor, so terms are classified and
    // normalized the same way in both files.
    let baseline = match &args.baseline {
        Some(path) => {
            let source = Source::load(path, max_bytes).context("cannot load the baseline")?;
            Some(Baseline::new(&source, &extractor)?)
        }
        None => None,
    };
    let mut app = App::new(source, extractor, options)?.with_color(color);
    if let Some(baseline) = baseline {
        app = app.with_baseline(baseline);
    }

    install_panic_hook();
    let mut terminal = match setup_terminal() {
        Ok(terminal) => terminal,
        Err(err) => {
            restore_terminal();
            return Err(err);
        }
    };
    let result = event_loop(&mut terminal, &mut app);
    restore_terminal();
    terminal.show_cursor().ok();
    result
}

/// `--profile`, or the embedded profile for the file's format.
fn load_extractor(profile: Option<&str>, format: Format) -> Result<Extractor> {
    let Some(profile) = profile else {
        return Ok(if format == Format::Log {
            Extractor::logs()?
        } else {
            Extractor::default_tech()?
        });
    };
    if scratee_core::profile::BUILTIN_PROFILES.contains(&profile) {
        return Ok(Extractor::new(Profile::builtin(profile)?)?);
    }
    let path = Path::new(profile);
    let toml = std::fs::read_to_string(path).with_context(|| {
        format!(
            "cannot read profile {} (built-in profiles: {})",
            path.display(),
            scratee_core::profile::BUILTIN_PROFILES.join(", ")
        )
    })?;
    let profile = Profile::from_toml_str(&toml)
        .with_context(|| format!("failed to load profile {}", path.display()))?;
    Ok(Extractor::new(profile)?)
}

fn setup_terminal() -> Result<Terminal<CrosstermBackend<Stdout>>> {
    enable_raw_mode().context("cannot enable raw mode")?;
    execute!(io::stdout(), EnterAlternateScreen).context("cannot enter the alternate screen")?;
    Terminal::new(CrosstermBackend::new(io::stdout())).context("cannot start the terminal")
}

/// Leaves raw mode and the alternate screen. Best effort: called on every
/// exit path, including panics, where there is nothing left to report to.
fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), LeaveAlternateScreen, crossterm::cursor::Show);
}

/// Restores the terminal before the default panic message prints, so a
/// panic never leaves the shell in raw mode on the alternate screen.
fn install_panic_hook() {
    let previous = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        restore_terminal();
        previous(info);
    }));
}

fn event_loop(terminal: &mut Terminal<CrosstermBackend<Stdout>>, app: &mut App) -> Result<()> {
    while !app.should_quit() {
        terminal.draw(|frame| ui::draw(frame, app))?;
        if event::poll(POLL_INTERVAL)? {
            match event::read()? {
                Event::Key(key) => app.on_key(key),
                // The next draw lays out for the new size.
                Event::Resize(..) => terminal.autoresize()?,
                _ => {}
            }
        }
        app.tick(Instant::now());
    }
    Ok(())
}
