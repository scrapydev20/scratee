//! `scratee`: extract exact technical identifiers from Markdown, PDF and log
//! files.
//!
//! ```text
//! scratee extract <PATH> [--profile <NAME|FILE>] [--top-k <N>] [--focus-failures]
//!                 [--format <auto|table|json>] [--json] [--pretty] [--jsonl]
//!                 [--color <auto|always|never>] [--all-spans | --max-spans <N>]
//!                 [-o <FILE>]
//! ```
//!
//! `<PATH>` is a file, or a directory walked recursively for `.md`, `.mdx`,
//! `.pdf` and `.log` files. Files are processed in lexicographic order of
//! their relative path (with `/` separators), so output is identical across
//! runs and platforms. A `.pdf` file (any case) is read with `scratee-pdf`, a
//! `.log` file with `scratee-log` and the embedded `logs` profile, and any other
//! file as UTF-8 Markdown with `default-tech`.
//!
//! `--profile` names a built-in profile (`default-tech`, `logs`) or a TOML
//! file, and then applies to every file. The report's top-level `profile` is
//! the profile every document used, or `"mixed"` when they differ (a `.log`
//! file next to Markdown without `--profile`); a document carries its own
//! `profile` only when it differs from the top-level one.
//!
//! # Output
//!
//! * On a terminal, the default (`--format auto`) is a compact aligned table
//!   of the top terms. Piped or redirected, it is compact JSON, so scripts
//!   keep working. `--format json` (or `--json`) forces JSON, `--pretty`
//!   indents it and `--jsonl` writes one object per document.
//! * `-o <FILE>` writes indented JSON (JSONL with `--jsonl`) straight to
//!   `FILE` as UTF-8, whatever the format, and prints one confirmation line
//!   to `stderr`. Unlike shell redirection in Windows PowerShell 5, this
//!   never produces UTF-16.
//! * JSON `spans` (and log `lines`) arrays are capped at [`DEFAULT_MAX_SPANS`]
//!   entries per term; `count` stays exact and a capped term carries
//!   `"spans_truncated": true`. `--max-spans <N>` changes the cap and
//!   `--all-spans` removes it.
//! * Table colors follow `--color` (default `auto`: only on a terminal, and
//!   never when `NO_COLOR` is set; `CLICOLOR_FORCE` forces them on).

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anstyle::{AnsiColor, Style};
use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use scratee_core::{
    ExtractedTerm, Extractor, FilterConfig, Profile, RemediationHint, Span, TermKind,
    collect_remediations,
};
use scratee_log::{LogExtractionResult, LogOptions, LogTerm};
use scratee_pdf::{PdfDocumentSummary, PdfPageResult};
use serde::Serialize;
use walkdir::WalkDir;

/// Default cap on serialized `spans` and `lines` per term.
const DEFAULT_MAX_SPANS: usize = 5;

/// Rows shown per document in the table when `--top-k` is not given.
const DEFAULT_TABLE_ROWS: usize = 20;

/// Longest term shown in the table, in characters; longer ones are cut
/// with `…`.
const MAX_TABLE_TERM_CHARS: usize = 48;

#[derive(Debug, Parser)]
#[command(
    name = "scratee",
    version,
    about = "Extract exact technical identifiers from Markdown, PDF and log files, with UTF-8 byte offsets"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Extract terms from a Markdown, PDF or log file, or a directory of .md/.mdx/.pdf/.log files.
    Extract(ExtractArgs),
}

/// `--format` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    /// A table on a terminal, compact JSON when piped or redirected.
    Auto,
    /// An aligned table of the top terms.
    Table,
    /// JSON.
    Json,
}

/// `--color` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ColorWhen {
    /// Color on a terminal, unless `NO_COLOR` is set (`CLICOLOR_FORCE` forces it).
    Auto,
    /// Always color the table.
    Always,
    /// Never color the table.
    Never,
}

#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)] // Independent command-line switches.
struct ExtractArgs {
    /// Markdown, PDF or log file, or directory to walk recursively for .md/.mdx/.pdf/.log files.
    path: PathBuf,

    /// Built-in profile (`default-tech` or `logs`) or a custom TOML file, used for every
    /// file. Default: `default-tech`, and `logs` for .log files.
    #[arg(long, value_name = "NAME|FILE")]
    profile: Option<String>,

    /// Keep at most N terms per document (and per PDF page).
    #[arg(long, alias = "top", value_name = "N")]
    top_k: Option<usize>,

    /// Treat input file(s) as logs using `scratee-log` and the `logs` profile,
    /// even if the extension is not `.log`.
    #[arg(long)]
    log: bool,

    /// For .log files, extract only failure lines (error/fatal severity, error, fatal, panic,
    /// exception, failed, crashed, timeout, ...) and the 3 lines on either side.
    #[arg(long)]
    focus_failures: bool,

    /// Include deduplicated deterministic remediation hints in JSON and table output.
    #[arg(long)]
    fixes: bool,

    /// Disable the built-in noise filter to inspect raw unfiltered tokens.
    #[arg(long)]
    no_noise_filter: bool,

    /// Output format: `auto` prints a table on a terminal and compact JSON when piped.
    #[arg(long, value_enum, default_value_t = Format::Auto, value_name = "FORMAT")]
    format: Format,

    /// Shorthand for `--format json`.
    #[arg(long, conflicts_with = "format")]
    json: bool,

    /// Pretty-print the JSON output (implies JSON).
    #[arg(long, conflicts_with = "jsonl")]
    pretty: bool,

    /// Emit one JSON object per document, one per line (implies JSON).
    #[arg(long)]
    jsonl: bool,

    /// When to color the table.
    #[arg(long, value_enum, default_value_t = ColorWhen::Auto, value_name = "WHEN")]
    color: ColorWhen,

    /// Keep every entry of each term's `spans` and `lines` arrays in JSON output.
    #[arg(long, conflicts_with = "max_spans")]
    all_spans: bool,

    /// Keep at most N entries of each term's `spans` and `lines` arrays in JSON output.
    #[arg(long, value_name = "N", default_value_t = DEFAULT_MAX_SPANS)]
    max_spans: usize,

    /// Write indented JSON (JSONL with --jsonl) to FILE as UTF-8 instead of printing.
    #[arg(short = 'o', long, value_name = "FILE")]
    output: Option<PathBuf>,
}

/// Default output: one JSON object for the whole run.
#[derive(Debug, Serialize)]
struct Report<'a> {
    engine_version: &'a str,
    profile: &'a str,
    files_processed: usize,
    documents: &'a [Document],
}

/// Extraction result for one file.
#[derive(Debug, Serialize)]
struct Document {
    path: String,
    /// The profile used, when it differs from the report's `profile`.
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<String>,
    /// The profile this document was extracted with.
    #[serde(skip)]
    resolved_profile: String,
    #[serde(flatten)]
    content: Content,
    /// Deduplicated remediation hints when `--fixes` is enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    remediations: Option<BTreeMap<String, RemediationHint>>,
}

/// One term as serialized: like `ExtractedTerm` / `LogTerm`, with `spans`
/// (and `lines`) capped.
#[derive(Debug, Serialize)]
struct TermOut {
    term: String,
    normalized: String,
    kind: TermKind,
    score: f64,
    /// Exact number of occurrences, even when `spans` is capped.
    count: usize,
    spans: Vec<Span>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lines: Option<Vec<usize>>,
    /// Present (and `true`) only when `spans` or `lines` was capped.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    spans_truncated: bool,
}

impl TermOut {
    fn new(
        core: (String, String, TermKind, f64, usize),
        mut spans: Vec<Span>,
        mut lines: Option<Vec<usize>>,
        cap: Option<usize>,
    ) -> Self {
        let (term, normalized, kind, score, count) = core;
        let mut spans_truncated = false;
        if let Some(cap) = cap {
            if spans.len() > cap {
                spans.truncate(cap);
                spans_truncated = true;
            }
            if let Some(lines) = lines.as_mut().filter(|l| l.len() > cap) {
                lines.truncate(cap);
                spans_truncated = true;
            }
        }
        Self {
            term,
            normalized,
            kind,
            score,
            count,
            spans,
            lines,
            spans_truncated,
        }
    }

    fn from_core(t: ExtractedTerm, cap: Option<usize>) -> Self {
        Self::new(
            (t.term, t.normalized, t.kind, t.score, t.count),
            t.spans,
            None,
            cap,
        )
    }

    fn from_log(t: LogTerm, cap: Option<usize>) -> Self {
        Self::new(
            (t.term, t.normalized, t.kind, t.score, t.count),
            t.spans,
            Some(t.lines),
            cap,
        )
    }
}

/// A PDF page as serialized: `PdfPageResult` with capped term spans.
#[derive(Debug, Serialize)]
struct PageOut {
    page_number: u32,
    input_bytes: usize,
    terms: Vec<TermOut>,
    metadata_tags: Vec<String>,
}

impl PageOut {
    fn new(page: PdfPageResult, cap: Option<usize>) -> Self {
        Self {
            page_number: page.page_number,
            input_bytes: page.input_bytes,
            terms: page
                .terms
                .into_iter()
                .map(|t| TermOut::from_core(t, cap))
                .collect(),
            metadata_tags: page.metadata_tags,
        }
    }
}

/// The format-specific part of a [`Document`], flattened into it.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Content {
    /// Markdown: the `scratee-core` result, as in the v1 schema.
    Markdown {
        input_bytes: usize,
        /// Lines in the file, for the table header only.
        #[serde(skip)]
        total_lines: usize,
        terms: Vec<TermOut>,
        metadata_tags: Vec<String>,
    },
    /// PDF: `"format": "pdf"`, the document summary (whose `terms` carry
    /// `pages` instead of `spans`), and per-page results whose spans index
    /// each page's normalized text.
    Pdf {
        format: &'static str,
        #[serde(flatten)]
        summary: PdfDocumentSummary,
        pages: Vec<PageOut>,
    },
    /// Log: `"format": "log"`, line statistics, and terms whose spans index
    /// the normalized log text and which list their input `lines`.
    Log {
        format: &'static str,
        total_lines: usize,
        processed_lines: usize,
        json_lines_detected: usize,
        ansi_stripped: bool,
        input_bytes: usize,
        normalized_bytes: usize,
        terms: Vec<TermOut>,
        metadata_tags: Vec<String>,
    },
}

impl Content {
    fn log(result: LogExtractionResult, cap: Option<usize>) -> Self {
        Self::Log {
            format: "log",
            total_lines: result.total_lines,
            processed_lines: result.processed_lines,
            json_lines_detected: result.json_lines_detected,
            ansi_stripped: result.ansi_stripped,
            input_bytes: result.input_bytes,
            normalized_bytes: result.normalized_bytes,
            terms: result
                .terms
                .into_iter()
                .map(|t| TermOut::from_log(t, cap))
                .collect(),
            metadata_tags: result.metadata_tags,
        }
    }

    /// Number of terms at document level.
    fn term_count(&self) -> usize {
        match self {
            Self::Markdown { terms, .. } | Self::Log { terms, .. } => terms.len(),
            Self::Pdf { summary, .. } => summary.terms.len(),
        }
    }

    /// Document-level `(term, kind, score, count)` rows, in rank order.
    fn rows(&self) -> Vec<(&str, TermKind, f64, usize)> {
        match self {
            Self::Markdown { terms, .. } | Self::Log { terms, .. } => terms
                .iter()
                .map(|t| (t.term.as_str(), t.kind, t.score, t.count))
                .collect(),
            Self::Pdf { summary, .. } => summary
                .terms
                .iter()
                .map(|t| (t.term.as_str(), t.kind, t.score, t.count))
                .collect(),
        }
    }

    /// The size part of the table header: lines or pages.
    fn extent(&self) -> String {
        match self {
            Self::Markdown { total_lines, .. } => plural(*total_lines, "line"),
            Self::Pdf { summary, .. } => plural(summary.total_pages, "page"),
            Self::Log {
                total_lines,
                processed_lines,
                ..
            } if processed_lines != total_lines => {
                format!("{processed_lines} of {}", plural(*total_lines, "line"))
            }
            Self::Log { total_lines, .. } => plural(*total_lines, "line"),
        }
    }
}

/// `--jsonl` output: a self-contained object per line. `profile` is the
/// profile that document was extracted with.
#[derive(Debug, Serialize)]
struct JsonlLine<'a> {
    engine_version: &'a str,
    profile: &'a str,
    path: &'a str,
    #[serde(flatten)]
    content: &'a Content,
    #[serde(skip_serializing_if = "Option::is_none")]
    remediations: Option<&'a BTreeMap<String, RemediationHint>>,
}

/// The extractors for one run.
struct Extractors {
    /// For Markdown and PDF files (and, with `--profile`, for logs too).
    documents: Extractor,
    /// For `.log` files.
    logs: Extractor,
}

/// A file to process: where to read it, and the path to report.
#[derive(Debug)]
struct SourceFile {
    fs_path: PathBuf,
    display: String,
}

/// Per-file extraction options.
#[derive(Debug, Clone, Copy)]
struct Options {
    top_k: Option<usize>,
    force_log: bool,
    focus_failures: bool,
    include_fixes: bool,
    /// Cap on serialized `spans`/`lines` per term; `None` keeps them all.
    max_spans: Option<usize>,
}

/// Where and how a run writes its result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sink {
    Table,
    Json { pretty: bool },
    Jsonl,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        // Downstream closed the pipe (e.g. `| head`): not an error.
        Err(err) if is_broken_pipe(&err) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

/// Resolves `--format`, `--json`, `--pretty` and `--jsonl` for stdout.
fn stdout_sink(args: &ExtractArgs, stdout_is_terminal: bool) -> Result<Sink> {
    if args.format == Format::Table && (args.pretty || args.jsonl) {
        bail!("--format table cannot be combined with --pretty or --jsonl");
    }
    Ok(if args.jsonl {
        Sink::Jsonl
    } else if args.pretty || args.json || args.format == Format::Json {
        Sink::Json {
            pretty: args.pretty,
        }
    } else if args.format == Format::Table || stdout_is_terminal {
        Sink::Table
    } else {
        Sink::Json { pretty: false }
    })
}

fn run(cli: Cli) -> Result<()> {
    let Command::Extract(args) = cli.command;
    let sink = if args.output.is_some() {
        if args.jsonl {
            Sink::Jsonl
        } else {
            Sink::Json { pretty: true }
        }
    } else {
        stdout_sink(&args, io::stdout().is_terminal())?
    };

    let filter_config = if args.no_noise_filter {
        FilterConfig::disabled()
    } else {
        FilterConfig::default()
    };
    let extractors = load_extractors(args.profile.as_deref(), filter_config)?;
    let files = collect_files(&args.path)?;
    let options = Options {
        top_k: args.top_k,
        force_log: args.log,
        focus_failures: args.focus_failures,
        include_fixes: args.fixes,
        max_spans: (!args.all_spans).then_some(args.max_spans),
    };
    let default_profile = extractors.documents.profile().name.as_str();

    if let Some(output) = &args.output {
        let mut buffer = Vec::new();
        let terms = write_json(&mut buffer, &extractors, &files, options, sink)?;
        fs::write(output, &buffer)
            .with_context(|| format!("cannot write {}", display_path(output)))?;
        eprintln!(
            "Wrote {} to {} ({})",
            plural(terms, "term"),
            display_path(output),
            human_bytes(buffer.len())
        );
        return Ok(());
    }

    if sink == Sink::Table {
        let documents = extract_all(&extractors, &files, options)?;
        let top = top_level_profile(&documents, default_profile);
        let choice = match args.color {
            ColorWhen::Auto => anstream::ColorChoice::Auto,
            ColorWhen::Always => anstream::ColorChoice::Always,
            ColorWhen::Never => anstream::ColorChoice::Never,
        };
        // `AutoStream` strips the styling when color is off.
        let styled = anstream::AutoStream::new(io::stdout().lock(), choice);
        let mut out = BufWriter::new(styled);
        write_table(&mut out, &documents, top, args.top_k)?;
        out.flush()?;
        return Ok(());
    }
    let mut out = BufWriter::new(io::stdout().lock());
    write_json(&mut out, &extractors, &files, options, sink)?;
    out.flush()?;
    Ok(())
}

/// Writes the JSON report (or JSONL) for `files` to `out` and returns the
/// number of document-level terms written.
fn write_json<W: Write>(
    out: &mut W,
    extractors: &Extractors,
    files: &[SourceFile],
    options: Options,
    sink: Sink,
) -> Result<usize> {
    let engine_version = scratee_core::ENGINE_VERSION;
    let mut terms = 0usize;
    if sink == Sink::Jsonl {
        // Streams: each document is written as soon as it is extracted.
        for file in files {
            let document = extract_file(extractors, file, options)?;
            terms += document.content.term_count();
            let line = JsonlLine {
                engine_version,
                profile: &document.resolved_profile,
                path: &document.path,
                content: &document.content,
                remediations: document.remediations.as_ref(),
            };
            serde_json::to_writer(&mut *out, &line)?;
            out.write_all(b"\n")?;
        }
        return Ok(terms);
    }

    let documents = extract_all(extractors, files, options)?;
    terms = documents.iter().map(|d| d.content.term_count()).sum();
    let default_profile = extractors.documents.profile().name.as_str();
    let report = Report {
        engine_version,
        profile: top_level_profile(&documents, default_profile),
        files_processed: documents.len(),
        documents: &documents,
    };
    if sink == (Sink::Json { pretty: true }) {
        serde_json::to_writer_pretty(&mut *out, &report)?;
    } else {
        serde_json::to_writer(&mut *out, &report)?;
    }
    out.write_all(b"\n")?;
    Ok(terms)
}

/// Extracts every file and fills in each document's `profile` relative to
/// the report's top-level profile.
fn extract_all(
    extractors: &Extractors,
    files: &[SourceFile],
    options: Options,
) -> Result<Vec<Document>> {
    let mut documents = files
        .iter()
        .map(|file| extract_file(extractors, file, options))
        .collect::<Result<Vec<_>>>()?;
    let top =
        top_level_profile(&documents, extractors.documents.profile().name.as_str()).to_owned();
    for document in &mut documents {
        document.profile =
            (document.resolved_profile != top).then(|| document.resolved_profile.clone());
    }
    Ok(documents)
}

/// The profile every document used, `"mixed"` if they differ, or
/// `default` when there are no documents.
fn top_level_profile<'a>(documents: &'a [Document], default: &'a str) -> &'a str {
    let mut profiles = documents.iter().map(|d| d.resolved_profile.as_str());
    match profiles.next() {
        None => default,
        Some(first) if profiles.all(|p| p == first) => first,
        Some(_) => "mixed",
    }
}

// ---------------------------------------------------------------------------
// Table output
// ---------------------------------------------------------------------------

/// Plain foreground color per kind; no backgrounds.
const fn kind_style(kind: TermKind) -> Style {
    let color = match kind {
        TermKind::CveId | TermKind::ErrorCode | TermKind::InfraState => AnsiColor::Red,
        TermKind::StandardId | TermKind::Protocol => AnsiColor::Magenta,
        TermKind::FunctionSymbol | TermKind::ConfigKey => AnsiColor::Blue,
        TermKind::Identifier | TermKind::CliFlag => AnsiColor::Cyan,
        TermKind::Acronym | TermKind::TechnicalPhrase => AnsiColor::Green,
    };
    Style::new().fg_color(Some(anstyle::Color::Ansi(color)))
}

/// The `kind` as it appears in JSON (`error_code`, `cve_id`, …).
const fn kind_name(kind: TermKind) -> &'static str {
    kind.as_str()
}

/// Writes a compact, aligned table per document: a summary line, a dimmed
/// header, one row per term, and a dimmed hint. Colors are written as ANSI
/// codes; the `anstream` writer drops them when color is off.
fn write_table<W: Write>(
    out: &mut W,
    documents: &[Document],
    top_profile: &str,
    top_k: Option<usize>,
) -> Result<()> {
    let dim = Style::new().dimmed();
    let bold = Style::new().bold();
    let version = scratee_core::ENGINE_VERSION;

    if documents.is_empty() {
        writeln!(
            out,
            "{bold}scratee {version}{bold:#} · {top_profile} · no files"
        )?;
        return Ok(());
    }
    for (i, document) in documents.iter().enumerate() {
        if i > 0 {
            writeln!(out)?;
        }
        let content = &document.content;
        let total = content.term_count();
        writeln!(
            out,
            "{bold}scratee {version}{bold:#} · {} · {} · {} · {}",
            document.path,
            document.resolved_profile,
            content.extent(),
            plural(total, "term")
        )?;
        let rows = content.rows();
        let shown = top_k.map_or(DEFAULT_TABLE_ROWS.min(rows.len()), |k| k.min(rows.len()));
        if shown == 0 {
            continue;
        }
        let rows = rows.get(..shown).unwrap_or_default();
        let terms: Vec<String> = rows.iter().map(|r| clip(r.0)).collect();
        let w_rank = shown.to_string().len().max(1);
        let w_term = terms
            .iter()
            .map(|t| t.chars().count())
            .max()
            .unwrap_or(0)
            .max("term".len());
        let w_kind = rows
            .iter()
            .map(|r| kind_name(r.1).len())
            .max()
            .unwrap_or(0)
            .max("kind".len());
        let w_count = rows
            .iter()
            .map(|r| r.3.to_string().len())
            .max()
            .unwrap_or(0)
            .max("count".len());

        writeln!(out)?;
        writeln!(
            out,
            "{dim}{:>w_rank$}  {:<w_term$}  {:<w_kind$}  {:>5}  {:>w_count$}{dim:#}",
            "#", "term", "kind", "score", "count"
        )?;
        for (n, (row, term)) in rows.iter().zip(&terms).enumerate() {
            let style = kind_style(row.1);
            writeln!(
                out,
                "{:>w_rank$}  {term:<w_term$}  {style}{:<w_kind$}{style:#}  {:>5.3}  {:>w_count$}",
                n + 1,
                kind_name(row.1),
                row.2,
                row.3
            )?;
        }
        if shown < total {
            writeln!(
                out,
                "{dim}… {} more (--top-k {total} to list them){dim:#}",
                total - shown
            )?;
        }
        if let Some(remediations) = document.remediations.as_ref().filter(|m| !m.is_empty()) {
            writeln!(out)?;
            writeln!(out, "{bold}Suggested Fixes{bold:#}")?;
            for (term, hint) in remediations {
                writeln!(out, "  {bold}{term}{bold:#}")?;
                writeln!(out, "    Cause:  {}", hint.cause)?;
                writeln!(out, "    Fix:    {}", hint.fix)?;
                if let Some(cmd) = hint.verify_cmd {
                    writeln!(out, "    Verify: {cmd}")?;
                }
            }
        }
    }
    writeln!(out)?;
    writeln!(
        out,
        "{dim}pass --json to pipe or -o result.json to export{dim:#}"
    )?;
    Ok(())
}

/// `term`, cut to [`MAX_TABLE_TERM_CHARS`] characters with a trailing `…`.
fn clip(term: &str) -> String {
    if term.chars().count() <= MAX_TABLE_TERM_CHARS {
        return term.to_owned();
    }
    let mut out: String = term.chars().take(MAX_TABLE_TERM_CHARS - 1).collect();
    out.push('…');
    out
}

/// `1 term`, `2 terms`.
fn plural(n: usize, unit: &str) -> String {
    if n == 1 {
        format!("1 {unit}")
    } else {
        format!("{n} {unit}s")
    }
}

/// `512 B`, `3.4 KB`, `1.2 MB` (powers of 1024).
fn human_bytes(bytes: usize) -> String {
    #[allow(clippy::cast_precision_loss)] // Display only.
    let value = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", value / 1024.0)
    } else {
        format!("{:.1} MB", value / (1024.0 * 1024.0))
    }
}

// ---------------------------------------------------------------------------
// Profiles and files
// ---------------------------------------------------------------------------

/// Builds the extractors: `--profile` for every file, or the embedded
/// `default-tech` for documents and `logs` for `.log` files.
fn load_extractors(profile: Option<&str>, filter_config: FilterConfig) -> Result<Extractors> {
    let Some(profile) = profile else {
        return Ok(Extractors {
            documents: Extractor::default_tech()?.with_filter_config(filter_config),
            logs: Extractor::logs()?.with_filter_config(filter_config),
        });
    };
    let extractor = Extractor::new(load_profile(profile)?)?.with_filter_config(filter_config);
    Ok(Extractors {
        documents: extractor.clone(),
        logs: extractor,
    })
}

/// A built-in profile by name, or a TOML profile file.
fn load_profile(value: &str) -> Result<Profile> {
    if scratee_core::profile::BUILTIN_PROFILES.contains(&value) {
        return Ok(Profile::builtin(value)?);
    }
    let path = Path::new(value);
    let source = fs::read_to_string(path).with_context(|| {
        format!(
            "cannot read profile {} (built-in profiles: {})",
            path.display(),
            scratee_core::profile::BUILTIN_PROFILES.join(", ")
        )
    })?;
    Profile::from_toml_str(&source)
        .with_context(|| format!("failed to load profile {}", path.display()))
}

/// Resolves `path` to the files to process, sorted lexicographically by
/// relative path.
fn collect_files(path: &Path) -> Result<Vec<SourceFile>> {
    let meta = fs::metadata(path).with_context(|| format!("cannot access {}", path.display()))?;
    let root = display_path(path);

    if meta.is_file() {
        return Ok(vec![SourceFile {
            fs_path: path.to_path_buf(),
            display: root,
        }]);
    }
    if !meta.is_dir() {
        bail!("{} is neither a file nor a directory", path.display());
    }

    let mut found: Vec<(String, PathBuf)> = Vec::new();
    for entry in WalkDir::new(path) {
        let entry = entry.with_context(|| format!("failed to walk {}", path.display()))?;
        if !entry.file_type().is_file() || !is_supported(entry.path()) {
            continue;
        }
        let relative = display_path(entry.path().strip_prefix(path).unwrap_or(entry.path()));
        found.push((relative, entry.into_path()));
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));

    Ok(found
        .into_iter()
        .map(|(relative, fs_path)| SourceFile {
            display: join_display(&root, &relative),
            fs_path,
        })
        .collect())
}

/// Whether the extension, ignoring case, is one of `exts`.
fn has_extension(path: &Path, exts: &[&str]) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| exts.iter().any(|e| ext.eq_ignore_ascii_case(e)))
}

/// `.md` or `.mdx`, case-insensitive.
fn is_markdown(path: &Path) -> bool {
    has_extension(path, &["md", "mdx"])
}

/// `.pdf`, case-insensitive.
fn is_pdf(path: &Path) -> bool {
    has_extension(path, &["pdf"])
}

/// `.log`, case-insensitive.
fn is_log(path: &Path) -> bool {
    has_extension(path, &["log"])
}

/// Files a directory walk picks up.
fn is_supported(path: &Path) -> bool {
    is_markdown(path) || is_pdf(path) || is_log(path)
}

/// Platform-independent display form: `/` separators, no leading `./`.
fn display_path(path: &Path) -> String {
    let s = path.to_string_lossy().replace('\\', "/");
    let mut rest = s.as_str();
    while let Some(stripped) = rest.strip_prefix("./") {
        rest = stripped;
    }
    rest.to_owned()
}

fn join_display(root: &str, relative: &str) -> String {
    match root {
        "" | "." => relative.to_owned(),
        _ if root.ends_with('/') => format!("{root}{relative}"),
        _ => format!("{root}/{relative}"),
    }
}

/// Reads and extracts one file, applying `--top-k` (and, for logs,
/// `--focus-failures`) and capping serialized spans. The document's
/// `profile` field is filled in later by [`extract_all`].
fn extract_file(extractors: &Extractors, file: &SourceFile, options: Options) -> Result<Document> {
    let extractor = &extractors.documents;
    let top_k = options.top_k;
    let cap = options.max_spans;
    if options.force_log || is_log(&file.fs_path) {
        let log_options = LogOptions {
            focus_failures: options.focus_failures,
            top_k,
        };
        let result = scratee_log::extract_log_file(&extractors.logs, &file.fs_path, log_options)
            .with_context(|| format!("cannot extract {}", file.display))?;
        let remediations = options
            .include_fixes
            .then(|| collect_remediations(result.terms.iter().map(|t| (t.term.as_str(), t.kind))));
        return Ok(Document {
            path: file.display.clone(),
            profile: None,
            resolved_profile: result.profile.clone(),
            content: Content::log(result, cap),
            remediations,
        });
    }
    if is_pdf(&file.fs_path) {
        let result = scratee_pdf::extract_pdf_file(&file.fs_path, extractor, top_k)
            .with_context(|| format!("cannot extract {}", file.display))?;
        let remediations = options.include_fixes.then(|| {
            collect_remediations(
                result
                    .summary
                    .terms
                    .iter()
                    .map(|t| (t.term.as_str(), t.kind)),
            )
        });
        return Ok(Document {
            path: file.display.clone(),
            profile: None,
            resolved_profile: result.profile,
            content: Content::Pdf {
                format: "pdf",
                summary: result.summary,
                pages: result
                    .pages
                    .into_iter()
                    .map(|p| PageOut::new(p, cap))
                    .collect(),
            },
            remediations,
        });
    }

    let input = fs::read_to_string(&file.fs_path)
        .with_context(|| format!("cannot read {}", file.display))?;
    let mut result = extractor.extract(&input);
    if let Some(k) = top_k {
        result.terms.truncate(k);
        result.metadata_tags = scratee_core::scorer::metadata_tags(&result.terms);
    }
    let remediations = options
        .include_fixes
        .then(|| collect_remediations(result.terms.iter().map(|t| (t.term.as_str(), t.kind))));
    Ok(Document {
        path: file.display.clone(),
        profile: None,
        resolved_profile: result.profile,
        content: Content::Markdown {
            input_bytes: result.input_bytes,
            total_lines: input.lines().count(),
            terms: result
                .terms
                .into_iter()
                .map(|t| TermOut::from_core(t, cap))
                .collect(),
            metadata_tags: result.metadata_tags,
        },
        remediations,
    })
}

fn is_broken_pipe(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        let io_kind = cause
            .downcast_ref::<io::Error>()
            .map(io::Error::kind)
            .or_else(|| {
                cause
                    .downcast_ref::<serde_json::Error>()
                    .and_then(serde_json::Error::io_error_kind)
            });
        io_kind == Some(io::ErrorKind::BrokenPipe)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_path_normalizes() {
        assert_eq!(display_path(Path::new("./fixtures/a.md")), "fixtures/a.md");
        assert_eq!(display_path(Path::new("././x")), "x");
        assert_eq!(display_path(Path::new(r"docs\sub\a.md")), "docs/sub/a.md");
        assert_eq!(display_path(Path::new(".")), ".");
    }

    #[test]
    fn join_display_handles_roots() {
        assert_eq!(join_display(".", "a.md"), "a.md");
        assert_eq!(join_display("", "a.md"), "a.md");
        assert_eq!(join_display("docs", "a.md"), "docs/a.md");
        assert_eq!(join_display("docs/", "a.md"), "docs/a.md");
    }

    #[test]
    fn markdown_extensions() {
        assert!(is_markdown(Path::new("a.md")));
        assert!(is_markdown(Path::new("a.MDX")));
        assert!(!is_markdown(Path::new("a.txt")));
        assert!(!is_markdown(Path::new("md")));
    }

    #[test]
    fn pdf_extensions() {
        assert!(is_pdf(Path::new("a.pdf")));
        assert!(is_pdf(Path::new("dir/a.PDF")));
        assert!(!is_pdf(Path::new("pdf")));
        assert!(!is_pdf(Path::new("a.pdf.txt")));
        assert!(is_supported(Path::new("a.Pdf")));
        assert!(is_supported(Path::new("a.mdx")));
        assert!(!is_supported(Path::new("a.markdown")));
    }

    #[test]
    fn log_extensions() {
        assert!(is_log(Path::new("build.log")));
        assert!(is_log(Path::new("ci/Jenkins.LOG")));
        assert!(!is_log(Path::new("log")));
        assert!(!is_log(Path::new("a.log.txt")));
        assert!(is_supported(Path::new("a.Log")));
    }

    #[test]
    fn profile_names_and_files() {
        assert_eq!(
            load_profile("logs").map(|p| p.name).ok().as_deref(),
            Some("logs")
        );
        assert_eq!(
            load_profile("default-tech").map(|p| p.name).ok().as_deref(),
            Some("default-tech")
        );
        let err = load_profile("no-such-profile.toml")
            .err()
            .map(|e| format!("{e:#}"))
            .unwrap_or_default();
        assert!(
            err.contains("built-in profiles: default-tech, logs"),
            "{err}"
        );
    }

    #[test]
    fn cli_definition_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    fn term(spans: usize, lines: Option<usize>, cap: Option<usize>) -> TermOut {
        TermOut::new(
            (
                "X".to_owned(),
                "x".to_owned(),
                TermKind::Acronym,
                0.5,
                spans,
            ),
            (0..spans).map(|i| Span::new(i * 2, i * 2 + 1)).collect(),
            lines.map(|n| (1..=n).collect()),
            cap,
        )
    }

    #[test]
    fn spans_and_lines_are_capped_with_exact_count() {
        let t = term(8, Some(6), Some(5));
        assert_eq!((t.count, t.spans.len()), (8, 5));
        assert_eq!(t.lines.as_ref().map(Vec::len), Some(5));
        assert!(t.spans_truncated);
        let t = term(5, Some(5), Some(5));
        assert!(!t.spans_truncated);
        let t = term(8, None, None);
        assert_eq!(t.spans.len(), 8);
        assert!(!t.spans_truncated);
        let json = serde_json::to_string(&term(2, None, Some(5))).unwrap_or_default();
        assert!(
            !json.contains("spans_truncated") && !json.contains("lines"),
            "{json}"
        );
        let json = serde_json::to_string(&term(6, Some(1), Some(5))).unwrap_or_default();
        assert!(
            json.ends_with(r#""lines":[1],"spans_truncated":true}"#),
            "{json}"
        );
    }

    #[test]
    fn formatting_helpers() {
        assert_eq!(plural(1, "term"), "1 term");
        assert_eq!(plural(0, "term"), "0 terms");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(3482), "3.4 KB");
        assert_eq!(human_bytes(5 * 1024 * 1024 / 2), "2.5 MB");
        assert_eq!(clip("short"), "short");
        let long = "a".repeat(60);
        assert_eq!(clip(&long).chars().count(), MAX_TABLE_TERM_CHARS);
        assert!(clip(&long).ends_with('…'));
    }

    fn sink(args: &[&str], tty: bool) -> Option<Sink> {
        let mut full = vec!["scratee", "extract", "x.md"];
        full.extend_from_slice(args);
        let Ok(Cli {
            command: Command::Extract(a),
        }) = Cli::try_parse_from(full)
        else {
            return None;
        };
        stdout_sink(&a, tty).ok()
    }

    #[test]
    fn output_format_resolution() {
        assert_eq!(sink(&[], true), Some(Sink::Table));
        assert_eq!(sink(&[], false), Some(Sink::Json { pretty: false }));
        assert_eq!(sink(&["--json"], true), Some(Sink::Json { pretty: false }));
        assert_eq!(
            sink(&["--format", "json"], true),
            Some(Sink::Json { pretty: false })
        );
        assert_eq!(sink(&["--pretty"], true), Some(Sink::Json { pretty: true }));
        assert_eq!(sink(&["--jsonl"], true), Some(Sink::Jsonl));
        assert_eq!(sink(&["--format", "table"], false), Some(Sink::Table));
        assert_eq!(sink(&["--format", "table", "--pretty"], true), None);
        assert_eq!(sink(&["--json", "--format", "table"], true), None);
        assert_eq!(sink(&["--all-spans", "--max-spans", "3"], true), None);
    }
}
