//! `scratee`: extract exact technical identifiers from Markdown, PDF and log
//! files.
//!
//! ```text
//! scratee extract <PATH> [--profile <NAME|FILE>] [--top-k <N>] [--focus-failures] [--pretty] [--jsonl]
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
//! file, and then applies to every file. Without it, the report's `profile`
//! is `default-tech` and each `.log` document carries `"profile": "logs"`.

use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use scratee_core::{ExtractedTerm, Extractor, Profile};
use scratee_log::{LogExtractionResult, LogOptions, LogTerm};
use scratee_pdf::{PdfDocumentSummary, PdfPageResult};
use serde::Serialize;
use walkdir::WalkDir;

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

#[derive(Debug, Args)]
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

    /// For .log files, extract only failure lines (error, fatal, panic, exception, failed,
    /// killed, timeout, ...) and the 3 lines on either side.
    #[arg(long)]
    focus_failures: bool,

    /// Pretty-print the JSON output.
    #[arg(long, conflicts_with = "jsonl")]
    pretty: bool,

    /// Emit one JSON object per document, one per line.
    #[arg(long)]
    jsonl: bool,
}

/// Default output: one JSON object for the whole run.
#[derive(Debug, Serialize)]
struct Report<'a> {
    engine_version: &'a str,
    profile: &'a str,
    files_processed: usize,
    documents: Vec<Document>,
}

/// Extraction result for one file.
#[derive(Debug, Serialize)]
struct Document {
    path: String,
    /// The profile used, when it differs from the report's `profile`.
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<String>,
    #[serde(flatten)]
    content: Content,
}

/// The format-specific part of a [`Document`], flattened into it.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Content {
    /// Markdown: the `scratee-core` result, as in the v1 schema.
    Markdown {
        input_bytes: usize,
        terms: Vec<ExtractedTerm>,
        metadata_tags: Vec<String>,
    },
    /// PDF: `"format": "pdf"`, the document summary (whose `terms` carry
    /// `pages` instead of `spans`), and per-page results whose spans index
    /// each page's normalized text.
    Pdf {
        format: &'static str,
        #[serde(flatten)]
        summary: PdfDocumentSummary,
        pages: Vec<PdfPageResult>,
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
        terms: Vec<LogTerm>,
        metadata_tags: Vec<String>,
    },
}

impl Content {
    fn log(result: LogExtractionResult) -> Self {
        Self::Log {
            format: "log",
            total_lines: result.total_lines,
            processed_lines: result.processed_lines,
            json_lines_detected: result.json_lines_detected,
            ansi_stripped: result.ansi_stripped,
            input_bytes: result.input_bytes,
            normalized_bytes: result.normalized_bytes,
            terms: result.terms,
            metadata_tags: result.metadata_tags,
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

fn run(cli: Cli) -> Result<()> {
    let Command::Extract(args) = cli.command;
    let extractors = load_extractors(args.profile.as_deref())?;
    let files = collect_files(&args.path)?;
    let engine_version = scratee_core::ENGINE_VERSION;
    let profile = extractors.documents.profile().name.as_str();
    let options = Options {
        top_k: args.top_k,
        focus_failures: args.focus_failures,
    };

    let mut out = BufWriter::new(io::stdout().lock());
    if args.jsonl {
        for file in &files {
            let document = extract_file(&extractors, file, options)?;
            let line = JsonlLine {
                engine_version,
                profile: document.profile.as_deref().unwrap_or(profile),
                path: &document.path,
                content: &document.content,
            };
            serde_json::to_writer(&mut out, &line)?;
            out.write_all(b"\n")?;
        }
    } else {
        let documents = files
            .iter()
            .map(|file| extract_file(&extractors, file, options))
            .collect::<Result<Vec<_>>>()?;
        let report = Report {
            engine_version,
            profile,
            files_processed: documents.len(),
            documents,
        };
        if args.pretty {
            serde_json::to_writer_pretty(&mut out, &report)?;
        } else {
            serde_json::to_writer(&mut out, &report)?;
        }
        out.write_all(b"\n")?;
    }
    out.flush()?;
    Ok(())
}

/// Per-file extraction options.
#[derive(Debug, Clone, Copy)]
struct Options {
    top_k: Option<usize>,
    focus_failures: bool,
}

/// Builds the extractors: `--profile` for every file, or the embedded
/// `default-tech` for documents and `logs` for `.log` files.
fn load_extractors(profile: Option<&str>) -> Result<Extractors> {
    let Some(profile) = profile else {
        return Ok(Extractors {
            documents: Extractor::default_tech()?,
            logs: Extractor::logs()?,
        });
    };
    let extractor = Extractor::new(load_profile(profile)?)?;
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
/// `--focus-failures`).
fn extract_file(extractors: &Extractors, file: &SourceFile, options: Options) -> Result<Document> {
    let extractor = &extractors.documents;
    let top_k = options.top_k;
    if is_log(&file.fs_path) {
        let log_options = LogOptions {
            focus_failures: options.focus_failures,
            top_k,
        };
        let result = scratee_log::extract_log_file(&extractors.logs, &file.fs_path, log_options)
            .with_context(|| format!("cannot extract {}", file.display))?;
        let profile = (result.profile != extractor.profile().name).then(|| result.profile.clone());
        return Ok(Document {
            path: file.display.clone(),
            profile,
            content: Content::log(result),
        });
    }
    if is_pdf(&file.fs_path) {
        let result = scratee_pdf::extract_pdf_file(&file.fs_path, extractor, top_k)
            .with_context(|| format!("cannot extract {}", file.display))?;
        return Ok(Document {
            path: file.display.clone(),
            profile: None,
            content: Content::Pdf {
                format: "pdf",
                summary: result.summary,
                pages: result.pages,
            },
        });
    }

    let input = fs::read_to_string(&file.fs_path)
        .with_context(|| format!("cannot read {}", file.display))?;
    let mut result = extractor.extract(&input);
    if let Some(k) = top_k {
        result.terms.truncate(k);
        result.metadata_tags = scratee_core::scorer::metadata_tags(&result.terms);
    }
    Ok(Document {
        path: file.display.clone(),
        profile: None,
        content: Content::Markdown {
            input_bytes: result.input_bytes,
            terms: result.terms,
            metadata_tags: result.metadata_tags,
        },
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
}
