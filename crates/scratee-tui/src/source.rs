//! Reading an input file and extracting it into one [`Document`] model,
//! whatever its format.
//!
//! Every span in a [`Document`] indexes one of its [`Text`]s exactly: the
//! file itself for Markdown and plain text, the normalized log text that
//! `scratee_log::normalize_log_with` returns for logs, and each page's
//! normalized text from `scratee_pdf::read_pdf_text` for PDFs.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// Default size limit for input files, in MiB (`--max-mb`).
pub const DEFAULT_MAX_MB: u64 = 64;

/// `512 B`, `3.4 KB`, `120.3 MB` (powers of 1024).
#[must_use]
pub fn human_bytes(bytes: u64) -> String {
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
use scratee_core::{ExtractionResult, Extractor, Span, TermKind};
use scratee_log::{LogExtractionResult, LogOptions};
use scratee_pdf::{PdfExtractionResult, PdfOptions};

/// How an input file is read, chosen from its extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// `.md`, `.mdx` or `.markdown`.
    Markdown,
    /// `.log`: normalized with `scratee-log`.
    Log,
    /// `.pdf`: page texts read with `scratee-pdf`.
    Pdf,
    /// Anything else, read as UTF-8 text.
    Text,
}

impl Format {
    /// The format for `path`, by extension (any case).
    #[must_use]
    pub fn from_path(path: &Path) -> Self {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("md" | "mdx" | "markdown") => Self::Markdown,
            Some("log") => Self::Log,
            Some("pdf") => Self::Pdf,
            _ => Self::Text,
        }
    }

    /// Name shown in the header and written to exports.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Markdown => "markdown",
            Self::Log => "logs",
            Self::Pdf => "pdf",
            Self::Text => "text",
        }
    }
}

/// Extraction options the UI can change.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Options {
    /// Keep at most this many document-level terms.
    pub top_k: Option<usize>,
    /// For logs, extract only failure lines and their context.
    pub focus_failures: bool,
}

/// The decoded input, kept so the document can be extracted again.
#[derive(Debug, Clone)]
enum Input {
    /// The whole file as text (Markdown, plain text, logs).
    Text(String),
    /// Normalized PDF page texts; element `i` is page `i + 1`.
    Pages(Vec<String>),
}

/// An input file, read once.
#[derive(Debug, Clone)]
pub struct Source {
    path: PathBuf,
    format: Format,
    input: Input,
}

impl Source {
    /// Reads `path`, refusing files larger than `max_bytes` before reading
    /// them (`None`: no limit). Text is decoded as UTF-8, with invalid
    /// sequences replaced by `U+FFFD`, so spans index exactly the string
    /// shown.
    ///
    /// # Errors
    ///
    /// If the path is not a readable file, is over the limit, or is a PDF
    /// that cannot be parsed.
    pub fn load(path: &Path, max_bytes: Option<u64>) -> Result<Self> {
        let meta =
            fs::metadata(path).with_context(|| format!("cannot access {}", path.display()))?;
        if !meta.is_file() {
            bail!("{} is not a file", path.display());
        }
        if let Some(limit) = max_bytes.filter(|&limit| meta.len() > limit) {
            bail!(
                "{} is {}, over the {} limit (--max-mb raises it, --max-mb 0 removes it)",
                path.display(),
                human_bytes(meta.len()),
                human_bytes(limit)
            );
        }
        let bytes = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
        let format = Format::from_path(path);
        if format == Format::Pdf {
            let pages = scratee_pdf::read_pdf_text(&bytes, &PdfOptions::default())
                .with_context(|| format!("cannot read PDF {}", path.display()))?;
            return Ok(Self::from_pages(path, pages));
        }
        let text = String::from_utf8_lossy(&bytes).into_owned();
        Ok(Self::from_text(path, format, text))
    }

    /// A source from text already in memory. A [`Format::Pdf`] `format` is
    /// treated as a single page.
    #[must_use]
    pub fn from_text(path: &Path, format: Format, text: String) -> Self {
        let input = if format == Format::Pdf {
            Input::Pages(vec![text])
        } else {
            Input::Text(text)
        };
        Self {
            path: path.to_path_buf(),
            format,
            input,
        }
    }

    /// A PDF source from normalized page texts.
    #[must_use]
    pub fn from_pages(path: &Path, pages: Vec<String>) -> Self {
        Self {
            path: path.to_path_buf(),
            format: Format::Pdf,
            input: Input::Pages(pages),
        }
    }

    /// The path the source was read from.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The input format.
    #[must_use]
    pub const fn format(&self) -> Format {
        self.format
    }

    /// The file name, for the header.
    #[must_use]
    pub fn display_name(&self) -> String {
        self.path.file_name().map_or_else(
            || self.path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        )
    }

    /// `<input_stem>.scratee.json`, next to the input file.
    #[must_use]
    pub fn export_path(&self) -> PathBuf {
        let stem = self
            .path
            .file_stem()
            .map_or_else(|| "scratee".into(), |s| s.to_string_lossy().into_owned());
        self.path.with_file_name(format!("{stem}.scratee.json"))
    }

    /// Extracts the document with `extractor`.
    ///
    /// # Errors
    ///
    /// Only if `scratee-pdf` fails to build its matchers, which its own
    /// tests rule out.
    pub fn extract(&self, extractor: &Extractor, options: Options) -> Result<Document> {
        match (&self.input, self.format) {
            (Input::Text(text), Format::Log) => Ok(extract_log(text, extractor, options)),
            (Input::Text(text), format) => Ok(extract_text(text, format, extractor, options)),
            (Input::Pages(pages), _) => extract_pdf(pages, extractor, options),
        }
    }
}

/// One string that spans index, split into lines for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
    content: String,
    /// Byte offset where each line starts; never empty.
    line_starts: Vec<usize>,
    /// Number shown for each line, when it is not `index + 1` (log lines
    /// show their input line).
    line_numbers: Option<Vec<usize>>,
    /// 1-indexed PDF page.
    page: Option<u32>,
}

impl Text {
    fn new(content: String, line_numbers: Option<Vec<usize>>, page: Option<u32>) -> Self {
        // A trailing newline ends the last line rather than starting one.
        let line_starts = std::iter::once(0)
            .chain(content.match_indices('\n').map(|(i, _)| i + 1))
            .filter(|&start| start == 0 || start < content.len())
            .collect();
        Self {
            content,
            line_starts,
            line_numbers,
            page,
        }
    }

    /// The full text.
    #[must_use]
    pub fn content(&self) -> &str {
        &self.content
    }

    /// The 1-indexed PDF page, if this text is a page.
    #[must_use]
    pub const fn page(&self) -> Option<u32> {
        self.page
    }

    /// Number of lines (at least 1).
    #[must_use]
    pub fn line_count(&self) -> usize {
        self.line_starts.len()
    }

    /// Index of the line holding byte `offset` (clamped to the last line).
    #[must_use]
    pub fn line_index(&self, offset: usize) -> usize {
        self.line_starts
            .partition_point(|&start| start <= offset)
            .saturating_sub(1)
    }

    /// Line `index` without its `\n` (or `\r\n`), and the byte offset it
    /// starts at.
    #[must_use]
    pub fn line(&self, index: usize) -> Option<(usize, &str)> {
        let start = *self.line_starts.get(index)?;
        let end = self
            .line_starts
            .get(index + 1)
            .map_or(self.content.len(), |next| next.saturating_sub(1));
        let line = self.content.get(start..end)?;
        let line = line.strip_suffix('\n').unwrap_or(line);
        Some((start, line.strip_suffix('\r').unwrap_or(line)))
    }

    /// The number shown for line `index`.
    #[must_use]
    pub fn line_number(&self, index: usize) -> usize {
        self.line_numbers
            .as_ref()
            .and_then(|numbers| numbers.get(index).copied())
            .unwrap_or(index + 1)
    }
}

/// One occurrence of a term: a span into `texts[text]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Occurrence {
    /// Index into [`Document::texts`].
    pub text: usize,
    /// Exact byte range in that text.
    pub span: Span,
}

/// A document-level term, with every occurrence.
#[derive(Debug, Clone, PartialEq)]
pub struct Term {
    /// Canonical display form.
    pub term: String,
    /// Lowercase normalized tag.
    pub normalized: String,
    /// Kind assigned by the matchers.
    pub kind: TermKind,
    /// Score in `[0.0, 1.0]`.
    pub score: f64,
    /// Number of occurrences.
    pub count: usize,
    /// Occurrences in text order.
    pub occurrences: Vec<Occurrence>,
}

/// The library result a document was built from, kept for export.
#[derive(Debug, Clone, PartialEq)]
pub enum Extraction {
    /// Markdown or plain text: the `scratee-core` result.
    Core(ExtractionResult),
    /// A `scratee-log` result.
    Log(LogExtractionResult),
    /// A `scratee-pdf` result.
    Pdf(PdfExtractionResult),
}

/// An extracted document, ready to display.
#[derive(Debug, Clone, PartialEq)]
pub struct Document {
    /// Input format.
    pub format: Format,
    /// Name of the `scratee-core` profile used.
    pub profile: String,
    /// Size shown in the header: `120 lines`, `40 of 900 lines`, `3 pages`.
    pub extent: String,
    /// Texts that the occurrence spans index.
    pub texts: Vec<Text>,
    /// Terms in rank order, capped at `top_k`.
    pub terms: Vec<Term>,
    /// Input lines (1-indexed) that are failure lines, for logs.
    pub failure_lines: Vec<usize>,
    /// The library result, capped at `top_k`.
    pub extraction: Extraction,
}

impl Document {
    /// Whether input line `number` is a log failure line.
    #[must_use]
    pub fn is_failure_line(&self, number: usize) -> bool {
        self.failure_lines.binary_search(&number).is_ok()
    }
}

/// Deduplicated normalized tags, in rank order.
pub(crate) fn tags<'a>(normalized: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    normalized
        .filter(|n| seen.insert(*n))
        .map(str::to_owned)
        .collect()
}

fn occurrences(spans: &[Span], text: usize) -> Vec<Occurrence> {
    spans
        .iter()
        .map(|&span| Occurrence { text, span })
        .collect()
}

fn extract_text(text: &str, format: Format, extractor: &Extractor, options: Options) -> Document {
    let mut result = extractor.extract(text);
    if let Some(k) = options.top_k {
        result.terms.truncate(k);
        result.metadata_tags = tags(result.terms.iter().map(|t| t.normalized.as_str()));
    }
    let terms = result
        .terms
        .iter()
        .map(|t| Term {
            term: t.term.clone(),
            normalized: t.normalized.clone(),
            kind: t.kind,
            score: t.score,
            count: t.count,
            occurrences: occurrences(&t.spans, 0),
        })
        .collect();
    Document {
        format,
        profile: result.profile.clone(),
        extent: plural(text.lines().count(), "line"),
        texts: vec![Text::new(text.to_owned(), None, None)],
        terms,
        failure_lines: Vec::new(),
        extraction: Extraction::Core(result),
    }
}

fn extract_log(text: &str, extractor: &Extractor, options: Options) -> Document {
    let log_options = LogOptions {
        focus_failures: options.focus_failures,
        top_k: options.top_k,
    };
    let normalized = scratee_log::normalize_log_with(text, &log_options);
    let result = scratee_log::extract_normalized(extractor, &normalized, options.top_k);
    let terms = result
        .terms
        .iter()
        .map(|t| Term {
            term: t.term.clone(),
            normalized: t.normalized.clone(),
            kind: t.kind,
            score: t.score,
            count: t.count,
            occurrences: occurrences(&t.spans, 0),
        })
        .collect();
    let extent = if result.processed_lines == result.total_lines {
        plural(result.total_lines, "line")
    } else {
        format!(
            "{} of {}",
            result.processed_lines,
            plural(result.total_lines, "line")
        )
    };
    let failure_lines = normalized.failure_lines.clone();
    let line_numbers = Some(normalized.source_lines.clone());
    Document {
        format: Format::Log,
        profile: result.profile.clone(),
        extent,
        texts: vec![Text::new(normalized.text, line_numbers, None)],
        terms,
        failure_lines,
        extraction: Extraction::Log(result),
    }
}

fn extract_pdf(pages: &[String], extractor: &Extractor, options: Options) -> Result<Document> {
    // Pages are extracted without `top_k`, so every page keeps the spans of
    // every document-level term; only the summary is capped.
    let mut result = scratee_pdf::extract_page_texts(pages, extractor, None)?;
    if let Some(k) = options.top_k {
        let summary = &mut result.summary;
        summary.terms.truncate(k);
        summary.metadata_tags = tags(summary.terms.iter().map(|t| t.normalized.as_str()));
    }
    let terms = result
        .summary
        .terms
        .iter()
        .map(|t| {
            let occurrences = t
                .pages
                .iter()
                .filter_map(|&page| {
                    let index = usize::try_from(page.checked_sub(1)?).ok()?;
                    let found = result
                        .pages
                        .get(index)?
                        .terms
                        .iter()
                        .find(|p| p.kind == t.kind && p.normalized == t.normalized)?;
                    Some(occurrences(&found.spans, index))
                })
                .flatten()
                .collect();
            Term {
                term: t.term.clone(),
                normalized: t.normalized.clone(),
                kind: t.kind,
                score: t.score,
                count: t.count,
                occurrences,
            }
        })
        .collect();
    let texts = (1u32..)
        .zip(pages)
        .map(|(page, text)| Text::new(text.clone(), None, Some(page)))
        .collect();
    Ok(Document {
        format: Format::Pdf,
        profile: result.profile.clone(),
        extent: plural(result.summary.total_pages, "page"),
        texts,
        terms,
        failure_lines: Vec::new(),
        extraction: Extraction::Pdf(result),
    })
}

/// `1 line`, `2 lines`.
#[must_use]
pub fn plural(n: usize, unit: &str) -> String {
    if n == 1 {
        format!("1 {unit}")
    } else {
        format!("{n} {unit}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_tech() -> Extractor {
        match Extractor::default_tech() {
            Ok(e) => e,
            Err(e) => panic!("{e}"),
        }
    }

    fn logs() -> Extractor {
        match Extractor::logs() {
            Ok(e) => e,
            Err(e) => panic!("{e}"),
        }
    }

    fn extract(source: &Source, extractor: &Extractor, options: Options) -> Document {
        match source.extract(extractor, options) {
            Ok(d) => d,
            Err(e) => panic!("{e}"),
        }
    }

    /// Every occurrence slices its text to a spelling of the term.
    fn assert_spans_exact(doc: &Document) {
        for term in &doc.terms {
            assert_eq!(term.occurrences.len(), term.count, "{}", term.term);
            for occ in &term.occurrences {
                let text = doc.texts[occ.text].content();
                let raw = occ.span.slice(text).unwrap_or_default();
                assert_eq!(
                    raw.to_lowercase().replace('.', ""),
                    term.normalized.replace('.', ""),
                    "{}",
                    term.term
                );
            }
        }
    }

    #[test]
    fn format_from_extension() {
        assert_eq!(Format::from_path(Path::new("a/B.MD")), Format::Markdown);
        assert_eq!(Format::from_path(Path::new("x.mdx")), Format::Markdown);
        assert_eq!(Format::from_path(Path::new("ci.Log")), Format::Log);
        assert_eq!(Format::from_path(Path::new("spec.PDF")), Format::Pdf);
        assert_eq!(Format::from_path(Path::new("notes.txt")), Format::Text);
        assert_eq!(Format::from_path(Path::new("Makefile")), Format::Text);
    }

    #[test]
    fn export_path_sits_next_to_input() {
        let s = Source::from_text(Path::new("dir/build.log"), Format::Log, String::new());
        assert_eq!(s.export_path(), Path::new("dir/build.scratee.json"));
        assert_eq!(s.display_name(), "build.log");
    }

    #[test]
    fn text_lines_strip_newlines_and_carriage_returns() {
        let t = Text::new("é one\r\ntwo\n\nlast".to_owned(), None, None);
        assert_eq!(t.line_count(), 4);
        assert_eq!(t.line(0), Some((0, "é one")));
        assert_eq!(t.line(1), Some((8, "two")));
        assert_eq!(t.line(2), Some((12, "")));
        assert_eq!(t.line(3), Some((13, "last")));
        assert_eq!(t.line(4), None);
        assert_eq!(t.line_index(0), 0);
        assert_eq!(t.line_index(9), 1);
        assert_eq!(t.line_index(999), 3);
        assert_eq!(t.line_number(3), 4);

        let t = Text::new("a\nb\n".to_owned(), None, None);
        assert_eq!(t.line_count(), 2);
        assert_eq!(t.line(1), Some((2, "b")));
        assert_eq!(t.line_index(4), 1);
        let t = Text::new(String::new(), None, None);
        assert_eq!((t.line_count(), t.line(0)), (1, Some((0, ""))));
        let t = Text::new("\n".to_owned(), None, None);
        assert_eq!((t.line_count(), t.line(0)), (1, Some((0, ""))));
    }

    #[test]
    fn markdown_spans_index_the_file() {
        let input = "# Ünïcödé `ECONNREFUSED`\n\n🚀 Call `retryWithBackoff()` on ECONNREFUSED.\n";
        let s = Source::from_text(Path::new("a.md"), Format::Markdown, input.to_owned());
        let doc = extract(&s, &default_tech(), Options::default());
        assert_eq!(doc.profile, "default-tech");
        assert_eq!(doc.extent, "3 lines");
        assert!(
            doc.terms
                .iter()
                .any(|t| t.term == "ECONNREFUSED" && t.count == 2)
        );
        assert_spans_exact(&doc);
    }

    #[test]
    fn top_k_caps_terms_and_tags() {
        let input = "ECONNREFUSED SIGKILL CVE-2026-18421 state_root parseFlow()";
        let s = Source::from_text(Path::new("a.txt"), Format::Text, input.to_owned());
        let full = extract(&s, &default_tech(), Options::default());
        let top = extract(
            &s,
            &default_tech(),
            Options {
                top_k: Some(2),
                ..Options::default()
            },
        );
        assert_eq!(top.terms.len(), 2);
        assert_eq!(top.terms, full.terms[..2]);
        let Extraction::Core(core) = &top.extraction else {
            panic!("core result expected")
        };
        assert_eq!(core.terms.len(), 2);
        assert_eq!(core.metadata_tags.len(), 2);
    }

    #[test]
    fn log_spans_index_normalized_text_and_keep_input_lines() {
        let input = "2026-12-13T17:52:01Z \u{1b}[32mINFO\u{1b}[0m boot ok\n\
                     step two\n\
                     2026-12-13T17:52:02Z \u{1b}[31mERROR\u{1b}[0m upstream ERR_CONNECTION_RESET ✗\n";
        let s = Source::from_text(Path::new("ci.log"), Format::Log, input.to_owned());
        let doc = extract(&s, &logs(), Options::default());
        assert_eq!(doc.profile, "logs");
        assert_eq!(doc.extent, "3 lines");
        assert_eq!(doc.failure_lines, vec![3]);
        let term = doc
            .terms
            .iter()
            .find(|t| t.term == "ERR_CONNECTION_RESET")
            .unwrap_or_else(|| panic!("{:?}", doc.terms));
        let occ = term.occurrences[0];
        let text = &doc.texts[0];
        let line = text.line_index(occ.span.start);
        assert_eq!(text.line_number(line), 3);
        assert!(doc.is_failure_line(3));
        assert_spans_exact(&doc);
    }

    #[test]
    fn focus_failures_narrows_logs() {
        let mut input = String::from("ERROR ECONNREFUSED here\n");
        for i in 0..10 {
            input.push_str(&format!("routine line {i} uses state_root\n"));
        }
        let s = Source::from_text(Path::new("ci.log"), Format::Log, input);
        let all = extract(&s, &logs(), Options::default());
        let focus = extract(
            &s,
            &logs(),
            Options {
                focus_failures: true,
                ..Options::default()
            },
        );
        assert_eq!(all.extent, "11 lines");
        assert_eq!(focus.extent, "4 of 11 lines");
        assert_spans_exact(&focus);
    }

    #[test]
    fn pdf_terms_gather_spans_from_every_page() {
        let pages = vec![
            "Page one: ECONNREFUSED and CVE-2026-18421.".to_owned(),
            "Ünïcödé page two: ECONNREFUSED again.".to_owned(),
        ];
        let s = Source::from_pages(Path::new("spec.pdf"), pages);
        let doc = extract(
            &s,
            &default_tech(),
            Options {
                top_k: Some(1),
                ..Options::default()
            },
        );
        assert_eq!(doc.extent, "2 pages");
        assert_eq!(doc.terms.len(), 1);
        let term = &doc.terms[0];
        assert_eq!(term.term, "ECONNREFUSED");
        assert_eq!(
            term.occurrences.iter().map(|o| o.text).collect::<Vec<_>>(),
            vec![0, 1]
        );
        assert_eq!(doc.texts[1].page(), Some(2));
        assert_spans_exact(&doc);
    }

    #[test]
    fn pdf_file_loads_through_scratee_pdf() {
        let bytes = match scratee_pdf::fixtures::text_pdf(&["Retry on ECONNREFUSED"]) {
            Ok(b) => b,
            Err(e) => panic!("{e}"),
        };
        let path = std::env::temp_dir().join(format!("scratee-tui-{}.pdf", std::process::id()));
        if let Err(e) = fs::write(&path, bytes) {
            panic!("{e}");
        }
        let loaded = Source::load(&path, Some(1024 * 1024));
        let _ = fs::remove_file(&path);
        let s = loaded.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(s.format(), Format::Pdf);
        let doc = extract(&s, &default_tech(), Options::default());
        assert_eq!(
            doc.terms.first().map(|t| t.term.as_str()),
            Some("ECONNREFUSED")
        );
    }

    #[test]
    fn load_rejects_directories() {
        let err = Source::load(&std::env::temp_dir(), None).map(|_| ());
        assert!(err.is_err());
    }

    #[test]
    fn load_enforces_the_size_limit_before_reading() {
        let path = std::env::temp_dir().join(format!("scratee-tui-size-{}.md", std::process::id()));
        if let Err(e) = fs::write(&path, "ECONNREFUSED ".repeat(200)) {
            panic!("{e}");
        }
        let over = Source::load(&path, Some(1024)).map(|_| ());
        let at = Source::load(&path, Some(2600)).map(|_| ());
        let unlimited = Source::load(&path, None).map(|_| ());
        let _ = fs::remove_file(&path);
        let message = format!(
            "{:#}",
            over.err().unwrap_or_else(|| anyhow::anyhow!("loaded"))
        );
        assert!(
            message.contains("is 2.5 KB, over the 1.0 KB limit"),
            "{message}"
        );
        assert!(at.is_ok() && unlimited.is_ok());
    }

    #[test]
    fn human_bytes_units() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(2600), "2.5 KB");
        assert_eq!(human_bytes(64 * 1024 * 1024), "64.0 MB");
    }
}
