//! Writing the extraction the UI shows (filtered, capped at `top_k`) as
//! indented UTF-8 JSON.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use scratee_core::{ExtractionResult, TermKind};
use scratee_log::LogExtractionResult;
use scratee_pdf::PdfExtractionResult;
use serde::Serialize;

use crate::source::{Document, Extraction, tags};

/// The export file: where the result came from and how it was narrowed,
/// then the library result itself (the `scratee-core`, `scratee-log` or
/// `scratee-pdf` schema).
#[derive(Debug, Serialize)]
struct Export<'a> {
    source: String,
    format: &'static str,
    focus_failures: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    top_k: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    filter: Option<&'a str>,
    #[serde(skip_serializing_if = "<[TermKind]>::is_empty")]
    hidden_kinds: &'a [TermKind],
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline: Option<BaselineOut<'a>>,
    result: ResultOut,
}

/// The baseline comparison, as written to the export.
#[derive(Debug, Serialize)]
struct BaselineOut<'a> {
    source: String,
    new_only: bool,
    new_terms: &'a [&'a str],
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum ResultOut {
    Core(ExtractionResult),
    Log(LogExtractionResult),
    Pdf(PdfExtractionResult),
}

/// What the export describes, besides the document.
#[derive(Debug, Clone)]
pub struct ExportContext<'a> {
    /// The input path, as shown to the user.
    pub source: &'a Path,
    /// Whether focus-failures was on.
    pub focus_failures: bool,
    /// The `top_k` cap, if any.
    pub top_k: Option<usize>,
    /// The active filter, if any.
    pub filter: Option<&'a str>,
    /// Kinds hidden with the kind toggles.
    pub hidden_kinds: &'a [TermKind],
    /// The baseline comparison, if a baseline was given.
    pub baseline: Option<BaselineExport<'a>>,
}

/// The baseline part of an export.
#[derive(Debug, Clone)]
pub struct BaselineExport<'a> {
    /// The baseline file.
    pub source: &'a Path,
    /// Whether only new terms were listed.
    pub new_only: bool,
    /// Normalized forms of the exported terms that the baseline never
    /// mentions, in rank order.
    pub new_terms: Vec<&'a str>,
}

/// Renders `doc` as indented JSON, keeping only the terms at `visible`
/// (indices into `doc.terms`) and recomputing `metadata_tags` to match.
///
/// # Errors
///
/// Only if serialization fails, which plain data cannot.
pub fn to_json(doc: &Document, visible: &[usize], context: &ExportContext<'_>) -> Result<String> {
    let keep: BTreeSet<(&str, TermKind)> = visible
        .iter()
        .filter_map(|&i| doc.terms.get(i))
        .map(|t| (t.normalized.as_str(), t.kind))
        .collect();
    let kept = |normalized: &str, kind: TermKind| keep.contains(&(normalized, kind));

    let result = match &doc.extraction {
        Extraction::Core(r) => {
            let mut r = r.clone();
            r.terms.retain(|t| kept(&t.normalized, t.kind));
            r.metadata_tags = tags(r.terms.iter().map(|t| t.normalized.as_str()));
            ResultOut::Core(r)
        }
        Extraction::Log(r) => {
            let mut r = r.clone();
            r.terms.retain(|t| kept(&t.normalized, t.kind));
            r.metadata_tags = tags(r.terms.iter().map(|t| t.normalized.as_str()));
            ResultOut::Log(r)
        }
        Extraction::Pdf(r) => {
            let mut r = r.clone();
            let summary = &mut r.summary;
            summary.terms.retain(|t| kept(&t.normalized, t.kind));
            summary.metadata_tags = tags(summary.terms.iter().map(|t| t.normalized.as_str()));
            for page in &mut r.pages {
                page.terms.retain(|t| kept(&t.normalized, t.kind));
                page.metadata_tags = tags(page.terms.iter().map(|t| t.normalized.as_str()));
            }
            ResultOut::Pdf(r)
        }
    };
    let export = Export {
        source: context.source.display().to_string(),
        format: doc.format.label(),
        focus_failures: context.focus_failures,
        top_k: context.top_k,
        filter: context.filter.filter(|f| !f.is_empty()),
        hidden_kinds: context.hidden_kinds,
        baseline: context.baseline.as_ref().map(|b| BaselineOut {
            source: b.source.display().to_string(),
            new_only: b.new_only,
            new_terms: &b.new_terms,
        }),
        result,
    };
    let mut json = serde_json::to_string_pretty(&export).context("cannot serialize result")?;
    json.push('\n');
    Ok(json)
}

/// Writes [`to_json`] to `path` as UTF-8 and returns the number of terms
/// written.
///
/// # Errors
///
/// If the file cannot be written.
pub fn write(
    path: &Path,
    doc: &Document,
    visible: &[usize],
    context: &ExportContext<'_>,
) -> Result<usize> {
    let json = to_json(doc, visible, context)?;
    fs::write(path, json).with_context(|| format!("cannot write {}", path.display()))?;
    Ok(visible.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::{Format, Options, Source};
    use scratee_core::Extractor;

    fn doc(path: &str, format: Format, text: &str) -> Document {
        let extractor = match format {
            Format::Log => Extractor::logs(),
            _ => Extractor::default_tech(),
        }
        .unwrap_or_else(|e| panic!("{e}"));
        Source::from_text(Path::new(path), format, text.to_owned())
            .extract(&extractor, Options::default())
            .unwrap_or_else(|e| panic!("{e}"))
    }

    fn context(filter: Option<&str>) -> ExportContext<'_> {
        ExportContext {
            source: Path::new("in.md"),
            focus_failures: false,
            top_k: None,
            filter,
            hidden_kinds: &[],
            baseline: None,
        }
    }

    #[test]
    fn keeps_only_visible_terms_and_matching_tags() {
        let d = doc(
            "in.md",
            Format::Markdown,
            "ECONNREFUSED café E0382 — `parseFlow()`",
        );
        assert!(d.terms.len() >= 3);
        let json = to_json(&d, &[1], &context(Some("e03"))).unwrap_or_else(|e| panic!("{e}"));
        let value: serde_json::Value =
            serde_json::from_str(&json).unwrap_or_else(|e| panic!("{e}: {json}"));
        let terms = value["result"]["terms"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert_eq!(terms.len(), 1);
        assert_eq!(terms[0]["term"], d.terms[1].term.as_str());
        assert_eq!(
            value["result"]["metadata_tags"],
            serde_json::json!([d.terms[1].normalized])
        );
        assert_eq!(value["format"], "markdown");
        assert_eq!(value["filter"], "e03");
        assert!(value.get("top_k").is_none());
        assert!(value.get("hidden_kinds").is_none());

        let hidden = [TermKind::Acronym, TermKind::Identifier];
        let ctx = ExportContext {
            hidden_kinds: &hidden,
            top_k: Some(3),
            ..context(None)
        };
        let json = to_json(&d, &[0], &ctx).unwrap_or_else(|e| panic!("{e}"));
        let value: serde_json::Value =
            serde_json::from_str(&json).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            value["hidden_kinds"],
            serde_json::json!(["acronym", "identifier"])
        );
        assert_eq!(value["top_k"], 3);
        assert!(value.get("filter").is_none());
    }

    #[test]
    fn writes_valid_utf8_json_file() {
        let d = doc(
            "ci.log",
            Format::Log,
            "ÉRREUR 🚀 ERROR upstream ERR_CONNECTION_RESET — données\n",
        );
        let path = std::env::temp_dir().join(format!(
            "scratee-tui-export-{}.scratee.json",
            std::process::id()
        ));
        let visible: Vec<usize> = (0..d.terms.len()).collect();
        let written = write(&path, &d, &visible, &context(None));
        let bytes = fs::read(&path);
        let _ = fs::remove_file(&path);
        assert_eq!(written.unwrap_or_else(|e| panic!("{e}")), d.terms.len());
        let bytes = bytes.unwrap_or_else(|e| panic!("{e}"));
        let text = String::from_utf8(bytes).unwrap_or_else(|e| panic!("{e}"));
        assert!(text.starts_with("{\n  \""), "{text}");
        let value: serde_json::Value =
            serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"));
        assert_eq!(value["format"], "logs");
        assert_eq!(value["result"]["profile"], "logs");
        assert_eq!(value["result"]["terms"][0]["term"], "ERR_CONNECTION_RESET");
        assert_eq!(value["result"]["terms"][0]["lines"], serde_json::json!([1]));
    }

    #[test]
    fn pdf_export_filters_pages_too() {
        let source = Source::from_pages(
            Path::new("spec.pdf"),
            vec!["ECONNREFUSED E0382".to_owned(), "E0382".to_owned()],
        );
        let extractor = Extractor::default_tech().unwrap_or_else(|e| panic!("{e}"));
        let d = source
            .extract(&extractor, Options::default())
            .unwrap_or_else(|e| panic!("{e}"));
        let sigkill = d
            .terms
            .iter()
            .position(|t| t.term == "E0382")
            .unwrap_or_else(|| panic!("{:?}", d.terms));
        let json = to_json(&d, &[sigkill], &context(None)).unwrap_or_else(|e| panic!("{e}"));
        let value: serde_json::Value =
            serde_json::from_str(&json).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(value["result"]["summary"]["terms"][0]["term"], "E0382");
        for page in value["result"]["pages"]
            .as_array()
            .cloned()
            .unwrap_or_default()
        {
            assert_eq!(page["terms"].as_array().map(Vec::len), Some(1));
            assert_eq!(page["terms"][0]["term"], "E0382");
        }
    }

    #[test]
    fn write_reports_unwritable_paths() {
        let d = doc("in.md", Format::Markdown, "ECONNREFUSED");
        let dir = std::env::temp_dir();
        assert!(write(&dir, &d, &[0], &context(None)).is_err());
    }
}
