//! Prints a PDF's normalized page text and checks every span against it.
//!
//! ```text
//! cargo run -p scratee-pdf --example inspect_pdf -- <FILE.pdf>
//! ```

use std::path::PathBuf;
use std::process::ExitCode;

use scratee_core::Extractor;
use scratee_pdf::{PdfOptions, extract_pdf_file, read_pdf_text};

fn main() -> ExitCode {
    let Some(path) = std::env::args_os().nth(1).map(PathBuf::from) else {
        eprintln!("usage: inspect_pdf <FILE.pdf>");
        return ExitCode::FAILURE;
    };
    match run(&path) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(path: &std::path::Path) -> Result<bool, Box<dyn std::error::Error>> {
    let extractor = Extractor::default_tech()?;
    let result = extract_pdf_file(path, &extractor, None)?;
    let bytes = std::fs::read(path)?;
    let pages = read_pdf_text(&bytes, &PdfOptions::default())?;

    let mut checked = 0;
    let mut bad = 0;
    for page in &result.pages {
        let text = &pages[page.page_number as usize - 1];
        println!(
            "===== page {} ({} bytes) =====",
            page.page_number,
            text.len()
        );
        println!("{text}");
        for term in &page.terms {
            for span in &term.spans {
                checked += 1;
                match text.get(span.start..span.end) {
                    Some(s) if s.to_ascii_lowercase() == term.normalized => {}
                    other => {
                        bad += 1;
                        println!(
                            "BAD SPAN {}..{} for {:?}: {other:?}",
                            span.start, span.end, term.term
                        );
                    }
                }
            }
        }
    }
    println!("spans checked: {checked}, bad: {bad}");
    Ok(bad == 0)
}
