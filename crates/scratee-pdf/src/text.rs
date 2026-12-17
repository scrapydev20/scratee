//! Raw page text from PDF bytes, via `lopdf`.
//!
//! Text is read from each page's content stream: strings shown with `Tj`,
//! `TJ`, `'` and `"` are decoded with the current font's encoding (including
//! `/ToUnicode` CMaps). Line breaks are inferred from text positioning:
//!
//! * `ET`, `T*`, `'` and `"` end the current line;
//! * `Td` / `TD` with a vertical offset start a new line; a horizontal-only
//!   offset inserts a space (preventing adjacent font runs from gluing);
//! * `Tm` starts a new line when its vertical position differs from the
//!   previous `Tm`, or inserts a space when its horizontal position changes on
//!   the same line;
//! * a `TJ` adjustment wider than [`TJ_SPACE_THRESHOLD`] inserts a space.
//!
//! Text inside Form XObjects and annotations is not read.
//!
//! # Resource limits
//!
//! One [`Limits::max_decompressed_bytes`] budget covers the whole document:
//! every decoded content stream, every decoded `/ToUnicode` CMap and the
//! extracted text are charged against it, so content shared by many pages or
//! fonts cannot multiply the work. Font encodings are decoded once per font
//! object and reused across pages. While loading, `lopdf` bounds each object
//! stream by the same number.

use std::collections::BTreeMap;
use std::io::Read;
use std::panic::{AssertUnwindSafe, catch_unwind};

use lopdf::content::Content;
use lopdf::{
    DecompressError, Dictionary, Document, Encoding, LoadOptions, Object, ObjectId, Stream,
};

use crate::error::{Result, ScrateePdfError};

/// A `TJ` offset below `-TJ_SPACE_THRESHOLD` (thousandths of an em) is a
/// word gap rather than kerning.
pub const TJ_SPACE_THRESHOLD: f64 = 150.0;

/// The `%PDF-` header must start within this many leading bytes.
const HEADER_SEARCH_BYTES: usize = 1024;

/// Bounds on the work done for one document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Total decompressed bytes (content streams, CMaps and extracted text)
    /// for the whole document.
    pub max_decompressed_bytes: usize,
    /// Maximum number of pages.
    pub max_pages: usize,
}

/// Reads the raw (not yet normalized) text of every page, in page order.
///
/// # Errors
///
/// * [`ScrateePdfError::InvalidPdf`] if the bytes are not a readable PDF.
/// * [`ScrateePdfError::EncryptedPdf`] if the PDF needs a password.
/// * [`ScrateePdfError::ResourceLimit`] if the decompression budget runs out.
/// * [`ScrateePdfError::TooManyPages`] if the page tree exceeds the page cap.
pub fn read_pages(bytes: &[u8], limits: Limits) -> Result<Vec<String>> {
    if !has_pdf_header(bytes) {
        return Err(ScrateePdfError::InvalidPdf(
            "missing %PDF- header".to_owned(),
        ));
    }
    // `lopdf` should not panic, but this input is untrusted: turn a parser
    // bug into an error instead of taking down the caller.
    catch_unwind(AssertUnwindSafe(|| read_pages_unchecked(bytes, limits))).unwrap_or_else(|_| {
        Err(ScrateePdfError::InvalidPdf(
            "the PDF parser failed on this input".to_owned(),
        ))
    })
}

fn has_pdf_header(bytes: &[u8]) -> bool {
    let window = &bytes[..bytes.len().min(HEADER_SEARCH_BYTES)];
    window.windows(5).any(|w| w == b"%PDF-")
}

fn read_pages_unchecked(bytes: &[u8], limits: Limits) -> Result<Vec<String>> {
    let limit = limits.max_decompressed_bytes;
    let options = LoadOptions::with_max_decompressed_size(limit);
    let doc = Document::load_mem_with_options(bytes, options).map_err(|e| map_error(e, limit))?;

    // `lopdf` decrypts files whose user password is empty while loading. A
    // file that still carries `/Encrypt` without having been decrypted needs
    // a real password.
    if doc.is_encrypted() && !doc.was_encrypted() {
        return Err(ScrateePdfError::EncryptedPdf);
    }
    if doc.catalog().is_err() {
        return Err(ScrateePdfError::InvalidPdf(
            "missing document catalog".to_owned(),
        ));
    }

    // The iterator is lazy, so a page tree that references the same nodes
    // many times is cut off at the cap instead of being expanded first.
    let page_ids: Vec<ObjectId> = doc
        .page_iter()
        .take(limits.max_pages.saturating_add(1))
        .collect();
    if page_ids.len() > limits.max_pages {
        return Err(ScrateePdfError::TooManyPages {
            limit: limits.max_pages,
        });
    }
    if page_ids.is_empty() {
        return Err(ScrateePdfError::InvalidPdf(
            "document has no pages".to_owned(),
        ));
    }

    let mut reader = PageReader {
        doc: &doc,
        budget: Budget { limit, used: 0 },
        fonts: BTreeMap::new(),
    };
    (1u32..)
        .zip(page_ids)
        .map(|(number, id)| reader.page_text(number, id))
        .collect()
}

/// Maps a `lopdf` error to a [`ScrateePdfError`].
fn map_error(err: lopdf::Error, limit: usize) -> ScrateePdfError {
    match err {
        lopdf::Error::Decryption(_) | lopdf::Error::InvalidPassword => {
            ScrateePdfError::EncryptedPdf
        }
        lopdf::Error::Decompress(DecompressError::MemoryLimitExceeded { .. }) => {
            ScrateePdfError::ResourceLimit { limit }
        }
        other => ScrateePdfError::InvalidPdf(other.to_string()),
    }
}

fn is_memory_limit(err: &lopdf::Error) -> bool {
    matches!(
        err,
        lopdf::Error::Decompress(DecompressError::MemoryLimitExceeded { .. })
    )
}

/// The document-wide decompression budget.
#[derive(Debug)]
struct Budget {
    limit: usize,
    used: usize,
}

impl Budget {
    fn remaining(&self) -> usize {
        self.limit.saturating_sub(self.used)
    }

    fn charge(&mut self, bytes: usize) -> Result<()> {
        self.used = self.used.saturating_add(bytes);
        if self.used > self.limit {
            return Err(self.exceeded());
        }
        Ok(())
    }

    const fn exceeded(&self) -> ScrateePdfError {
        ScrateePdfError::ResourceLimit { limit: self.limit }
    }
}

/// How a page's resources name a font.
enum FontRef<'a> {
    /// An indirect font object: decoded once per document.
    Indirect(ObjectId, &'a Dictionary),
    /// A font dictionary written inline in the resources.
    Direct(&'a Dictionary),
}

/// State shared by all pages of one document.
struct PageReader<'d> {
    doc: &'d Document,
    budget: Budget,
    /// Decoded encodings by font object; `None` when unreadable.
    fonts: BTreeMap<ObjectId, Option<Encoding<'d>>>,
}

impl<'d> PageReader<'d> {
    /// Extracts the text of one page.
    fn page_text(&mut self, number: u32, page_id: ObjectId) -> Result<String> {
        let data = self.page_content(number, page_id)?;
        let content = Content::decode(&data).map_err(|_| {
            ScrateePdfError::InvalidPdf(format!("page {number} has an unreadable content stream"))
        })?;
        drop(data);

        // Decode each indirect font once per document, and inline fonts once
        // per page.
        let font_refs = self.page_fonts(page_id)?;
        let mut inline: BTreeMap<&[u8], Option<Encoding<'d>>> = BTreeMap::new();
        for (name, font) in &font_refs {
            match font {
                FontRef::Indirect(id, dict) => {
                    if !self.fonts.contains_key(id) {
                        let encoding = self.decode_font(dict)?;
                        self.fonts.insert(*id, encoding);
                    }
                }
                FontRef::Direct(dict) => {
                    let encoding = self.decode_font(dict)?;
                    inline.insert(name.as_slice(), encoding);
                }
            }
        }
        let encodings: BTreeMap<&[u8], &Encoding<'d>> = font_refs
            .iter()
            .filter_map(|(name, font)| {
                let encoding = match font {
                    FontRef::Indirect(id, _) => self.fonts.get(id)?.as_ref()?,
                    FontRef::Direct(_) => inline.get(name.as_slice())?.as_ref()?,
                };
                Some((name.as_slice(), encoding))
            })
            .collect();

        let mut sink = TextSink {
            text: String::new(),
            last_tm_x: None,
            last_tm_y: None,
            cap: self.budget.remaining(),
            overflow: false,
        };
        walk(&content, &encodings, &mut sink);
        if sink.overflow {
            return Err(self.budget.exceeded());
        }
        self.budget.charge(sink.text.len())?;
        Ok(sink.text)
    }

    /// The page's content streams, decoded and concatenated.
    fn page_content(&mut self, number: u32, page_id: ObjectId) -> Result<Vec<u8>> {
        let mut data = Vec::new();
        for stream in self.content_streams(number, page_id)? {
            let decoded = stream
                .decompressed_content_with_limit(self.budget.remaining())
                .map_err(|err| {
                    if is_memory_limit(&err) {
                        self.budget.exceeded()
                    } else {
                        corrupt_content(number)
                    }
                })?;
            if decoded.is_empty() && !stream.content.is_empty() && !decodes_to_empty(stream) {
                return Err(corrupt_content(number));
            }
            self.budget.charge(decoded.len())?;
            data.extend_from_slice(&decoded);
            data.push(b'\n');
        }
        Ok(data)
    }

    /// Resolves `/Contents`: absent or `null` means a blank page; otherwise
    /// it must be a stream or an array of streams, given by reference.
    fn content_streams(&self, number: u32, page_id: ObjectId) -> Result<Vec<&'d Stream>> {
        let doc = self.doc;
        let invalid = || {
            ScrateePdfError::InvalidPdf(format!("page {number} has missing or invalid /Contents"))
        };
        let page = doc.get_dictionary(page_id).map_err(|_| invalid())?;
        let Ok(contents) = page.get(b"Contents") else {
            return Ok(Vec::new());
        };
        let resolved = match contents {
            Object::Reference(id) => doc.get_object(*id).map_err(|_| invalid())?,
            other => other,
        };
        match resolved {
            Object::Null => Ok(Vec::new()),
            Object::Stream(stream) => Ok(vec![stream]),
            Object::Array(items) => items
                .iter()
                .map(|item| match item {
                    Object::Reference(id) => doc
                        .get_object(*id)
                        .and_then(Object::as_stream)
                        .map_err(|_| invalid()),
                    _ => Err(invalid()),
                })
                .collect(),
            _ => Err(invalid()),
        }
    }

    /// The page's fonts by resource name. As in `lopdf`, the page's own
    /// resources win over inherited ones.
    fn page_fonts(&self, page_id: ObjectId) -> Result<BTreeMap<Vec<u8>, FontRef<'d>>> {
        let doc = self.doc;
        let (own, inherited) = doc
            .get_page_resources(page_id)
            .map_err(|e| map_error(e, self.budget.limit))?;
        let resources = own.into_iter().chain(
            inherited
                .iter()
                .filter_map(|id| doc.get_dictionary(*id).ok()),
        );

        let mut fonts = BTreeMap::new();
        for resources in resources {
            let font_dict = match resources.get(b"Font") {
                Ok(Object::Reference(id)) => doc.get_dictionary(*id).ok(),
                Ok(Object::Dictionary(dict)) => Some(dict),
                _ => None,
            };
            for (name, value) in font_dict.into_iter().flat_map(Dictionary::iter) {
                let font = match value {
                    Object::Reference(id) => doc
                        .get_dictionary(*id)
                        .ok()
                        .map(|dict| FontRef::Indirect(*id, dict)),
                    Object::Dictionary(dict) => Some(FontRef::Direct(dict)),
                    _ => None,
                };
                if let Some(font) = font {
                    fonts.entry(name.clone()).or_insert(font);
                }
            }
        }
        Ok(fonts)
    }

    /// Decodes one font's encoding, charging its `/ToUnicode` CMap to the
    /// budget. Unreadable encodings yield `None`: that font shows no text.
    fn decode_font(&mut self, font: &'d Dictionary) -> Result<Option<Encoding<'d>>> {
        let available = self.budget.remaining();
        let cmap_bytes = match font
            .get_deref(b"ToUnicode", self.doc)
            .and_then(Object::as_stream)
        {
            Ok(stream) => match stream.decompressed_content_with_limit(available) {
                Ok(data) => data.len(),
                Err(err) if is_memory_limit(&err) => return Err(self.budget.exceeded()),
                // `lopdf` falls back to `/Encoding` for an unreadable CMap.
                Err(_) => 0,
            },
            Err(_) => 0,
        };
        let encoding = match font.get_font_encoding_with_limit(self.doc, available) {
            Ok(encoding) => Some(encoding),
            Err(err) if is_memory_limit(&err) => return Err(self.budget.exceeded()),
            Err(_) => None,
        };
        self.budget.charge(cmap_bytes)?;
        Ok(encoding)
    }
}

fn corrupt_content(number: u32) -> ScrateePdfError {
    ScrateePdfError::InvalidPdf(format!("page {number} has a corrupted content stream"))
}

/// Whether a stream that `lopdf` decoded to nothing really is empty.
///
/// `lopdf` swallows `FlateDecode` errors and returns no data, which would
/// make a corrupted page look blank (and the document look scanned). A
/// single-`FlateDecode` stream is re-checked strictly; other filters are
/// trusted.
fn decodes_to_empty(stream: &Stream) -> bool {
    match stream.filters() {
        Ok(filters) if filters == [b"FlateDecode".as_slice()] || filters == [b"Fl".as_slice()] => {
            let mut decoder = flate2::read::ZlibDecoder::new(stream.content.as_slice());
            let mut first = [0u8; 1];
            matches!(decoder.read(&mut first), Ok(0))
        }
        _ => true,
    }
}

/// Runs the text operators of `content` into `sink`.
fn walk(
    content: &Content<Vec<lopdf::content::Operation>>,
    encodings: &BTreeMap<&[u8], &Encoding<'_>>,
    sink: &mut TextSink,
) {
    let mut encoding: Option<&Encoding<'_>> = None;
    for op in &content.operations {
        if sink.overflow {
            return;
        }
        let operands = op.operands.as_slice();
        match op.operator.as_str() {
            "Tf" => {
                encoding = operands
                    .first()
                    .and_then(|o| o.as_name().ok())
                    .and_then(|name| encodings.get(name).copied());
            }
            "Tj" => sink.show(encoding, operands.first()),
            "TJ" => {
                if let Some(Object::Array(items)) = operands.first() {
                    for item in items {
                        match item {
                            Object::String(..) => sink.show(encoding, Some(item)),
                            _ => {
                                if number_of(Some(item)).is_some_and(|n| n < -TJ_SPACE_THRESHOLD) {
                                    sink.space();
                                }
                            }
                        }
                    }
                }
            }
            "'" => {
                sink.newline();
                sink.show(encoding, operands.first());
            }
            "\"" => {
                sink.newline();
                sink.show(encoding, operands.get(2));
            }
            "T*" | "ET" => {
                sink.newline();
                sink.last_tm_x = None;
                sink.last_tm_y = None;
            }
            "Td" | "TD" => {
                if number_of(operands.get(1)).is_some_and(|ty| ty != 0.0) {
                    sink.newline();
                } else if number_of(operands.first()).is_some_and(|tx| tx != 0.0) {
                    sink.space();
                }
                sink.last_tm_x = None;
                sink.last_tm_y = None;
            }
            "Tm" => {
                if let Some(y) = number_of(operands.get(5)) {
                    let x = number_of(operands.get(4));
                    match sink.last_tm_y {
                        Some(prev_y) if prev_y != y => sink.newline(),
                        Some(_) => {
                            if let Some(x) = x
                                && sink.last_tm_x.is_some_and(|prev_x| prev_x != x)
                            {
                                sink.space();
                            }
                        }
                        None => sink.space(),
                    }
                    sink.last_tm_y = Some(y);
                    sink.last_tm_x = x;
                }
            }
            _ => {}
        }
    }
}

fn number_of(object: Option<&Object>) -> Option<f64> {
    object.and_then(|o| o.as_float_f64().ok())
}

/// Accumulates one page's text, up to `cap` bytes.
struct TextSink {
    text: String,
    last_tm_x: Option<f64>,
    last_tm_y: Option<f64>,
    cap: usize,
    /// Set once the text would exceed `cap`; nothing is appended after.
    overflow: bool,
}

impl TextSink {
    /// Decodes a string operand with the current font and appends it.
    /// Strings shown without a usable font are skipped.
    fn show(&mut self, encoding: Option<&Encoding<'_>>, operand: Option<&Object>) {
        let (Some(encoding), Some(Object::String(bytes, _))) = (encoding, operand) else {
            return;
        };
        let mut decoded = String::new();
        if encoding.write_to_string(bytes, &mut decoded).is_ok() {
            self.push(&decoded);
        }
    }

    fn push(&mut self, s: &str) {
        if self.overflow || self.text.len().saturating_add(s.len()) > self.cap {
            self.overflow = true;
            return;
        }
        self.text.push_str(s);
    }

    fn newline(&mut self) {
        if !self.text.is_empty() && !self.text.ends_with('\n') {
            self.push("\n");
        }
    }

    fn space(&mut self) {
        if !self.text.is_empty() && !self.text.ends_with(char::is_whitespace) {
            self.push(" ");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sink(cap: usize) -> TextSink {
        TextSink {
            text: String::new(),
            last_tm_x: None,
            last_tm_y: None,
            cap,
            overflow: false,
        }
    }

    #[test]
    fn header_detection() {
        assert!(has_pdf_header(b"%PDF-1.4\n"));
        assert!(has_pdf_header(b"\xef\xbb\xbfjunk%PDF-1.7"));
        assert!(!has_pdf_header(b""));
        assert!(!has_pdf_header(b"%PDF"));
        assert!(!has_pdf_header(b"hello world"));
        let mut late = vec![b' '; HEADER_SEARCH_BYTES];
        late.extend_from_slice(b"%PDF-1.4");
        assert!(!has_pdf_header(&late));
    }

    #[test]
    fn sink_collapses_breaks() {
        let mut sink = sink(usize::MAX);
        sink.newline();
        sink.space();
        assert_eq!(sink.text, "");
        sink.push("a");
        sink.space();
        sink.space();
        sink.newline();
        sink.newline();
        assert_eq!(sink.text, "a \n");
        assert!(!sink.overflow);
    }

    #[test]
    fn sink_stops_at_cap() {
        let mut sink = sink(4);
        sink.push("abc");
        sink.push("de");
        sink.push("f");
        assert_eq!(sink.text, "abc");
        assert!(sink.overflow);
    }

    #[test]
    fn budget_charges_and_overflows() {
        let mut budget = Budget { limit: 10, used: 0 };
        assert!(budget.charge(6).is_ok());
        assert_eq!(budget.remaining(), 4);
        assert!(budget.charge(4).is_ok());
        assert!(matches!(
            budget.charge(1),
            Err(ScrateePdfError::ResourceLimit { limit: 10 })
        ));
        assert_eq!(budget.remaining(), 0);
        let mut huge = Budget {
            limit: 1,
            used: usize::MAX,
        };
        assert!(huge.charge(usize::MAX).is_err());
    }
}
