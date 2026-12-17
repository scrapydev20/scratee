//! Programmatic PDF fixtures for tests (feature `fixtures`).
//!
//! Tests build small PDFs in code instead of checking in binary blobs. Each
//! text page is drawn as one `Tj` per line, with `0 -14 Td` between lines, so
//! line breaks in the source text become line breaks in the extracted text.
//!
//! Not part of the stable API.

use lopdf::content::{Content, Operation};
use lopdf::{
    Document, EncryptionState, EncryptionVersion, Object, ObjectId, Permissions, Stream,
    StringFormat, dictionary,
};

/// Errors come straight from `lopdf`.
pub type FixtureResult = Result<Vec<u8>, lopdf::Error>;

/// One page of a fixture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FixturePage {
    /// Text drawn line by line (lines split on `\n`).
    Text(String),
    /// A 1x1 image and no text operators, like a scanned page.
    Image,
    /// A page with no content stream at all.
    Blank,
}

/// The font text pages are drawn with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FixtureFont {
    /// Simple Type1 Helvetica with `/WinAnsiEncoding`. Characters outside
    /// Latin-1 (except en/em dashes) are written as `?`.
    #[default]
    WinAnsi,
    /// Composite Type0 font (`/Identity-H`) with a `/ToUnicode` CMap, so any
    /// Unicode text (including non-BMP characters) round-trips exactly.
    Unicode,
}

/// Builds a PDF document in memory.
#[derive(Debug, Clone, Default)]
pub struct PdfBuilder {
    pages: Vec<FixturePage>,
    font: FixtureFont,
    compress: bool,
    passwords: Option<(String, String)>,
}

impl PdfBuilder {
    /// An empty builder: no pages, `WinAnsi` font, uncompressed.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a text page.
    #[must_use]
    pub fn text_page(mut self, text: &str) -> Self {
        self.pages.push(FixturePage::Text(text.to_owned()));
        self
    }

    /// Adds an image-only page.
    #[must_use]
    pub fn image_page(mut self) -> Self {
        self.pages.push(FixturePage::Image);
        self
    }

    /// Adds a page without content.
    #[must_use]
    pub fn blank_page(mut self) -> Self {
        self.pages.push(FixturePage::Blank);
        self
    }

    /// Selects the font for text pages.
    #[must_use]
    pub const fn font(mut self, font: FixtureFont) -> Self {
        self.font = font;
        self
    }

    /// Flate-compresses every stream.
    #[must_use]
    pub const fn compressed(mut self) -> Self {
        self.compress = true;
        self
    }

    /// Encrypts the document (RC4, 128-bit). An empty `user_password` makes a
    /// file that opens without a password but has an owner password.
    #[must_use]
    pub fn encrypted(mut self, user_password: &str, owner_password: &str) -> Self {
        self.passwords = Some((user_password.to_owned(), owner_password.to_owned()));
        self
    }

    /// Serializes the document.
    ///
    /// # Errors
    ///
    /// Any `lopdf` error while encoding, encrypting or writing.
    pub fn build(&self) -> FixtureResult {
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let font_id = add_font(&mut doc, self.font, &self.pages);
        let image_id = doc.add_object(Stream::new(
            dictionary! {
                "Type" => "XObject",
                "Subtype" => "Image",
                "Width" => 1,
                "Height" => 1,
                "ColorSpace" => "DeviceGray",
                "BitsPerComponent" => 8,
            },
            vec![0x80],
        ));
        let resources_id = doc.add_object(dictionary! {
            "Font" => dictionary! { "F1" => font_id },
            "XObject" => dictionary! { "Im1" => image_id },
        });

        let mut kids = Vec::with_capacity(self.pages.len());
        for page in &self.pages {
            let mut dict = dictionary! {
                "Type" => "Page",
                "Parent" => pages_id,
                "Resources" => resources_id,
                "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
            };
            let operations = match page {
                FixturePage::Text(text) => Some(text_operations(text, self.font)),
                FixturePage::Image => Some(image_operations()),
                FixturePage::Blank => None,
            };
            if let Some(operations) = operations {
                let data = Content { operations }.encode()?;
                let content_id = doc.add_object(Stream::new(dictionary! {}, data));
                dict.set("Contents", content_id);
            }
            kids.push(Object::Reference(doc.add_object(dict)));
        }

        let count = i64::try_from(kids.len()).unwrap_or(i64::MAX);
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => kids,
                "Count" => count,
            }),
        );
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        doc.trailer.set("Root", catalog_id);

        if self.compress {
            doc.compress();
        }
        if let Some((user, owner)) = &self.passwords {
            let id = Object::String(b"scratee-pdf-fixture".to_vec(), StringFormat::Literal);
            doc.trailer.set("ID", vec![id.clone(), id]);
            let state = EncryptionState::try_from(EncryptionVersion::V2 {
                document: &doc,
                owner_password: owner,
                user_password: user,
                key_length: 128,
                permissions: Permissions::all(),
            })?;
            doc.encrypt(&state)?;
        }

        let mut out = Vec::new();
        doc.save_to(&mut out)?;
        Ok(out)
    }
}

/// A PDF with one `WinAnsi` text page per element of `pages`.
///
/// # Errors
///
/// See [`PdfBuilder::build`].
pub fn text_pdf(pages: &[&str]) -> FixtureResult {
    pages
        .iter()
        .fold(PdfBuilder::new(), |b, text| b.text_page(text))
        .build()
}

/// A PDF with one Unicode (`/ToUnicode`) text page per element of `pages`.
///
/// # Errors
///
/// See [`PdfBuilder::build`].
pub fn unicode_text_pdf(pages: &[&str]) -> FixtureResult {
    pages
        .iter()
        .fold(PdfBuilder::new().font(FixtureFont::Unicode), |b, text| {
            b.text_page(text)
        })
        .build()
}

/// A PDF of `page_count` image-only pages with no text operators.
///
/// # Errors
///
/// See [`PdfBuilder::build`].
pub fn image_only_pdf(page_count: usize) -> FixtureResult {
    (0..page_count)
        .fold(PdfBuilder::new(), |b, _| b.image_page())
        .build()
}

/// A PDF that needs `user_password` to open.
///
/// # Errors
///
/// See [`PdfBuilder::build`].
pub fn encrypted_pdf(pages: &[&str], user_password: &str) -> FixtureResult {
    pages
        .iter()
        .fold(PdfBuilder::new(), |b, text| b.text_page(text))
        .encrypted(user_password, "owner-secret")
        .build()
}

fn add_font(doc: &mut Document, font: FixtureFont, pages: &[FixturePage]) -> ObjectId {
    match font {
        FixtureFont::WinAnsi => doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
            "Encoding" => "WinAnsiEncoding",
        }),
        FixtureFont::Unicode => {
            let cmap_id = doc.add_object(Stream::new(dictionary! {}, to_unicode_cmap(pages)));
            let descendant_id = doc.add_object(dictionary! {
                "Type" => "Font",
                "Subtype" => "CIDFontType2",
                "BaseFont" => "FixtureSans",
                "CIDSystemInfo" => dictionary! {
                    "Registry" => Object::string_literal("Adobe"),
                    "Ordering" => Object::string_literal("Identity"),
                    "Supplement" => 0,
                },
                "DW" => 600,
            });
            doc.add_object(dictionary! {
                "Type" => "Font",
                "Subtype" => "Type0",
                "BaseFont" => "FixtureSans",
                "Encoding" => "Identity-H",
                "DescendantFonts" => vec![descendant_id.into()],
                "ToUnicode" => cmap_id,
            })
        }
    }
}

fn text_operations(text: &str, font: FixtureFont) -> Vec<Operation> {
    let mut ops = vec![
        Operation::new("BT", vec![]),
        Operation::new("Tf", vec!["F1".into(), 12.into()]),
        Operation::new("Td", vec![72.into(), 720.into()]),
    ];
    for (i, line) in text.split('\n').enumerate() {
        if i > 0 {
            ops.push(Operation::new("Td", vec![0.into(), (-14).into()]));
        }
        ops.push(Operation::new("Tj", vec![encode_line(line, font)]));
    }
    ops.push(Operation::new("ET", vec![]));
    ops
}

fn image_operations() -> Vec<Operation> {
    vec![
        Operation::new("q", vec![]),
        Operation::new(
            "cm",
            vec![
                100.into(),
                0.into(),
                0.into(),
                100.into(),
                72.into(),
                600.into(),
            ],
        ),
        Operation::new("Do", vec!["Im1".into()]),
        Operation::new("Q", vec![]),
    ]
}

fn encode_line(line: &str, font: FixtureFont) -> Object {
    match font {
        FixtureFont::WinAnsi => Object::String(
            line.chars().map(win_ansi_byte).collect(),
            StringFormat::Literal,
        ),
        FixtureFont::Unicode => Object::String(
            line.encode_utf16().flat_map(u16::to_be_bytes).collect(),
            StringFormat::Hexadecimal,
        ),
    }
}

/// `WinAnsiEncoding` byte for `c`; it equals Latin-1 for ASCII and
/// U+00A0..=U+00FF.
fn win_ansi_byte(c: char) -> u8 {
    match c {
        '\u{2013}' => 0x96,
        '\u{2014}' => 0x97,
        c => u8::try_from(u32::from(c))
            .ok()
            .filter(|b| (0x20..0x7f).contains(b) || *b >= 0xa0)
            .unwrap_or(b'?'),
    }
}

/// A `/ToUnicode` CMap mapping each UTF-16 code unit used on the text pages
/// to itself, as two-byte codes. Surrogate pairs map unit by unit, and the
/// decoder reassembles them.
fn to_unicode_cmap(pages: &[FixturePage]) -> Vec<u8> {
    let mut units: Vec<u16> = pages
        .iter()
        .filter_map(|p| match p {
            FixturePage::Text(t) => Some(t.encode_utf16()),
            _ => None,
        })
        .flatten()
        .collect();
    units.sort_unstable();
    units.dedup();

    let mut cmap = String::from(
        "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
         /CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n\
         /CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n\
         1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n",
    );
    // At most 100 entries per block (ISO 32000-1, 9.10.3).
    for chunk in units.chunks(100) {
        cmap.push_str(&format!("{} beginbfchar\n", chunk.len()));
        for unit in chunk {
            cmap.push_str(&format!("<{unit:04X}> <{unit:04X}>\n"));
        }
        cmap.push_str("endbfchar\n");
    }
    cmap.push_str("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n");
    cmap.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win_ansi_mapping() {
        assert_eq!(win_ansi_byte('A'), b'A');
        assert_eq!(win_ansi_byte('é'), 0xe9);
        assert_eq!(win_ansi_byte('—'), 0x97);
        assert_eq!(win_ansi_byte('→'), b'?');
        assert_eq!(win_ansi_byte('\u{1}'), b'?');
    }

    #[test]
    fn cmap_lists_each_unit_once() {
        let cmap = to_unicode_cmap(&[
            FixturePage::Text("aa→".to_owned()),
            FixturePage::Image,
            FixturePage::Text("a".to_owned()),
        ]);
        let cmap = String::from_utf8(cmap).unwrap_or_default();
        assert!(cmap.contains("2 beginbfchar\n<0061> <0061>\n<2192> <2192>\nendbfchar"));
    }
}
