//! Error type for `scratee-pdf`.
//!
//! Messages never include document text, extracted terms or file paths.

use thiserror::Error;

/// Errors returned by `scratee-pdf`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ScrateePdfError {
    /// The input is not a readable PDF: empty, not a PDF at all, truncated or
    /// otherwise corrupted.
    #[error("invalid PDF: {0}")]
    InvalidPdf(String),
    /// The PDF needs a password to open, so its text cannot be read.
    #[error("PDF is password-protected")]
    EncryptedPdf,
    /// Decompressed content (page content, CMaps and extracted text)
    /// exceeds the document-wide budget, as with compression bombs or
    /// content shared by many pages.
    #[error("PDF content exceeds the decompression limit of {limit} bytes")]
    ResourceLimit {
        /// The budget that was exceeded, in bytes.
        limit: usize,
    },
    /// The page tree has more pages than allowed.
    #[error("PDF has more than {limit} pages")]
    TooManyPages {
        /// The page cap.
        limit: usize,
    },
    /// The extractor could not be set up (a bug in `scratee-core`).
    #[error("extractor error: {0}")]
    Extractor(#[from] scratee_core::ScrateeError),
    /// The file could not be read.
    #[error("cannot read PDF file: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience alias for results returned by `scratee-pdf`.
pub type Result<T> = std::result::Result<T, ScrateePdfError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_messages() {
        assert_eq!(
            ScrateePdfError::InvalidPdf("missing %PDF- header".to_owned()).to_string(),
            "invalid PDF: missing %PDF- header"
        );
        assert_eq!(
            ScrateePdfError::EncryptedPdf.to_string(),
            "PDF is password-protected"
        );
        assert_eq!(
            ScrateePdfError::ResourceLimit { limit: 10 }.to_string(),
            "PDF content exceeds the decompression limit of 10 bytes"
        );
        assert_eq!(
            ScrateePdfError::TooManyPages { limit: 3 }.to_string(),
            "PDF has more than 3 pages"
        );
    }
}
