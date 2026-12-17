//! Error type for `scratee-log`.
//!
//! Messages never include log text, extracted terms or file paths.

use thiserror::Error;

/// Errors returned by `scratee-log`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ScrateeLogError {
    /// The extractor could not be set up (a bug in `scratee-core`'s embedded
    /// profiles).
    #[error("extractor error: {0}")]
    Extractor(#[from] scratee_core::ScrateeError),
    /// The log file could not be read.
    #[error("cannot read log file: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience alias for results returned by `scratee-log`.
pub type Result<T> = std::result::Result<T, ScrateeLogError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_messages() {
        let io = ScrateeLogError::from(std::io::Error::from(std::io::ErrorKind::NotFound));
        assert!(io.to_string().starts_with("cannot read log file: "), "{io}");
        let core =
            ScrateeLogError::from(scratee_core::ScrateeError::UnknownProfile("x".to_owned()));
        assert!(core.to_string().starts_with("extractor error: "), "{core}");
    }
}
