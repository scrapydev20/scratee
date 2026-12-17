//! Error type for `scratee-core`.
//!
//! Tokenization is infallible; errors arise from fallible inputs such as
//! user-supplied profiles.

use thiserror::Error;

/// Errors returned by `scratee-core`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ScrateeError {
    /// A profile could not be parsed or failed validation.
    #[error("invalid profile: {0}")]
    InvalidProfile(String),
    /// No built-in profile has the requested name.
    #[error(
        "unknown profile {name:?}: expected one of {expected}",
        name = .0,
        expected = crate::profile::BUILTIN_PROFILES.join(", ")
    )]
    UnknownProfile(String),
    /// A built-in matcher pattern failed to compile (a bug in `scratee-core`).
    #[error("internal pattern error: {0}")]
    Pattern(#[from] regex::Error),
}

/// Convenience alias for results returned by `scratee-core`.
pub type Result<T> = std::result::Result<T, ScrateeError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_message() {
        let err = ScrateeError::InvalidProfile("missing [limits]".to_owned());
        assert_eq!(err.to_string(), "invalid profile: missing [limits]");
    }
}
