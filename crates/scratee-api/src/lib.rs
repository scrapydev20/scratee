//! `scratee-api`: a thin, stateless HTTP wrapper around `scratee-core`, `scratee-pdf`
//! and `scratee-log`.
//!
//! * `GET /health`: liveness and version.
//! * `POST /v1/extract`: `{ "text": "...", "top_k": 10 }` returns a
//!   `scratee_core::ExtractionResult` as JSON. Bodies are capped at 2 MiB.
//! * `POST /v1/extract/pdf[?top_k=10]`: the raw PDF bytes as the body
//!   (`Content-Type: application/pdf` or `application/octet-stream`) return
//!   a `scratee_pdf::PdfExtractionResult` as JSON. Bodies are capped at 10 MiB.
//!   Invalid or corrupted PDFs get `400`; password-protected ones, ones
//!   whose content inflates past [`MAX_PDF_DECOMPRESSED_BYTES`], and ones
//!   with too many pages get `422`; oversized bodies get `413`.
//! * `POST /v1/extract/log`: `{ "text": "...", "top_k": 10,
//!   "focus_failures": true }` returns a `scratee_log::LogExtractionResult`,
//!   extracted with the embedded `logs` profile, as JSON. Bodies are capped
//!   at 5 MiB.
//!
//! The extractors ([`AppState`]) are built once at startup and shared
//! read-only through Axum state. Extraction and PDF parsing are CPU-bound,
//! so they run on Tokio's blocking pool and never stall the async worker
//! threads.
//!
//! This crate never logs request bodies, document text or extracted terms.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::rejection::{BytesRejection, JsonRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use scratee_core::{ExtractionResult, Extractor, RemediationHint, collect_remediations};
use scratee_log::{LogExtractionResult, LogOptions};
use scratee_pdf::{PdfExtractionResult, ScrateePdfError};
use serde::{Deserialize, Serialize};
use tower_http::cors::{Any, CorsLayer};

/// Maximum accepted request body for `/v1/extract`: 2 MiB.
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Maximum accepted request body for `/v1/extract/pdf`: 10 MiB.
pub const MAX_PDF_BODY_BYTES: usize = 10 * 1024 * 1024;

/// Maximum accepted request body for `/v1/extract/log`: 5 MiB.
pub const MAX_LOG_BODY_BYTES: usize = 5 * 1024 * 1024;

/// Per-request budget of decompressed PDF content, CMaps and text: 64 MiB.
///
/// Lower than the `scratee-pdf` default (256 MiB) because a server handles many
/// requests at once, and a 10 MiB upload can inflate far beyond its size.
pub const MAX_PDF_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

/// PDF options used by `/v1/extract/pdf`.
#[must_use]
pub fn pdf_options() -> scratee_pdf::PdfOptions {
    scratee_pdf::PdfOptions {
        max_decompressed_bytes: MAX_PDF_DECOMPRESSED_BYTES,
        ..scratee_pdf::PdfOptions::default()
    }
}

/// Content types accepted by `/v1/extract/pdf`.
pub const PDF_CONTENT_TYPES: [&str; 2] = ["application/pdf", "application/octet-stream"];

/// Version of this crate, reported by `/health`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// `POST /v1/extract` request body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtractRequest {
    /// Markdown or plain text to extract terms from.
    pub text: String,
    /// Keep at most this many terms (and their metadata tags).
    #[serde(default)]
    pub top_k: Option<usize>,
    /// Attach a deduplicated `remediations` map of deterministic fixes.
    #[serde(default)]
    pub include_fixes: Option<bool>,
}

/// `POST /v1/extract/log` request body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtractLogRequest {
    /// Raw log text: console output (ANSI colors welcome), NDJSON, logfmt,
    /// syslog, web/proxy, or CI/CD logs.
    pub text: String,
    /// Keep at most this many terms (and their metadata tags).
    #[serde(default)]
    pub top_k: Option<usize>,
    /// Extract only failure lines and the 3 lines around each.
    #[serde(default)]
    pub focus_failures: Option<bool>,
    /// Attach a deduplicated `remediations` map of deterministic fixes.
    #[serde(default)]
    pub include_fixes: Option<bool>,
}

/// `POST /v1/extract` JSON response body.
#[derive(Debug, Serialize)]
pub struct ExtractResponse {
    #[serde(flatten)]
    pub result: ExtractionResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediations: Option<BTreeMap<String, RemediationHint>>,
}

/// `POST /v1/extract/log` JSON response body.
#[derive(Debug, Serialize)]
pub struct ExtractLogResponse {
    #[serde(flatten)]
    pub result: LogExtractionResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediations: Option<BTreeMap<String, RemediationHint>>,
}

/// `POST /v1/extract/pdf` query string.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PdfQuery {
    /// Keep at most this many terms per page and in the summary.
    #[serde(default)]
    pub top_k: Option<usize>,
}

/// `GET /health` response body.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Health {
    /// Always `"ok"` while the process serves requests.
    pub status: String,
    /// `scratee-api` crate version.
    pub version: String,
}

/// JSON error body: `{ "error": "..." }`.
#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

/// A request failure, rendered as JSON with a matching status code.
#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ErrorBody {
            error: self.message,
        };
        (self.status, Json(body)).into_response()
    }
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn internal() -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "extraction failed")
    }
}

impl From<ScrateePdfError> for ApiError {
    fn from(err: ScrateePdfError) -> Self {
        // `ScrateePdfError` messages never contain document text.
        match err {
            ScrateePdfError::InvalidPdf(_) => Self::new(StatusCode::BAD_REQUEST, err.to_string()),
            ScrateePdfError::EncryptedPdf
            | ScrateePdfError::ResourceLimit { .. }
            | ScrateePdfError::TooManyPages { .. } => {
                Self::new(StatusCode::UNPROCESSABLE_ENTITY, err.to_string())
            }
            _ => Self::internal(),
        }
    }
}

impl From<BytesRejection> for ApiError {
    fn from(rejection: BytesRejection) -> Self {
        // Bodies over the limit are rejected with 413.
        Self::new(rejection.status(), rejection.body_text())
    }
}

impl From<QueryRejection> for ApiError {
    fn from(rejection: QueryRejection) -> Self {
        Self::new(rejection.status(), rejection.body_text())
    }
}

impl From<JsonRejection> for ApiError {
    fn from(rejection: JsonRejection) -> Self {
        // Covers malformed JSON (400), wrong shape (422), wrong content type
        // (415) and bodies over the limit (413).
        Self {
            status: rejection.status(),
            message: rejection.body_text(),
        }
    }
}

/// Extractors shared by every request, compiled once at startup.
#[derive(Debug, Clone)]
pub struct AppState {
    /// `default-tech`, for `/v1/extract` and `/v1/extract/pdf`.
    pub default_tech: Arc<Extractor>,
    /// `logs`, for `/v1/extract/log`.
    pub logs: Arc<Extractor>,
}

impl AppState {
    /// Builds both extractors from the embedded profiles.
    ///
    /// # Errors
    ///
    /// Only if an embedded profile is invalid, which `scratee-core`'s tests
    /// rule out.
    pub fn new() -> scratee_core::Result<Self> {
        Ok(Self {
            default_tech: Arc::new(Extractor::default_tech()?),
            logs: Arc::new(Extractor::logs()?),
        })
    }
}

/// Builds the router. `state` is shared by every request.
pub fn app(state: AppState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::CONTENT_TYPE]);

    Router::new()
        .route("/health", get(health))
        .route("/v1/extract", post(extract))
        // The route's own limit is applied after, and so overrides, the
        // router-wide 2 MiB default below.
        .route(
            "/v1/extract/pdf",
            post(extract_pdf).layer(DefaultBodyLimit::max(MAX_PDF_BODY_BYTES)),
        )
        .route(
            "/v1/extract/log",
            post(extract_log).layer(DefaultBodyLimit::max(MAX_LOG_BODY_BYTES)),
        )
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(cors)
        .with_state(state)
}

async fn health() -> Json<Health> {
    Json(Health {
        status: "ok".to_owned(),
        version: VERSION.to_owned(),
    })
}

async fn extract(
    State(state): State<AppState>,
    request: Result<Json<ExtractRequest>, JsonRejection>,
) -> Result<Json<ExtractResponse>, ApiError> {
    let Json(request) = request?;
    let extractor = state.default_tech;
    let include_fixes = request.include_fixes.unwrap_or(false);
    let result = tokio::task::spawn_blocking(move || {
        let mut result = extractor.extract(&request.text);
        if let Some(k) = request.top_k {
            result.terms.truncate(k);
            result.metadata_tags = scratee_core::scorer::metadata_tags(&result.terms);
        }
        let remediations = include_fixes.then(|| {
            collect_remediations(result.terms.iter().map(|t| (t.term.as_str(), t.kind)))
        });
        ExtractResponse {
            result,
            remediations,
        }
    })
    .await
    .map_err(|_| ApiError::internal())?;
    Ok(Json(result))
}

async fn extract_log(
    State(state): State<AppState>,
    request: Result<Json<ExtractLogRequest>, JsonRejection>,
) -> Result<Json<ExtractLogResponse>, ApiError> {
    let Json(request) = request?;
    let extractor = state.logs;
    let include_fixes = request.include_fixes.unwrap_or(false);
    let options = LogOptions {
        focus_failures: request.focus_failures.unwrap_or(false),
        top_k: request.top_k,
    };
    let result = tokio::task::spawn_blocking(move || {
        let result = scratee_log::extract_log_str(&extractor, &request.text, options)?;
        let remediations = include_fixes.then(|| {
            collect_remediations(result.terms.iter().map(|t| (t.term.as_str(), t.kind)))
        });
        Ok::<_, scratee_log::ScrateeLogError>(ExtractLogResponse {
            result,
            remediations,
        })
    })
    .await
    .map_err(|_| ApiError::internal())?
    // `ScrateeLogError` messages never contain log text.
    .map_err(|_| ApiError::internal())?;
    Ok(Json(result))
}

async fn extract_pdf(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<PdfQuery>, QueryRejection>,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<PdfExtractionResult>, ApiError> {
    let Query(query) = query?;
    if !is_pdf_content_type(&headers) {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected `Content-Type: application/pdf` or `application/octet-stream`",
        ));
    }
    let bytes = body?;
    let extractor = state.default_tech;
    let result = tokio::task::spawn_blocking(move || {
        scratee_pdf::extract_pdf_bytes_with_options(&bytes, &extractor, query.top_k, &pdf_options())
    })
    .await
    .map_err(|_| ApiError::internal())??;
    Ok(Json(result))
}

/// Whether `Content-Type` is one of [`PDF_CONTENT_TYPES`], ignoring case
/// and parameters.
fn is_pdf_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|mime| {
            PDF_CONTENT_TYPES
                .iter()
                .any(|t| mime.trim().eq_ignore_ascii_case(t))
        })
}
