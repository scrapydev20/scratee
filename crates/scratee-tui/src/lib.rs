//! `scratee-tui`: an interactive terminal explorer for scratee extractions.
//!
//! Ranked terms sit beside their source context, with each occurrence
//! highlighted by its exact UTF-8 byte span. Markdown and plain text use
//! `scratee-core`, `.log` files `scratee-log` and `.pdf` files `scratee-pdf`;
//! nothing here touches the network.
//!
//! The crate is split so that everything but drawing is testable without a
//! terminal:
//!
//! * [`source`]: reads a file and extracts it into one [`source::Document`]
//!   model, whatever the format;
//! * [`app`]: selection, filtering, occurrence cycling, focus-failures and
//!   export, driven by key events;
//! * [`baseline`]: compares a document with a baseline (a passing run) so
//!   terms new in the failing run stand out;
//! * [`highlight`]: splits a line into segments by byte spans, panic-free;
//! * [`export`]: writes the listed terms as indented UTF-8 JSON;
//! * [`ui`]: draws the explorer with `ratatui`.

pub mod app;
pub mod baseline;
pub mod export;
pub mod highlight;
pub mod source;
pub mod ui;

pub use app::App;
pub use source::{Format, Options, Source};
