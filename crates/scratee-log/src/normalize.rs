//! Log normalization: turns raw console, NDJSON, logfmt, syslog, journald,
//! web/proxy, Kubernetes CRI, and CI/CD log text into clean plain text for
//! `scratee-core`, while maintaining an exact per-byte offset map back to raw
//! lines and folding multi-line stack traces with their parent entries.
//!
//! Steps, applied line by line (`\n` and `\r\n` both end a line):
//!
//! 1. **Clean**: ANSI escape sequences (CSI such as `ESC[31m`, OSC such as
//!    hyperlinks and window titles, and other `ESC` sequences) are removed,
//!    as are orphan SGR codes like `[31m` whose `ESC` was lost on copy, while
//!    preserving an exact byte-offset map back to the raw input line. A lone
//!    `\r` becomes a space; other control characters except `\t` are removed.
//! 2. **Detect format & failures, then strip framing**: the line is checked
//!    for format ([`LogFormat`]) and failure severity *before* framing is
//!    dropped:
//!    * RFC 3164 syslog & systemd/journald: `Mon DD hh:mm:ss [host] proc[pid]:`
//!      and ISO-8601 journald `YYYY-MM-DDThh:mm:ssZ host unit[pid]:`
//!    * RFC 5424 syslog: `<PRI>VERSION TIMESTAMP HOST APP PROCID MSGID SD MSG`
//!    * Android logcat `threadtime` and `time`
//!    * Nginx error log: `YYYY/MM/DD hh:mm:ss [level] pid#tid: *cid `
//!    * CI/CD console logs: GitHub Actions (`::error ...::`, `##[error]`),
//!      AWS CodeBuild (`[Container] YYYY/MM/DD hh:mm:ss `)
//! 3. **Unwrap structured lines (NDJSON & logfmt)**:
//!    * JSON objects (Datadog, Splunk, Vercel, Cloudflare, Docker, Pino,
//!      Bunyan, Zap, Rust `tracing` JSON) keep only high-signal payload fields
//!      ([`JSON_PAYLOAD_KEYS`]) and drop pure transport metadata.
//!    * Pure logfmt lines (`ts=... level=error err="..."`) keep high-signal
//!      fields and drop pure transport metadata.
//! 4. **Strip noise**: URLs, ISO-8601 / syslog / common-log timestamps,
//!    bare `hh:mm:ss` times, UUIDs, Cloudflare Ray IDs, Nginx `pid#tid`/`*cid`
//!    markers, and standalone hex IDs (8+ hex chars with digits and letters)
//!    are each replaced by one space while preserving raw byte offsets for
//!    untouched slices.
//! 5. **Split Java/reverse-DNS qualified names**: dots in reverse-DNS / Java
//!    package chains (`java.lang.NullPointerException`, `com.acme.PayClient.send`)
//!    become spaces so class/exception names surface, while Python/config
//!    qualified names (`psycopg2.errors.UniqueViolation`,
//!    `net.ipv4.tcp_keepalive_time`) and explicit `pkg.method()` calls stay
//!    whole.
//! 6. **Neutralize Markdown**: `<!--` and `[label]:` reference-definition
//!    lines are defused so `scratee-core`'s Markdown tokenizer never hides
//!    log text.
//! 7. **Fold multi-line stack traces**: Rust panics, Go goroutines, and
//!    Python/Java/Node stack traces are grouped with their parent log entry
//!    in [`NormalizedLog::entry_groups`] and kept intact by `focus_failures`.
//!
//! Every step is deterministic, linear-time, panic-free, and UTF-8 safe.

use std::collections::BTreeSet;

use scratee_core::Span;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Lines kept before and after each failure line with
/// [`LogOptions::focus_failures`].
pub const FAILURE_CONTEXT_LINES: usize = 3;

/// Auto-detected log format for a log input or line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    /// Structured NDJSON (Datadog, Splunk, Vercel, Cloudflare, Docker, Pino,
    /// Bunyan, Zap, Rust `tracing` JSON).
    Ndjson,
    /// Key-value logfmt (`ts=... level=error component=auth err="..."`).
    Logfmt,
    /// RFC 3164 / RFC 5424 syslog or systemd/journald.
    Syslog,
    /// Nginx or Apache Common/Combined access log or Nginx error log.
    WebProxy,
    /// CI/CD console logs (GitHub Actions, Jenkins, AWS CodeBuild).
    CiCd,
    /// Android logcat (`threadtime` / `time`).
    Logcat,
    /// Kubernetes / containerd CRI log lines (`<ts> stdout|stderr F ...`).
    Kubernetes,
    /// Mixed or plain unstructured log text.
    #[default]
    Plain,
}

/// Case-insensitive substrings that mark a failure line. `oom` must also
/// start a word (`oom-killer`, `OOMKilled`, not `room` or `zoom`).
pub const FAILURE_MARKERS: &[&str] = &[
    "error",
    "err!",
    "err_",
    "fatal",
    "panic",
    "exception",
    "fail",
    "failed",
    "crashed",
    "exited abnormally",
    "alert",
    "oom",
    "reset by peer",
    "killed",
    "timeout",
    "timed out",
    "etimedout",
    "errno",
    "exit code",
    "exitcode=",
    "traceback",
    "refused",
    "denied",
    "abort",
    "critical",
    "segfault",
    "sigsegv",
    "sigkill",
    "crashloopbackoff",
    "imagepullbackoff",
    "deadline_exceeded",
];

/// Capability and init phrases that mention an error word without
/// reporting a failure. On a line without an error or fatal severity that
/// ends in `done` or `ready`, they are ignored when looking for
/// [`FAILURE_MARKERS`].
pub const BENIGN_PHRASES: &[&str] = &[
    "exception support",
    "exception handler",
    "exception handling",
    "error_handler",
    "error handler",
    "error reporting",
];

/// JSON / logfmt keys whose values are kept, in output order (matched
/// case-insensitively). Pure transport metadata keys (`timestamp`, `time`,
/// `trace_id`, `span_id`, `request_id`, `correlation_id`, `pod_uid`,
/// `container_id`, `host`, `pid`, `jwt`, `user_email`, …) are intentionally
/// absent so they are skipped.
pub const JSON_PAYLOAD_KEYS: &[&str] = &[
    "level",
    "severity",
    "code",
    "error_code",
    "errno",
    "signal",
    "status",
    "status_code",
    "exit_code",
    "exitcode",
    "advisory",
    "message",
    "msg",
    "@m",
    "log",
    "_raw",
    "textpayload",
    "event",
    "reason",
    "detail",
    "details",
    "error",
    "err",
    "errors",
    "exception",
    "exceptions",
    "panic",
    "cause",
    "@x",
    "stack",
    "stack_trace",
    "stacktrace",
    "backtrace",
    "fields",
    "jsonpayload",
    "logs",
];

/// Extra keys kept inside a nested payload object, such as an `error` or
/// `exceptions[]` entry: `{ "name": "TypeError", "message": "…" }`.
pub const NESTED_PAYLOAD_KEYS: &[&str] = &["name", "kind", "type"];

/// Maximum nesting depth searched for payload keys.
const MAX_JSON_DEPTH: usize = 8;

/// Options for log normalization and extraction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LogOptions {
    /// Keep only failure lines ([`FAILURE_MARKERS`]), their folded stack
    /// traces, and [`FAILURE_CONTEXT_LINES`] lines around each. Off by default.
    pub focus_failures: bool,
    /// Keep at most this many terms (and their metadata tags).
    pub top_k: Option<usize>,
}

/// The normalized text of a log, which the spans in a
/// [`crate::LogExtractionResult`] index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedLog {
    /// Normalized text: one line per entry of [`Self::source_lines`],
    /// joined with `\n`.
    pub text: String,
    /// Byte offset in [`Self::text`] where each normalized line starts.
    pub line_starts: Vec<usize>,
    /// For each normalized line, the 1-indexed line of the input it came
    /// from. Ascending; a JSON line whose values contain newlines maps to
    /// several normalized lines.
    pub source_lines: Vec<usize>,
    /// For each byte of [`Self::text`], the exact UTF-8 byte index in the raw
    /// input when copied verbatim from a raw line (including ANSI-stripped
    /// lines), or `None` for synthesized spaces and parsed JSON/logfmt fields.
    pub raw_offsets: Vec<Option<usize>>,
    /// 1-indexed inclusive `(start_line, end_line)` ranges of folded
    /// multi-line entries (e.g., Rust panics, Go goroutines, Python/Java/Node
    /// stack traces grouped with their parent log entry).
    pub entry_groups: Vec<(usize, usize)>,
    /// Auto-detected dominant format of the log.
    pub detected_format: LogFormat,
    /// Number of lines in the input. A trailing newline does not start a
    /// new line.
    pub total_lines: usize,
    /// Number of input lines kept (all of them unless
    /// [`LogOptions::focus_failures`] is set).
    pub processed_lines: usize,
    /// The kept input lines (1-indexed, ascending) that are failure lines
    /// themselves.
    pub failure_lines: Vec<usize>,
    /// Number of input lines parsed as JSON objects.
    pub json_lines_detected: usize,
    /// Whether any ANSI escape sequence was removed.
    pub ansi_stripped: bool,
    /// Length of the input in bytes.
    pub input_bytes: usize,
}

impl NormalizedLog {
    /// The 1-indexed input line that byte `offset` of [`Self::text`] came
    /// from, or `None` if the text is empty or `offset` is past its end.
    #[must_use]
    pub fn source_line(&self, offset: usize) -> Option<usize> {
        if offset > self.text.len() {
            return None;
        }
        let index = self
            .line_starts
            .partition_point(|&start| start <= offset)
            .checked_sub(1)?;
        self.source_lines.get(index).copied()
    }

    /// Maps a `span` in [`Self::text`] back to an exact UTF-8 byte [`Span`] in
    /// the original raw input when every byte in `span` has contiguous
    /// 1-to-1 provenance in the raw input (e.g., plain/ANSI/framed raw lines).
    ///
    /// Returns `None` for spans inside unescaped JSON/logfmt fields or across
    /// synthesized spaces, cleanly separating raw-line spans from parsed-field
    /// spans.
    #[must_use]
    pub fn map_to_raw_span(&self, span: Span) -> Option<Span> {
        if span.is_empty() || span.end > self.raw_offsets.len() {
            return None;
        }
        let slice = self.raw_offsets.get(span.start..span.end)?;
        let raw_start = slice.first().copied().flatten()?;
        let raw_end_inclusive = slice.last().copied().flatten()?;
        if raw_end_inclusive.checked_sub(raw_start)? + 1 != span.len() {
            return None;
        }
        for (k, opt) in slice.iter().enumerate() {
            if *opt != Some(raw_start + k) {
                return None;
            }
        }
        Some(Span::new(raw_start, raw_end_inclusive + 1))
    }
}

/// Auto-detects the dominant [`LogFormat`] of `input` without modifying it.
#[must_use]
pub fn detect_log_format(input: &str) -> LogFormat {
    let mut ansi = false;
    let mut counts = [0usize; 8];
    for (raw, _) in split_lines_with_offsets(input).take(64) {
        if raw.trim().is_empty() {
            continue;
        }
        let cleaned = clean_mapped(raw, 0, &mut ansi, false).text;
        let fmt = detect_line_format(&cleaned);
        counts[format_index(fmt)] += 1;
    }
    dominant_format(&counts)
}

/// Strips ANSI escape sequences and control characters from `raw`, returning
/// `(stripped_text, offset_map, ansi_stripped)` where `offset_map[i]` is the
/// exact UTF-8 byte index in `raw` corresponding to byte `i` of
/// `stripped_text`.
#[must_use]
pub fn strip_ansi_with_map(raw: &str) -> (String, Vec<usize>, bool) {
    let mut ansi = false;
    let mapped = clean_mapped(raw, 0, &mut ansi, false);
    let offsets = mapped.offsets.into_iter().map(|o| o.unwrap_or(0)).collect();
    (mapped.text, offsets, ansi)
}

/// Normalizes `input` with default options (every line kept).
#[must_use]
pub fn normalize_log(input: &str) -> NormalizedLog {
    normalize_log_with(input, &LogOptions::default())
}

/// Normalizes `input`; see the [module documentation](self) for the steps.
/// Only [`LogOptions::focus_failures`] affects normalization.
#[must_use]
pub fn normalize_log_with(input: &str, options: &LogOptions) -> NormalizedLog {
    let mut ansi_stripped = false;
    let mut json_lines_detected = 0usize;
    let mut format_counts = [0usize; 8];

    let lines: Vec<PreparedLine> = split_lines_with_offsets(input)
        .map(|(raw, raw_start)| {
            let line = prepare_line(raw, raw_start, &mut ansi_stripped);
            json_lines_detected += usize::from(line.is_json);
            if !raw.trim().is_empty() {
                format_counts[format_index(line.format)] += 1;
            }
            line
        })
        .collect();

    let detected_format = dominant_format(&format_counts);
    let entry_groups = fold_multiline_entries(&lines);

    let keep = if options.focus_failures {
        failure_window(&lines, &entry_groups)
    } else {
        vec![true; lines.len()]
    };

    let mut text = String::with_capacity(input.len());
    let mut raw_offsets: Vec<Option<usize>> = Vec::with_capacity(input.len());
    let mut line_starts = Vec::new();
    let mut source_lines = Vec::new();
    let mut processed_lines = 0usize;
    let mut failure_lines = Vec::new();
    for ((line_no, line), _) in (1usize..).zip(&lines).zip(&keep).filter(|(_, keep)| **keep) {
        processed_lines += 1;
        if line.is_failure {
            failure_lines.push(line_no);
        }
        for segment in &line.segments {
            if !source_lines.is_empty() {
                text.push('\n');
                raw_offsets.push(None);
            }
            line_starts.push(text.len());
            source_lines.push(line_no);
            text.push_str(&segment.text);
            raw_offsets.extend_from_slice(&segment.offsets);
        }
    }

    NormalizedLog {
        text,
        line_starts,
        source_lines,
        raw_offsets,
        entry_groups,
        detected_format,
        total_lines: lines.len(),
        processed_lines,
        failure_lines,
        json_lines_detected,
        ansi_stripped,
        input_bytes: input.len(),
    }
}

/// Maps `LogFormat` to a small array index for deterministic voting.
const fn format_index(fmt: LogFormat) -> usize {
    match fmt {
        LogFormat::Ndjson => 0,
        LogFormat::Logfmt => 1,
        LogFormat::Syslog => 2,
        LogFormat::WebProxy => 3,
        LogFormat::CiCd => 4,
        LogFormat::Logcat => 5,
        LogFormat::Kubernetes => 6,
        LogFormat::Plain => 7,
    }
}

/// Picks the dominant non-`Plain` format, falling back to `LogFormat::Plain`.
fn dominant_format(counts: &[usize; 8]) -> LogFormat {
    const ORDER: [LogFormat; 7] = [
        LogFormat::Ndjson,
        LogFormat::Logfmt,
        LogFormat::Syslog,
        LogFormat::WebProxy,
        LogFormat::CiCd,
        LogFormat::Logcat,
        LogFormat::Kubernetes,
    ];
    let mut best = (LogFormat::Plain, 0usize);
    for fmt in ORDER {
        let n = counts[format_index(fmt)];
        if n > best.1 {
            best = (fmt, n);
        }
    }
    best.0
}

/// A UTF-8 string paired with optional raw-input byte offsets for every byte.
/// Invariant: `text.len() == offsets.len()`.
#[derive(Debug, Clone, Default)]
struct MappedText {
    text: String,
    offsets: Vec<Option<usize>>,
}

impl MappedText {
    fn unmapped(text: String) -> Self {
        let len = text.len();
        Self {
            text,
            offsets: vec![None; len],
        }
    }

    fn push_char(&mut self, c: char, raw_start: Option<usize>) {
        let mut buf = [0u8; 4];
        let encoded = c.encode_utf8(&mut buf);
        self.text.push_str(encoded);
        for k in 0..encoded.len() {
            self.offsets.push(raw_start.map(|s| s + k));
        }
    }

    fn push_slice(&mut self, src: &Self, start: usize, end: usize) {
        if let (Some(t), Some(o)) = (src.text.get(start..end), src.offsets.get(start..end)) {
            self.text.push_str(t);
            self.offsets.extend_from_slice(o);
        }
    }

    fn slice_from(&self, start: usize) -> Self {
        match (self.text.get(start..), self.offsets.get(start..)) {
            (Some(t), Some(o)) => Self {
                text: t.to_owned(),
                offsets: o.to_vec(),
            },
            _ => Self::default(),
        }
    }
}

/// One input line after normalization.
struct PreparedLine {
    /// Normalized output lines (one, or more for multi-line JSON values).
    segments: Vec<MappedText>,
    /// Cleaned line text (before framing strip) for multi-line folding checks.
    cleaned: String,
    /// Auto-detected format of this line.
    format: LogFormat,
    /// Whether the line was a JSON object.
    is_json: bool,
    /// Whether the line is a failure line.
    is_failure: bool,
}

/// Splits on `\n`, dropping a trailing `\r` from each line and yielding
/// `(line_content, raw_start_byte_offset)`. A trailing newline does not start
/// an extra empty line, and empty input yields none.
fn split_lines_with_offsets(input: &str) -> impl Iterator<Item = (&str, usize)> {
    let mut offset = 0usize;
    input.split_inclusive('\n').map(move |piece| {
        let start = offset;
        offset += piece.len();
        let line = piece.strip_suffix('\n').unwrap_or(piece);
        let line = line.strip_suffix('\r').unwrap_or(line);
        (line, start)
    })
}

/// Cleans, detects format, unwraps structured lines, and filters one input
/// line while tracking exact raw-line byte offsets.
fn prepare_line(raw: &str, raw_start: usize, ansi_stripped: &mut bool) -> PreparedLine {
    // Orphan SGR codes are left alone until the JSON check: in raw JSON,
    // `\u001b[31m` is an escaped ESC followed by `[31m`.
    let cleaned = clean_mapped(raw, raw_start, ansi_stripped, false);
    let frame = parse_frame(&cleaned.text);
    let head = cleaned.text.get(..frame.len).unwrap_or_default();
    let body = cleaned.slice_from(frame.len);

    let (segments, is_json, detected_structured) = match unwrap_json(&body.text) {
        // Decoded JSON strings may carry their own escapes and newlines.
        Some(payload) => (
            payload
                .split('\n')
                .map(|part| {
                    let c = clean_mapped(part, 0, ansi_stripped, true);
                    let unmapped = MappedText::unmapped(c.text);
                    finish_mapped(unmapped)
                })
                .collect(),
            true,
            Some(LogFormat::Ndjson),
        ),
        None => match unwrap_logfmt(&body.text) {
            Some(payload) => {
                let c = clean_mapped(&payload, 0, ansi_stripped, true);
                let unmapped = MappedText::unmapped(c.text);
                (
                    vec![finish_mapped(unmapped)],
                    false,
                    Some(LogFormat::Logfmt),
                )
            }
            None => {
                let c = clean_mapped_existing(&body, ansi_stripped, true);
                (vec![finish_mapped(c)], false, None)
            }
        },
    };

    let format = detected_structured
        .or(frame.format)
        .unwrap_or_else(|| detect_unframed_format(&cleaned.text));

    let is_failure = is_failure_line(frame.severity, head, &segments);
    PreparedLine {
        segments,
        cleaned: cleaned.text,
        format,
        is_json,
        is_failure,
    }
}

/// Detects the format of a single cleaned line.
fn detect_line_format(cleaned: &str) -> LogFormat {
    let frame = parse_frame(cleaned);
    let body = cleaned.get(frame.len..).unwrap_or(cleaned);
    if unwrap_json(body).is_some() {
        return LogFormat::Ndjson;
    }
    if unwrap_logfmt(body).is_some() {
        return LogFormat::Logfmt;
    }
    frame
        .format
        .unwrap_or_else(|| detect_unframed_format(cleaned))
}

/// Detects formats that do not strip a framing prefix (Apache/Nginx access
/// logs, Kubernetes CRI lines, Jenkins `[Pipeline]` lines).
fn detect_unframed_format(line: &str) -> LogFormat {
    let trimmed = line.trim_start();
    if is_k8s_cri_line(trimmed) {
        return LogFormat::Kubernetes;
    }
    if is_web_access_line(trimmed) {
        return LogFormat::WebProxy;
    }
    if trimmed.starts_with("[Pipeline]")
        || trimmed.starts_with("##[error]")
        || trimmed.starts_with("##[warning]")
        || trimmed.starts_with("::error")
        || trimmed.starts_with("::warning")
        || trimmed.starts_with("::group::")
    {
        return LogFormat::CiCd;
    }
    LogFormat::Plain
}

/// `<ISO-timestamp> (stdout|stderr) (F|P) ...`
fn is_k8s_cri_line(line: &str) -> bool {
    let b = line.as_bytes();
    let Some(ts) = iso_timestamp_len(b, 0) else {
        return false;
    };
    let rest = line.get(ts..).unwrap_or_default();
    rest.starts_with(" stderr F ")
        || rest.starts_with(" stdout F ")
        || rest.starts_with(" stderr P ")
        || rest.starts_with(" stdout P ")
}

/// Apache/Nginx Common or Combined access log: `<host> <ident> <user> [DD/Mon/YYYY:...] "..."`.
fn is_web_access_line(line: &str) -> bool {
    let Some(open) = line.find('[') else {
        return false;
    };
    let Some(close) = line.get(open + 1..).and_then(|r| r.find(']')) else {
        return false;
    };
    let inside = line.get(open + 1..open + 1 + close).unwrap_or_default();
    clf_timestamp_len(inside.as_bytes(), 0).is_some()
        && line
            .get(open + 1 + close + 1..)
            .is_some_and(|tail| tail.contains("\" ") && tail.contains("HTTP/"))
}

/// Failure detection for one line; `head` is the framing prefix and
/// `segments` the normalized rest of the line.
fn is_failure_line(severity: Option<u8>, head: &str, segments: &[MappedText]) -> bool {
    if matches!(severity, Some(b'E' | b'F')) {
        return true;
    }
    let mut lower = head.to_ascii_lowercase();
    for segment in segments {
        lower.push(' ');
        lower.push_str(&segment.text.to_ascii_lowercase());
    }
    let tail = lower.trim_end().trim_end_matches('.');
    if tail.ends_with("done") || tail.ends_with("ready") {
        for phrase in BENIGN_PHRASES {
            if lower.contains(phrase) {
                lower = lower.replace(phrase, " ");
            }
        }
    }
    has_failure_marker(&lower)
}

/// Whether the lowercase `text` contains a [`FAILURE_MARKERS`] entry.
fn has_failure_marker(text: &str) -> bool {
    FAILURE_MARKERS.iter().any(|&marker| {
        if marker == "oom" {
            text.match_indices(marker).any(|(at, _)| {
                at == 0
                    || text
                        .as_bytes()
                        .get(at - 1)
                        .is_some_and(|b| !b.is_ascii_alphabetic())
            })
        } else {
            text.contains(marker)
        }
    })
}

/// Steps 4 to 6 on one cleaned line with preserved byte offsets.
fn finish_mapped(line: MappedText) -> MappedText {
    let stripped = strip_noise_mapped(&line);
    let split = split_qualified_names_mapped(&stripped);
    neutralize_markdown_mapped(split)
}

// ---------------------------------------------------------------------------
// Multi-line stack trace folding
// ---------------------------------------------------------------------------

/// Groups multi-line stack traces (Rust panics, Go goroutines, Python
/// tracebacks, Java/JVM and Node.js stack traces) with their parent log entry.
///
/// Returns 1-indexed inclusive `(start_line, end_line)` pairs for every folded
/// multi-line group (length >= 2 lines).
fn fold_multiline_entries(lines: &[PreparedLine]) -> Vec<(usize, usize)> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TraceKind {
        None,
        RustPanic,
        GoGoroutine,
        PythonTraceback,
        JvmOrNode,
    }

    let mut groups: Vec<(usize, usize)> = Vec::new();
    let mut state = TraceKind::None;
    let mut group_start: Option<usize> = None;

    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let raw = line.cleaned.as_str();
        let trimmed = raw.trim();

        if trimmed.is_empty() {
            if let Some(start) = group_start.take()
                && line_no - 1 > start
            {
                groups.push((start, line_no - 1));
            }
            state = TraceKind::None;
            continue;
        }

        let continues = match state {
            TraceKind::RustPanic => is_rust_panic_continuation(raw, trimmed),
            TraceKind::GoGoroutine => is_go_trace_continuation(raw, trimmed),
            TraceKind::PythonTraceback => is_python_trace_continuation(raw, trimmed),
            TraceKind::JvmOrNode => is_jvm_or_node_continuation(raw, trimmed),
            TraceKind::None => false,
        };

        if continues {
            // A final Python exception line (e.g. `psycopg2.errors.UniqueViolation: ...`)
            // closes the traceback after attaching to it.
            if state == TraceKind::PythonTraceback
                && !raw.starts_with([' ', '\t'])
                && is_python_exception_line(trimmed)
            {
                if let Some(start) = group_start.take()
                    && line_no > start
                {
                    groups.push((start, line_no));
                }
                state = TraceKind::None;
            }
            continue;
        }

        // Check if this line attaches to the immediately preceding non-empty
        // parent log line (e.g., `Traceback (most recent call last):` after
        // `ERROR billing: Unhandled exception`, or `\tat ...` after an error).
        if is_python_traceback_header(trimmed) {
            let parent_is_error = idx > 0
                && !lines[idx - 1].cleaned.trim().is_empty()
                && lines[idx - 1].is_failure
                && state == TraceKind::None;
            if let Some(start) = group_start.take()
                && line_no - 1 > start
            {
                groups.push((start, line_no - 1));
            }
            group_start = Some(if parent_is_error {
                line_no - 1
            } else {
                line_no
            });
            state = TraceKind::PythonTraceback;
            continue;
        }

        if is_jvm_or_node_frame(raw, trimmed) {
            if let Some(start) = group_start.take()
                && line_no - 1 > start
            {
                groups.push((start, line_no - 1));
            }
            let attach_parent = idx > 0 && !lines[idx - 1].cleaned.trim().is_empty();
            group_start = Some(if attach_parent { line_no - 1 } else { line_no });
            state = TraceKind::JvmOrNode;
            continue;
        }

        if is_go_goroutine_header(trimmed) {
            let attach_parent =
                idx > 0 && !lines[idx - 1].cleaned.trim().is_empty() && lines[idx - 1].is_failure;
            if let Some(start) = group_start.take()
                && line_no - 1 > start
            {
                groups.push((start, line_no - 1));
            }
            group_start = Some(if attach_parent { line_no - 1 } else { line_no });
            state = TraceKind::GoGoroutine;
            continue;
        }

        // Close any previous open group before starting a new entry.
        if let Some(start) = group_start.take()
            && line_no - 1 > start
        {
            groups.push((start, line_no - 1));
        }

        if is_rust_panic_header(trimmed) {
            group_start = Some(line_no);
            state = TraceKind::RustPanic;
        } else if trimmed.starts_with("panic:") {
            group_start = Some(line_no);
            state = TraceKind::GoGoroutine;
        } else {
            state = TraceKind::None;
        }
    }

    if let Some(start) = group_start
        && lines.len() > start
    {
        groups.push((start, lines.len()));
    }

    groups
}

fn is_rust_panic_header(trimmed: &str) -> bool {
    trimmed.contains("panicked at ") || trimmed.eq_ignore_ascii_case("stack backtrace:")
}

fn is_rust_panic_continuation(raw: &str, trimmed: &str) -> bool {
    if trimmed.eq_ignore_ascii_case("stack backtrace:")
        || trimmed.starts_with("note: ")
        || (raw.starts_with("  ") && trimmed.starts_with("at "))
    {
        return true;
    }
    // Backtrace frame: `   0: 0x55a9c8f1b240 - std::panicking::...`
    if let Some((num, rest)) = trimmed.split_once(':')
        && !num.is_empty()
        && num.bytes().all(|b| b.is_ascii_digit())
        && (rest.trim_start().starts_with("0x") || raw.starts_with(' '))
    {
        return true;
    }
    // Panic message line right after `thread '...' panicked at ...:` (does not
    // start with a new timestamp or structured entry).
    !starts_with_timestamp(trimmed) && !trimmed.starts_with('{')
}

fn is_go_goroutine_header(trimmed: &str) -> bool {
    trimmed.starts_with("goroutine ") && trimmed.ends_with(':')
}

fn is_go_trace_continuation(raw: &str, trimmed: &str) -> bool {
    raw.starts_with('\t')
        || trimmed.starts_with("goroutine ")
        || trimmed.starts_with("created by ")
        || (trimmed.contains('(') && trimmed.ends_with(')') && !starts_with_timestamp(trimmed))
}

fn is_python_traceback_header(trimmed: &str) -> bool {
    trimmed.starts_with("Traceback (most recent call last):")
}

fn is_python_trace_continuation(raw: &str, trimmed: &str) -> bool {
    raw.starts_with([' ', '\t']) || is_python_exception_line(trimmed)
}

fn is_python_exception_line(trimmed: &str) -> bool {
    if starts_with_timestamp(trimmed) {
        return false;
    }
    let head = trimmed.split(':').next().unwrap_or_default().trim();
    !head.is_empty()
        && !head.contains(' ')
        && head
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'))
        && (head.ends_with("Error")
            || head.ends_with("Exception")
            || head.ends_with("Violation")
            || head.ends_with("Warning")
            || head.ends_with("Interrupt"))
}

fn is_jvm_or_node_frame(raw: &str, trimmed: &str) -> bool {
    (raw.starts_with([' ', '\t']) && trimmed.starts_with("at "))
        || trimmed.starts_with("Caused by:")
        || (raw.starts_with([' ', '\t'])
            && trimmed.starts_with("... ")
            && trimmed.ends_with(" more"))
}

fn is_jvm_or_node_continuation(raw: &str, trimmed: &str) -> bool {
    is_jvm_or_node_frame(raw, trimmed)
}

fn starts_with_timestamp(trimmed: &str) -> bool {
    let b = trimmed.as_bytes();
    iso_timestamp_len(b, 0).is_some()
        || syslog_timestamp_len(b, 0).is_some()
        || clf_timestamp_len(b, 0).is_some()
}

/// Marks lines within [`FAILURE_CONTEXT_LINES`] of a failure line, keeping any
/// folded multi-line stack trace containing a failure completely intact.
fn failure_window(lines: &[PreparedLine], entry_groups: &[(usize, usize)]) -> Vec<bool> {
    let mut keep = vec![false; lines.len()];
    let mut failed = vec![false; lines.len()];
    for (i, line) in lines.iter().enumerate() {
        failed[i] = line.is_failure;
    }
    // Propagate failure across any folded multi-line stack trace group.
    for &(start_1, end_1) in entry_groups {
        let start = start_1.saturating_sub(1);
        let end = end_1.min(lines.len());
        if failed.get(start..end).is_some_and(|s| s.iter().any(|&f| f)) {
            for flag in failed.iter_mut().take(end).skip(start) {
                *flag = true;
            }
        }
    }
    for (i, &is_fail) in failed.iter().enumerate() {
        if is_fail {
            let from = i.saturating_sub(FAILURE_CONTEXT_LINES);
            let to = i.saturating_add(FAILURE_CONTEXT_LINES).min(lines.len() - 1);
            for flag in keep.iter_mut().take(to + 1).skip(from) {
                *flag = true;
            }
        }
    }
    keep
}

// ---------------------------------------------------------------------------
// Step 1: ANSI escapes and control characters (with byte-offset mapping)
// ---------------------------------------------------------------------------

/// Removes ANSI escape sequences, orphan SGR codes (when `orphan_sgr`) and
/// control characters (keeping `\t`; a lone `\r` becomes a space) while
/// recording the exact original UTF-8 byte offset of every kept byte.
fn clean_mapped(
    line: &str,
    raw_base: usize,
    ansi_stripped: &mut bool,
    orphan_sgr: bool,
) -> MappedText {
    let mut out = MappedText {
        text: String::with_capacity(line.len()),
        offsets: Vec::with_capacity(line.len()),
    };
    let mut pos = 0usize;
    while let Some(c) = line.get(pos..).and_then(|s| s.chars().next()) {
        let next_pos = pos + c.len_utf8();
        let after = line.get(next_pos..).unwrap_or_default();
        match c {
            '\u{1b}' => {
                *ansi_stripped = true;
                let skipped = skip_escape_len(after);
                pos = next_pos + skipped;
            }
            '\u{9b}' => {
                *ansi_stripped = true;
                let skipped = skip_csi_len(after);
                pos = next_pos + skipped;
            }
            '[' if orphan_sgr && orphan_sgr_len(after).is_some() => {
                *ansi_stripped = true;
                let skipped = orphan_sgr_len(after).unwrap_or(0);
                pos = next_pos + skipped;
            }
            '\r' => {
                out.push_char(' ', None);
                pos = next_pos;
            }
            '\t' => {
                out.push_char('\t', Some(raw_base + pos));
                pos = next_pos;
            }
            c if c.is_control() => {
                pos = next_pos;
            }
            c => {
                out.push_char(c, Some(raw_base + pos));
                pos = next_pos;
            }
        }
    }
    out
}

/// Runs a second clean pass (for orphan SGR codes) over an already-mapped
/// `MappedText`, preserving existing raw offsets.
fn clean_mapped_existing(
    src: &MappedText,
    ansi_stripped: &mut bool,
    orphan_sgr: bool,
) -> MappedText {
    let mut out = MappedText {
        text: String::with_capacity(src.text.len()),
        offsets: Vec::with_capacity(src.text.len()),
    };
    let line = &src.text;
    let mut pos = 0usize;
    while let Some(c) = line.get(pos..).and_then(|s| s.chars().next()) {
        let next_pos = pos + c.len_utf8();
        let after = line.get(next_pos..).unwrap_or_default();
        match c {
            '\u{1b}' => {
                *ansi_stripped = true;
                pos = next_pos + skip_escape_len(after);
            }
            '\u{9b}' => {
                *ansi_stripped = true;
                pos = next_pos + skip_csi_len(after);
            }
            '[' if orphan_sgr && orphan_sgr_len(after).is_some() => {
                *ansi_stripped = true;
                pos = next_pos + orphan_sgr_len(after).unwrap_or(0);
            }
            '\r' => {
                out.push_char(' ', None);
                pos = next_pos;
            }
            '\t' => {
                out.push_slice(src, pos, next_pos);
                pos = next_pos;
            }
            c if c.is_control() => {
                pos = next_pos;
            }
            _ => {
                out.push_slice(src, pos, next_pos);
                pos = next_pos;
            }
        }
    }
    out
}

/// Byte length of the escape sequence body after `ESC`.
fn skip_escape_len(rest: &str) -> usize {
    let bytes = rest.as_bytes();
    match bytes.first() {
        Some(b'[') => 1 + skip_csi_len(tail(rest, 1)),
        Some(b']' | b'P' | b'X' | b'^' | b'_') => 1 + skip_control_string_len(tail(rest, 1)),
        Some(0x20..=0x2f) => {
            let n = bytes
                .iter()
                .take_while(|b| (0x20..=0x2f).contains(*b))
                .count();
            let fin = usize::from(bytes.get(n).is_some_and(|b| (0x30..=0x7e).contains(b)));
            n + fin
        }
        Some(0x30..=0x7e) => 1,
        _ => 0,
    }
}

/// Byte length of CSI parameters, intermediates, and final byte.
fn skip_csi_len(rest: &str) -> usize {
    let bytes = rest.as_bytes();
    let params = bytes
        .iter()
        .take_while(|b| (0x30..=0x3f).contains(*b))
        .count();
    let inter = bytes
        .iter()
        .skip(params)
        .take_while(|b| (0x20..=0x2f).contains(*b))
        .count();
    let n = params + inter;
    let fin = usize::from(bytes.get(n).is_some_and(|b| (0x40..=0x7e).contains(b)));
    n + fin
}

/// Byte length of an OSC/DCS/SOS/PM/APC string up to and including its
/// terminator (`BEL`, `ESC \` or `U+009C`).
fn skip_control_string_len(rest: &str) -> usize {
    for (i, c) in rest.char_indices() {
        match c {
            '\u{7}' | '\u{9c}' => return i + c.len_utf8(),
            '\u{1b}' => {
                let st = usize::from(rest.as_bytes().get(i + 1) == Some(&b'\\'));
                return i + 1 + st;
            }
            _ => {}
        }
    }
    rest.len()
}

/// Length of `[0-9;]{1,16}m` at the start of `rest` (after a `[`).
fn orphan_sgr_len(rest: &str) -> Option<usize> {
    let bytes = rest.as_bytes();
    let n = bytes
        .iter()
        .take(17)
        .take_while(|b| b.is_ascii_digit() || **b == b';')
        .count();
    (n > 0 && n <= 16 && bytes.get(n) == Some(&b'm')).then_some(n + 1)
}

/// `s[n..]`, or `""` if `n` is out of range or not a `char` boundary.
fn tail(s: &str, n: usize) -> &str {
    s.get(n..).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Step 2: log framing (syslog RFC 3164/5424, journald, logcat, nginx, CI/CD)
// ---------------------------------------------------------------------------

/// A framing prefix at the start of a cleaned line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Frame {
    /// Length in bytes of the prefix; 0 if none.
    len: usize,
    /// Severity letter (`E`, `F`, `W`, `I`, `D`, `V`, `A`), if recognized.
    severity: Option<u8>,
    /// Format implied by the framing prefix.
    format: Option<LogFormat>,
}

/// Recognizes syslog (RFC 3164 / RFC 5424), systemd/journald, Android logcat,
/// Nginx error log, GitHub Actions workflow commands, or AWS CodeBuild framing.
fn parse_frame(line: &str) -> Frame {
    let b = line.as_bytes();
    logcat_frame(b)
        .or_else(|| rfc5424_syslog_frame(b))
        .or_else(|| syslog_frame(b))
        .or_else(|| journald_iso_frame(b))
        .or_else(|| nginx_error_frame(b))
        .or_else(|| github_actions_frame(line))
        .or_else(|| codebuild_frame(b))
        .unwrap_or_default()
}

/// Spaces at `b[i..]`, at least one.
fn spaces(b: &[u8], i: usize) -> Option<usize> {
    let n = run_len(b, i, |x| x == b' ');
    (n > 0).then_some(n)
}

/// ASCII digits at `b[i..]`, at least one.
fn number(b: &[u8], i: usize) -> Option<usize> {
    let n = run_len(b, i, |x| x.is_ascii_digit());
    (n > 0).then_some(n)
}

/// Logcat `threadtime` or `time` prefix.
fn logcat_frame(b: &[u8]) -> Option<Frame> {
    if !(digits(b, 0, 2) && b.get(2) == Some(&b'-') && digits(b, 3, 2) && b.get(5) == Some(&b' ')) {
        return None;
    }
    let mut i = 6 + time_len(b, 6, true)?;
    i += spaces(b, i)?;
    let is_level = |x: &u8| matches!(x, b'V' | b'D' | b'I' | b'W' | b'E' | b'F' | b'A');

    // `time` format: `L/Tag( pid):`.
    if b.get(i).is_some_and(is_level) && b.get(i + 1) == Some(&b'/') {
        let severity = b.get(i).copied();
        let tag_start = i + 2;
        let tag = run_len(b, tag_start, |x| x != b'(' && x != b':' && x != b'\n');
        let open = tag_start + tag;
        if tag == 0 || tag > 128 || b.get(open) != Some(&b'(') {
            return None;
        }
        let mut j = open + 1;
        j += run_len(b, j, |x| x == b' ');
        j += number(b, j)?;
        return (b.get(j..j + 2) == Some(b"):".as_slice())).then_some(Frame {
            len: j + 2,
            severity,
            format: Some(LogFormat::Logcat),
        });
    }

    // `threadtime` format: `pid tid L Tag:`.
    i += number(b, i)?;
    i += spaces(b, i)?;
    i += number(b, i)?;
    i += spaces(b, i)?;
    let severity = b.get(i).copied().filter(is_level)?;
    if b.get(i + 1) != Some(&b' ') {
        return None;
    }
    let tag_start = i + 2;
    let tag = run_len(b, tag_start, |x| x != b':');
    let colon = tag_start + tag;
    let tag_text = b.get(tag_start..colon)?;
    if tag_text.iter().all(u8::is_ascii_whitespace) || tag > 128 || b.get(colon) != Some(&b':') {
        return None;
    }
    Some(Frame {
        len: colon + 1,
        severity: Some(severity),
        format: Some(LogFormat::Logcat),
    })
}

/// RFC 5424 syslog: `<PRI>VERSION TIMESTAMP HOST APP PROCID MSGID SD MSG`.
fn rfc5424_syslog_frame(b: &[u8]) -> Option<Frame> {
    if b.first() != Some(&b'<') {
        return None;
    }
    let pri_len = number(b, 1)?;
    if pri_len > 3 || b.get(1 + pri_len) != Some(&b'>') {
        return None;
    }
    let pri: u16 = std::str::from_utf8(b.get(1..1 + pri_len)?)
        .ok()?
        .parse()
        .ok()?;
    if pri > 191 {
        return None;
    }
    let mut i = 1 + pri_len + 1;
    // Version (single digit `1`).
    if b.get(i) != Some(&b'1') {
        return None;
    }
    i += 1;
    i += spaces(b, i)?;
    // Timestamp (ISO-8601 or `-`).
    if b.get(i) == Some(&b'-') {
        i += 1;
    } else {
        i += iso_timestamp_len(b, i)?;
    }
    // Hostname, app-name, procid, msgid (4 space-separated tokens).
    for _ in 0..4 {
        i += spaces(b, i)?;
        let tok = run_len(b, i, |x| !x.is_ascii_whitespace());
        if tok == 0 {
            return None;
        }
        i += tok;
    }
    // Structured data: `-` or `[...][...]`.
    i += spaces(b, i)?;
    if b.get(i) == Some(&b'-') {
        i += 1;
    } else if b.get(i) == Some(&b'[') {
        while b.get(i) == Some(&b'[') {
            let mut j = i + 1;
            let mut escaped = false;
            while let Some(&ch) = b.get(j) {
                if escaped {
                    escaped = false;
                } else if ch == b'\\' {
                    escaped = true;
                } else if ch == b']' {
                    j += 1;
                    break;
                }
                j += 1;
            }
            if j == i + 1 || b.get(j - 1) != Some(&b']') {
                return None;
            }
            i = j;
        }
    } else {
        return None;
    }
    let sev = pri % 8;
    let severity = match sev {
        0..=2 => Some(b'F'),
        3 => Some(b'E'),
        4 => Some(b'W'),
        _ => Some(b'I'),
    };
    Some(Frame {
        len: i,
        severity,
        format: Some(LogFormat::Syslog),
    })
}

/// RFC 3164 syslog prefix: `Mon DD hh:mm:ss [host ]proc[(sub)][[pid]]:`.
fn syslog_frame(b: &[u8]) -> Option<Frame> {
    let mut i = syslog_timestamp_len(b, 0)?;
    i += spaces(b, i)?;
    let with_host = {
        let host = run_len(b, i, |x| !x.is_ascii_whitespace());
        spaces(b, i + host).and_then(|n| syslog_process(b, i + host + n))
    };
    let len = with_host.or_else(|| syslog_process(b, i))?;
    Some(Frame {
        len,
        severity: None,
        format: Some(LogFormat::Syslog),
    })
}

/// systemd/journald `short-iso` prefix: `YYYY-MM-DDThh:mm:ss[Z|+hh:mm] host unit[pid]:`.
fn journald_iso_frame(b: &[u8]) -> Option<Frame> {
    let mut i = iso_timestamp_len(b, 0)?;
    i += spaces(b, i)?;
    let host = run_len(b, i, |x| !x.is_ascii_whitespace());
    if host == 0 {
        return None;
    }
    let host_bytes = b.get(i..i + host)?;
    // Avoid matching `2026-12-24T20:35:10Z ERROR worker: ...` where `ERROR` is
    // a log level rather than a hostname.
    if matches!(
        host_bytes,
        b"ERROR"
            | b"WARN"
            | b"WARNING"
            | b"INFO"
            | b"DEBUG"
            | b"TRACE"
            | b"FATAL"
            | b"stderr"
            | b"stdout"
    ) {
        return None;
    }
    let sp = spaces(b, i + host)?;
    let len = syslog_process(b, i + host + sp)?;
    Some(Frame {
        len,
        severity: None,
        format: Some(LogFormat::Syslog),
    })
}

/// `proc[(sub)][[pid]]:` at `b[i..]`, followed by a space or the end of the
/// line; returns the offset just past the `:`.
fn syslog_process(b: &[u8], i: usize) -> Option<usize> {
    let is_proc = |x: u8| x.is_ascii_alphanumeric() || matches!(x, b'_' | b'-' | b'.' | b'/');
    let proc_len = run_len(b, i, is_proc);
    if proc_len == 0 || !b.get(i).is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }
    let mut j = i + proc_len;
    if b.get(j) == Some(&b'(') {
        let sub = run_len(b, j + 1, |x| x != b')' && !x.is_ascii_whitespace());
        if b.get(j + 1 + sub) != Some(&b')') {
            return None;
        }
        j += sub + 2;
    }
    if b.get(j) == Some(&b'[') {
        let pid = number(b, j + 1)?;
        if b.get(j + 1 + pid) != Some(&b']') {
            return None;
        }
        j += pid + 2;
    }
    (b.get(j) == Some(&b':') && b.get(j + 1).is_none_or(|&x| x == b' ' || x == b'\t'))
        .then_some(j + 1)
}

/// Nginx error log framing: `YYYY/MM/DD hh:mm:ss [error|warn|crit|alert|emerg|notice|info] pid#tid: [*cid ]`.
fn nginx_error_frame(b: &[u8]) -> Option<Frame> {
    let mut i = iso_timestamp_len(b, 0)?;
    i += spaces(b, i)?;
    if b.get(i) != Some(&b'[') {
        return None;
    }
    let lvl_start = i + 1;
    let lvl_len = run_len(b, lvl_start, |x| x.is_ascii_alphabetic());
    if b.get(lvl_start + lvl_len) != Some(&b']') {
        return None;
    }
    let lvl = b.get(lvl_start..lvl_start + lvl_len)?;
    let severity = match lvl {
        b"emerg" | b"alert" | b"crit" => Some(b'F'),
        b"error" => Some(b'E'),
        b"warn" => Some(b'W'),
        b"notice" | b"info" | b"debug" => Some(b'I'),
        _ => return None,
    };
    i = lvl_start + lvl_len + 1;
    i += spaces(b, i)?;
    // `pid#tid:`
    i += number(b, i)?;
    if b.get(i) != Some(&b'#') {
        return None;
    }
    i += 1;
    i += number(b, i)?;
    if b.get(i) != Some(&b':') {
        return None;
    }
    i += 1;
    // Optional ` *<connection_id>`.
    if let Some(sp) = spaces(b, i)
        && b.get(i + sp) == Some(&b'*')
        && let Some(cid) = number(b, i + sp + 1)
    {
        i += sp + 1 + cid;
    }
    Some(Frame {
        len: i,
        severity,
        format: Some(LogFormat::WebProxy),
    })
}

/// GitHub Actions workflow command framing:
/// `[<ISO-timestamp> ]::(error|warning|notice|debug|group|endgroup)[ <params>]::`
fn github_actions_frame(line: &str) -> Option<Frame> {
    let b = line.as_bytes();
    let mut i = 0usize;
    if let Some(ts) = iso_timestamp_len(b, 0) {
        i = ts + spaces(b, ts)?;
    }
    let rest = line.get(i..)?;
    if let Some(after_cmd) = rest.strip_prefix("::") {
        let cmd_end = after_cmd.find([' ', ':']).unwrap_or(after_cmd.len());
        let cmd = after_cmd.get(..cmd_end)?;
        let severity = match cmd {
            "error" => Some(b'E'),
            "warning" => Some(b'W'),
            "notice" | "debug" | "group" | "endgroup" => Some(b'I'),
            _ => return None,
        };
        let close = after_cmd.get(cmd_end..)?.find("::")?;
        let total = i + 2 + cmd_end + close + 2;
        return Some(Frame {
            len: total,
            severity,
            format: Some(LogFormat::CiCd),
        });
    }
    None
}

/// AWS CodeBuild framing: `[Container] YYYY/MM/DD hh:mm:ss `.
fn codebuild_frame(b: &[u8]) -> Option<Frame> {
    if !b.starts_with(b"[Container] ") {
        return None;
    }
    let ts = iso_timestamp_len(b, 12)?;
    let len = 12 + ts;
    Some(Frame {
        len,
        severity: None,
        format: Some(LogFormat::CiCd),
    })
}

// ---------------------------------------------------------------------------
// Step 3: Structured unwrapping (NDJSON & logfmt)
// ---------------------------------------------------------------------------

/// If `line` is a JSON object, optionally after a plain prefix, returns the
/// prefix followed by the payload values joined with spaces.
fn unwrap_json(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if !trimmed.ends_with('}') {
        return None;
    }
    let open = trimmed.find('{')?;
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed.get(open..)?) else {
        return None;
    };
    let mut values: Vec<String> = Vec::new();
    collect_object(&map, 0, false, &mut values);

    let mut seen = BTreeSet::new();
    let mut out = trimmed
        .get(..open)
        .unwrap_or_default()
        .trim_end()
        .to_owned();
    for value in values {
        if seen.insert(value.clone()) {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&value);
        }
    }
    Some(out)
}

/// Collects payload values of `map` in [`JSON_PAYLOAD_KEYS`] order (then
/// [`NESTED_PAYLOAD_KEYS`] when `nested`), ties broken by the exact key, so
/// the result never depends on the map's iteration order.
fn collect_object(map: &Map<String, Value>, depth: usize, nested: bool, out: &mut Vec<String>) {
    let mut matched: Vec<(usize, &str, &Value)> = map
        .iter()
        .filter_map(|(key, value)| {
            let lower = key.to_ascii_lowercase();
            let rank = JSON_PAYLOAD_KEYS
                .iter()
                .position(|k| *k == lower)
                .or_else(|| {
                    nested
                        .then(|| NESTED_PAYLOAD_KEYS.iter().position(|k| *k == lower))
                        .flatten()
                        .map(|p| JSON_PAYLOAD_KEYS.len() + p)
                })?;
            Some((rank, key.as_str(), value))
        })
        .collect();
    matched.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    for (_, key, value) in matched {
        collect_value(key, value, depth, out);
    }
}

/// Collects strings (and contextual numeric status/exit codes) in `value`,
/// descending into arrays and objects up to [`MAX_JSON_DEPTH`].
fn collect_value(key: &str, value: &Value, depth: usize, out: &mut Vec<String>) {
    match value {
        Value::String(s) if !s.trim().is_empty() => out.push(s.clone()),
        Value::Number(n) => {
            let lower = key.to_ascii_lowercase();
            if let Some(code) = n.as_u64() {
                if matches!(lower.as_str(), "status" | "status_code") && (400..=599).contains(&code)
                {
                    out.push(format!("status={code}"));
                } else if matches!(lower.as_str(), "exit_code" | "exitcode")
                    && (1..=65535).contains(&code)
                {
                    out.push(format!("exitCode={code}"));
                }
            }
        }
        Value::Array(items) if depth < MAX_JSON_DEPTH => {
            for item in items {
                collect_value(key, item, depth + 1, out);
            }
        }
        Value::Object(map) if depth < MAX_JSON_DEPTH => collect_object(map, depth + 1, true, out),
        _ => {}
    }
}

/// Parses a pure logfmt line (`ts=... level=error component=auth err="..."`),
/// keeping high-signal payload values and skipping pure transport metadata.
fn unwrap_logfmt(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() || !trimmed.contains('=') || trimmed.starts_with('{') {
        return None;
    }

    let pairs = parse_logfmt_pairs(trimmed)?;
    if pairs.len() < 2 {
        return None;
    }

    // Require at least one recognized logfmt key so arbitrary prose with `a=1 b=2`
    // is not misclassified as logfmt.
    let has_known_key = pairs.iter().any(|(k, _)| {
        let l = k.to_ascii_lowercase();
        matches!(
            l.as_str(),
            "ts" | "time"
                | "timestamp"
                | "level"
                | "lvl"
                | "severity"
                | "msg"
                | "message"
                | "err"
                | "error"
                | "component"
                | "caller"
                | "logger"
                | "service"
                | "trace_id"
                | "span_id"
                | "request_id"
                | "reason"
                | "advisory"
        )
    });
    if !has_known_key {
        return None;
    }

    let mut matched: Vec<(usize, String)> = Vec::new();
    for (key, value) in pairs {
        let lower = key.to_ascii_lowercase();
        let Some(rank) = JSON_PAYLOAD_KEYS.iter().position(|k| *k == lower) else {
            continue;
        };
        if value.trim().is_empty() {
            continue;
        }
        // Preserve contextual `key=value` for numeric HTTP status / exit codes.
        let formatted = if matches!(lower.as_str(), "status" | "status_code")
            && value.bytes().all(|b| b.is_ascii_digit())
        {
            if value.parse::<u16>().is_ok_and(|c| (400..=599).contains(&c)) {
                format!("status={value}")
            } else {
                continue;
            }
        } else if matches!(lower.as_str(), "exit_code" | "exitcode")
            && value.bytes().all(|b| b.is_ascii_digit())
        {
            if value.parse::<u32>().is_ok_and(|c| (1..=65535).contains(&c)) {
                format!("{key}={value}")
            } else {
                continue;
            }
        } else {
            value
        };
        matched.push((rank, formatted));
    }
    matched.sort_by_key(|a| a.0);

    let mut out = String::new();
    for (_, val) in matched {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&val);
    }
    Some(out)
}

/// Parses a string consisting entirely of whitespace-separated `key=value`
/// logfmt tokens. Returns `None` if any non-`key=value` token is encountered.
fn parse_logfmt_pairs(s: &str) -> Option<Vec<(&str, String)>> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut pairs = Vec::new();

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-' | b'.' | b'@'))
        {
            i += 1;
        }
        if i == key_start || bytes.get(i) != Some(&b'=') {
            return None;
        }
        let key = s.get(key_start..i)?;
        i += 1; // skip '='

        let val = if bytes.get(i) == Some(&b'"') {
            i += 1; // skip opening '"'
            let mut unescaped = String::new();
            let mut closed = false;
            while i < bytes.len() {
                let ch = s.get(i..)?.chars().next()?;
                i += ch.len_utf8();
                if ch == '"' {
                    closed = true;
                    break;
                }
                if ch == '\\' && i < bytes.len() {
                    let esc = s.get(i..)?.chars().next()?;
                    i += esc.len_utf8();
                    match esc {
                        'n' => unescaped.push('\n'),
                        't' => unescaped.push('\t'),
                        'r' => unescaped.push(' '),
                        other => unescaped.push(other),
                    }
                } else {
                    unescaped.push(ch);
                }
            }
            if !closed {
                return None;
            }
            unescaped
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            s.get(val_start..i)?.to_owned()
        };

        pairs.push((key, val));
    }

    Some(pairs)
}

// ---------------------------------------------------------------------------
// Step 4: high-cardinality noise (offset-preserving)
// ---------------------------------------------------------------------------

/// ASCII alphanumeric or `_`.
const fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Replaces each noise match (see [`noise_len`]) with one space, preserving
/// exact raw byte offsets on every untouched slice.
fn strip_noise_mapped(src: &MappedText) -> MappedText {
    let line = &src.text;
    let bytes = line.as_bytes();
    let mut out = MappedText {
        text: String::with_capacity(line.len()),
        offsets: Vec::with_capacity(line.len()),
    };
    let mut copied = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let at_boundary = i == 0 || bytes.get(i - 1).is_some_and(|&b| !is_word_byte(b));
        match at_boundary.then(|| noise_len(bytes, i)).flatten() {
            Some(len) => {
                out.push_slice(src, copied, i);
                out.push_char(' ', None);
                i += len;
                copied = i;
            }
            None => i += 1,
        }
    }
    out.push_slice(src, copied, bytes.len());
    out
}

/// Length of the noise token starting at `bytes[i]`, if any.
fn noise_len(b: &[u8], i: usize) -> Option<usize> {
    let first = *b.get(i)?;
    if first.is_ascii_digit() {
        iso_timestamp_len(b, i)
            .or_else(|| clf_timestamp_len(b, i))
            .or_else(|| bare_time_len(b, i))
            .or_else(|| uuid_len(b, i))
            .or_else(|| ray_id_len(b, i))
            .or_else(|| hex_len(b, i))
    } else if first.is_ascii_alphabetic() {
        url_len(b, i)
            .or_else(|| syslog_timestamp_len(b, i))
            .or_else(|| uuid_len(b, i))
            .or_else(|| ray_id_len(b, i))
            .or_else(|| hex_len(b, i))
    } else {
        None
    }
}

/// `n` ASCII digits at `b[i..]`.
fn digits(b: &[u8], i: usize, n: usize) -> bool {
    b.get(i..i + n)
        .is_some_and(|s| s.iter().all(u8::is_ascii_digit))
}

/// Number of bytes at `b[i..]` satisfying `pred`.
fn run_len(b: &[u8], i: usize, pred: impl Fn(u8) -> bool) -> usize {
    b.get(i..)
        .map_or(0, |s| s.iter().take_while(|&&x| pred(x)).count())
}

/// Whether `b[i]` is absent or not a word byte.
fn ends_word(b: &[u8], i: usize) -> bool {
    b.get(i).is_none_or(|&x| !is_word_byte(x))
}

/// `http://`, `https://`, `ws://` or `wss://` (any case) followed by at
/// least one non-space, non-quote character.
fn url_len(b: &[u8], i: usize) -> Option<usize> {
    let rest = b.get(i..)?;
    let scheme = ["https://", "http://", "wss://", "ws://"]
        .into_iter()
        .find(|s| {
            rest.get(..s.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(s.as_bytes()))
        })?
        .len();
    let body = run_len(b, i + scheme, |x| {
        !x.is_ascii_whitespace() && !matches!(x, b'"' | b'\'' | b'<' | b'>' | b'`')
    });
    (body > 0).then_some(scheme + body)
}

/// `hh:mm[:ss[.frac]]` at `b[i..]`, with seconds required when `need_seconds`.
fn time_len(b: &[u8], i: usize, need_seconds: bool) -> Option<usize> {
    if !(digits(b, i, 2) && b.get(i + 2) == Some(&b':') && digits(b, i + 3, 2)) {
        return None;
    }
    let mut n = 5;
    if b.get(i + n) == Some(&b':') && digits(b, i + n + 1, 2) {
        n += 3;
        if matches!(b.get(i + n), Some(b'.' | b',')) {
            let frac = run_len(b, i + n + 1, |x| x.is_ascii_digit());
            if frac > 0 {
                n += 1 + frac;
            }
        }
    } else if need_seconds {
        return None;
    }
    Some(n)
}

/// `Z`, or `+hh[:]mm` / `-hh[:]mm` / `+hh`, at `b[i..]`.
fn zone_len(b: &[u8], i: usize) -> usize {
    match b.get(i) {
        Some(b'Z') => 1,
        Some(b'+' | b'-') if digits(b, i + 1, 2) => {
            if b.get(i + 3) == Some(&b':') && digits(b, i + 4, 2) {
                6
            } else if digits(b, i + 3, 2) {
                5
            } else {
                3
            }
        }
        _ => 0,
    }
}

/// `YYYY-MM-DD` or `YYYY/MM/DD`, optionally followed by `T` or a space and
/// a time with an optional zone.
fn iso_timestamp_len(b: &[u8], i: usize) -> Option<usize> {
    let sep = *b.get(i + 4)?;
    if !(digits(b, i, 4)
        && matches!(sep, b'-' | b'/')
        && digits(b, i + 5, 2)
        && b.get(i + 7) == Some(&sep)
        && digits(b, i + 8, 2))
    {
        return None;
    }
    let date = 10;
    if matches!(b.get(i + date), Some(b'T' | b' '))
        && let Some(time) = time_len(b, i + date + 1, false)
    {
        let end = date + 1 + time;
        return Some(end + zone_len(b, i + end));
    }
    Some(date)
}

/// Three-letter English month abbreviation at `b[i..]`.
fn month_at(b: &[u8], i: usize) -> bool {
    const MONTHS: [&[u8; 3]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    b.get(i..i + 3)
        .is_some_and(|m| MONTHS.iter().any(|month| m == month.as_slice()))
}

/// Common Log Format: `DD/Mon/YYYY:hh:mm:ss`, optionally ` +hhmm`.
fn clf_timestamp_len(b: &[u8], i: usize) -> Option<usize> {
    if !(digits(b, i, 2)
        && b.get(i + 2) == Some(&b'/')
        && month_at(b, i + 3)
        && b.get(i + 6) == Some(&b'/')
        && digits(b, i + 7, 4)
        && b.get(i + 11) == Some(&b':'))
    {
        return None;
    }
    let end = 12 + time_len(b, i + 12, true)?;
    let zone = if b.get(i + end) == Some(&b' ') {
        match zone_len(b, i + end + 1) {
            0 => 0,
            z => 1 + z,
        }
    } else {
        0
    };
    Some(end + zone)
}

/// Syslog: `Mon DD hh:mm:ss` (one or two spaces before the day).
fn syslog_timestamp_len(b: &[u8], i: usize) -> Option<usize> {
    if !month_at(b, i) {
        return None;
    }
    let spaces = run_len(b, i + 3, |x| x == b' ');
    if !(1..=2).contains(&spaces) {
        return None;
    }
    let day_at = i + 3 + spaces;
    let day = run_len(b, day_at, |x| x.is_ascii_digit());
    if !(1..=2).contains(&day) || b.get(day_at + day) != Some(&b' ') {
        return None;
    }
    let time = time_len(b, day_at + day + 1, true)?;
    Some(3 + spaces + day + 1 + time)
}

/// Bare `hh:mm:ss[.frac]`, optionally followed by `Z`.
fn bare_time_len(b: &[u8], i: usize) -> Option<usize> {
    let n = time_len(b, i, true)?;
    let z = usize::from(b.get(i + n) == Some(&b'Z') && ends_word(b, i + n + 1));
    Some(n + z)
}

/// `8-4-4-4-12` hex UUID, not followed by a word byte.
fn uuid_len(b: &[u8], i: usize) -> Option<usize> {
    let mut pos = i;
    for (k, len) in [8usize, 4, 4, 4, 12].into_iter().enumerate() {
        if k > 0 {
            if b.get(pos) != Some(&b'-') {
                return None;
            }
            pos += 1;
        }
        if run_len(b, pos, |x| x.is_ascii_hexdigit()) < len {
            return None;
        }
        pos += len;
    }
    (ends_word(b, pos) && b.get(pos) != Some(&b'-')).then_some(pos - i)
}

/// Cloudflare Ray ID: 16 hex digits, `-`, three uppercase letters.
fn ray_id_len(b: &[u8], i: usize) -> Option<usize> {
    let hex = run_len(b, i, |x| x.is_ascii_hexdigit());
    (hex == 16
        && b.get(i + 16) == Some(&b'-')
        && run_len(b, i + 17, |x| x.is_ascii_uppercase()) == 3
        && ends_word(b, i + 20))
    .then_some(20)
}

/// A standalone run of 8+ hex digits with at least one digit and one letter.
fn hex_len(b: &[u8], i: usize) -> Option<usize> {
    let n = run_len(b, i, |x| x.is_ascii_hexdigit());
    let run = b.get(i..i + n)?;
    (n >= 8
        && ends_word(b, i + n)
        && run.iter().any(u8::is_ascii_digit)
        && run.iter().any(u8::is_ascii_alphabetic))
    .then_some(n)
}

// ---------------------------------------------------------------------------
// Step 5: qualified names (offset-preserving)
// ---------------------------------------------------------------------------

/// Reverse-DNS / Java / Android package roots whose dotted chains are split so
/// the terminal class or exception name surfaces cleanly (e.g.
/// `java.lang.NullPointerException` -> `NullPointerException`,
/// `com.acme.PayClient.send` -> `PayClient`).
const REVERSE_DNS_ROOTS: &[&str] = &[
    "android", "com", "io", "jakarta", "java", "javax", "jdk", "kotlin", "net", "org", "scala",
    "sun",
];

/// Replaces dots with spaces in reverse-DNS / Java package chains and
/// lowercase-ending method/file chains (unless called with `()` or matching a
/// `ConfigKey`), preserving exact raw byte offsets on every untouched byte.
///
/// Python/Go module-qualified exception names such as
/// `psycopg2.errors.UniqueViolation` and config keys such as
/// `net.ipv4.tcp_keepalive_time` stay whole!
fn split_qualified_names_mapped(src: &MappedText) -> MappedText {
    let line = &src.text;
    let b = line.as_bytes();
    let is_start = |x: u8| x.is_ascii_alphabetic() || x == b'_';
    let mut dots: Vec<usize> = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        let starts_chain = b.get(i).is_some_and(|&x| is_start(x))
            && (i == 0 || b.get(i - 1).is_some_and(|&x| !is_word_byte(x) && x != b'.'));
        if !starts_chain {
            i += 1;
            continue;
        }
        let mut end = i + run_len(b, i, is_word_byte);
        let first_dot = dots.len();
        while b.get(end) == Some(&b'.') && b.get(end + 1).is_some_and(|&x| is_start(x)) {
            dots.push(end);
            end += 1 + run_len(b, end + 1, is_word_byte);
        }
        let chain = line.get(i..end).unwrap_or_default();
        let keep_whole = dots.len() == first_dot
            || b.get(end..end + 2) == Some(b"()".as_slice())
            || scratee_core::matchers::is_config_key(chain)
            || should_keep_qualified_type(chain);
        if keep_whole {
            dots.truncate(first_dot);
        }
        i = end.max(i + 1);
    }
    if dots.is_empty() {
        return src.clone();
    }
    let mut out = MappedText {
        text: String::with_capacity(line.len()),
        offsets: Vec::with_capacity(line.len()),
    };
    let mut next = dots.iter().peekable();
    let mut pos = 0usize;
    while let Some(c) = line.get(pos..).and_then(|s| s.chars().next()) {
        let next_pos = pos + c.len_utf8();
        if next.peek() == Some(&&pos) {
            next.next();
            out.push_char(' ', None);
        } else {
            out.push_slice(src, pos, next_pos);
        }
        pos = next_pos;
    }
    out
}

/// Returns `true` for non-Java 3+ segment qualified exception/type names such
/// as `psycopg2.errors.UniqueViolation` that should stay whole.
fn should_keep_qualified_type(chain: &str) -> bool {
    let Some(first) = chain.split('.').next() else {
        return false;
    };
    if REVERSE_DNS_ROOTS.binary_search(&first).is_ok() {
        return false;
    }
    let segs: Vec<&str> = chain.split('.').collect();
    segs.len() >= 3
        && segs
            .last()
            .is_some_and(|last| last.as_bytes().first().is_some_and(u8::is_ascii_uppercase))
}

// ---------------------------------------------------------------------------
// Step 6: Markdown constructs that would hide log text (offset-preserving)
// ---------------------------------------------------------------------------

/// Defuses HTML comment openers and reference-definition-shaped lines while
/// keeping exact raw offsets for all remaining bytes.
fn neutralize_markdown_mapped(mut src: MappedText) -> MappedText {
    if src.text.contains("<!--") {
        let mut out = MappedText {
            text: String::with_capacity(src.text.len()),
            offsets: Vec::with_capacity(src.text.len()),
        };
        let mut pos = 0usize;
        while let Some(rel) = src.text.get(pos..).and_then(|r| r.find("<!--")) {
            let at = pos + rel;
            out.push_slice(&src, pos, at);
            out.push_slice(&src, at, at + 2); // "<!"
            out.push_char(' ', None);
            out.push_char(' ', None);
            pos = at + 4;
        }
        out.push_slice(&src, pos, src.text.len());
        src = out;
    }

    let rest = src.text.trim_start_matches(' ');
    let indent = src.text.len() - rest.len();
    if indent <= 3 && looks_like_reference_definition(rest) {
        let mut out = MappedText {
            text: String::with_capacity(src.text.len()),
            offsets: Vec::with_capacity(src.text.len()),
        };
        out.push_slice(&src, 0, indent);
        out.push_char(' ', None);
        out.push_slice(&src, indent + 1, src.text.len());
        return out;
    }
    src
}

/// `[label]:` with a non-empty, non-footnote label.
fn looks_like_reference_definition(rest: &str) -> bool {
    let Some(label) = rest.strip_prefix('[') else {
        return false;
    };
    let Some(close) = label.find(']') else {
        return false;
    };
    !label.starts_with('^')
        && label.get(..close).is_some_and(|l| !l.trim().is_empty())
        && label.get(close + 1..).is_some_and(|r| r.starts_with(':'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn norm(input: &str) -> String {
        normalize_log(input).text
    }

    fn cleaned(input: &str) -> (String, bool) {
        let mut ansi = false;
        let out = clean_mapped(input, 0, &mut ansi, true);
        (out.text, ansi)
    }

    fn strip_noise(input: &str) -> String {
        let src = MappedText {
            text: input.to_owned(),
            offsets: (0..input.len()).map(Some).collect(),
        };
        strip_noise_mapped(&src).text
    }

    fn split_qualified_names(input: &str) -> String {
        let src = MappedText {
            text: input.to_owned(),
            offsets: (0..input.len()).map(Some).collect(),
        };
        split_qualified_names_mapped(&src).text
    }

    fn neutralize_markdown(input: String) -> String {
        let len = input.len();
        let src = MappedText {
            text: input,
            offsets: (0..len).map(Some).collect(),
        };
        neutralize_markdown_mapped(src).text
    }

    // ---- lines -----------------------------------------------------------

    #[test]
    fn line_splitting_and_counts() {
        let log = normalize_log("a\r\nb\n\nc\n");
        assert_eq!(log.text, "a\nb\n\nc");
        assert_eq!(log.total_lines, 4);
        assert_eq!(log.processed_lines, 4);
        assert_eq!(log.source_lines, vec![1, 2, 3, 4]);
        assert_eq!(log.line_starts, vec![0, 2, 4, 5]);
        assert_eq!(log.input_bytes, 8);
        assert_eq!(log.raw_offsets.len(), log.text.len());

        let empty = normalize_log("");
        assert_eq!((empty.total_lines, empty.text.as_str()), (0, ""));
        assert_eq!(empty.source_line(0), None);
        assert_eq!(normalize_log("\n").total_lines, 1);
        assert_eq!(normalize_log("x").total_lines, 1);
    }

    #[test]
    fn source_line_maps_offsets() {
        let log = normalize_log("one\ntwo\nthree");
        assert_eq!(log.source_line(0), Some(1));
        assert_eq!(log.source_line(3), Some(1));
        assert_eq!(log.source_line(4), Some(2));
        assert_eq!(log.source_line(8), Some(3));
        assert_eq!(log.source_line(log.text.len()), Some(3));
        assert_eq!(log.source_line(log.text.len() + 1), None);
    }

    // ---- ANSI and offset mapping -----------------------------------------

    #[test]
    fn ansi_sgr_and_csi_are_removed() {
        assert_eq!(
            cleaned("\u{1b}[31mERR_CONNECTION_RESET\u{1b}[0m"),
            ("ERR_CONNECTION_RESET".to_owned(), true)
        );
        assert_eq!(
            cleaned("\u{1b}[1;38;5;196mfatal\u{1b}[39;49m: \u{1b}[2K\u{1b}[1Gok\u{1b}[?25l"),
            ("fatal: ok".to_owned(), true)
        );
        assert_eq!(cleaned("plain text"), ("plain text".to_owned(), false));
    }

    #[test]
    fn ansi_offset_map_preserves_exact_utf8_raw_spans() {
        let raw =
            "2026-12-24T20:22:09.883Z → \u{1b}[31;1merror[E0382]\u{1b}[0m: `tokio::sync::RwLock`\n";
        let (stripped, map, ansi) = strip_ansi_with_map(raw);
        assert!(ansi);
        assert_eq!(stripped.len(), map.len());
        let e_start = stripped.find("E0382").unwrap_or(0);
        let e_end = e_start + "E0382".len();
        let raw_start = map[e_start];
        let raw_end = map[e_end - 1] + 1;
        assert_eq!(&raw[raw_start..raw_end], "E0382");

        // Full pipeline raw-span mapping matches raw input verbatim.
        let log = normalize_log(raw);
        for needle in ["E0382", "tokio::sync::RwLock"] {
            let s = log.text.find(needle).unwrap_or(usize::MAX);
            let raw_span = log.map_to_raw_span(Span::new(s, s + needle.len()));
            assert_eq!(
                raw_span.and_then(|rs| rs.slice(raw)),
                Some(needle),
                "raw span mismatch for {needle}"
            );
        }
    }

    #[test]
    fn osc_and_other_escapes_are_removed() {
        let link = "\u{1b}]8;;https://ci.example/run/1\u{1b}\\E0382\u{1b}]8;;\u{7} done";
        assert_eq!(cleaned(link).0, "E0382 done");
        assert_eq!(
            cleaned("\u{1b}]0;title\u{7}\u{1b}(Bx\u{1b}=y\u{9b}32mz").0,
            "xyz"
        );
        assert_eq!(cleaned("a\u{1b}]0;never closed").0, "a");
        assert_eq!(cleaned("b\u{1b}").0, "b");
        assert_eq!(cleaned("c\u{1b}[").0, "c");
    }

    #[test]
    fn orphan_sgr_codes_are_removed() {
        assert_eq!(
            cleaned("[31mERR_CONNECTION_RESET[0m [1;33mwarn[m"),
            ("ERR_CONNECTION_RESET warn[m".to_owned(), true)
        );
        assert!(!cleaned("arr[0] [x]m [12345678901234567m").1);
    }

    #[test]
    fn control_characters_are_removed() {
        assert_eq!(cleaned("a\u{0}b\u{8}c\td\re\u{7f}f\u{85}g").0, "abc\td efg");
    }

    // ---- Format auto-detection -------------------------------------------

    #[test]
    fn format_auto_detection_covers_all_log_families() {
        assert_eq!(
            detect_log_format(
                r#"{"timestamp":"2026-12-24T20:14:02Z","level":"ERROR","msg":"ECONNRESET","advisory":"CVE-2024-3094"}"#
            ),
            LogFormat::Ndjson
        );
        assert_eq!(
            detect_log_format(
                r#"ts=2026-12-24T20:14:02Z level=error component=auth err="connection reset" trace_id=abc123"#
            ),
            LogFormat::Logfmt
        );
        assert_eq!(
            detect_log_format("<134>1 2026-12-24T20:14:02Z web-01 app 4821 ID47 - ECONNRESET"),
            LogFormat::Syslog
        );
        assert_eq!(
            detect_log_format("2026-12-24T20:14:02Z web-01 systemd[1]: Failed to start worker"),
            LogFormat::Syslog
        );
        assert_eq!(
            detect_log_format(
                r#"203.0.113.88 - - [24/Dec/2026:20:30:04 +0000] "POST /v1/webhooks HTTP/2.0" 502 552 "-" "Stripe/1.0" 30.001s"#
            ),
            LogFormat::WebProxy
        );
        assert_eq!(
            detect_log_format("2026/12/24 20:30:04 [error] 1042#1042: *98123 upstream timed out"),
            LogFormat::WebProxy
        );
        assert_eq!(
            detect_log_format(
                "2026-12-24T20:22:10.004Z ::error title=Security Audit::RUSTSEC-2024-0384"
            ),
            LogFormat::CiCd
        );
        assert_eq!(
            detect_log_format("[Container] 2026/12/24 20:22:10 Running command cargo test"),
            LogFormat::CiCd
        );
        assert_eq!(
            detect_log_format(
                "2026-12-24T20:18:11.004129Z stderr F Warning  BackOff pod/payment-worker-7f9b8c6d5-x9k2p"
            ),
            LogFormat::Kubernetes
        );
    }

    // ---- Logfmt & JSON field targeting -----------------------------------

    #[test]
    fn logfmt_targets_payload_fields_and_skips_metadata() {
        let line = r#"ts=2026-12-24T20:14:02Z level=error component=auth trace_id=4bf92f3577b34da6a3ce929d0e0e4736 span_id=00f067aa0ba902b7 host=ip-10-0-4-192 pid=4821 jwt=eyJabc.def.ghi user_email=jane@example.com err="ECONNRESET on connection pool" status=503 advisory=CVE-2024-3094"#;
        let log = normalize_log(line);
        assert_eq!(log.detected_format, LogFormat::Logfmt);
        assert!(
            log.text.contains("ECONNRESET on connection pool"),
            "{}",
            log.text
        );
        assert!(log.text.contains("status=503"), "{}", log.text);
        assert!(log.text.contains("CVE-2024-3094"), "{}", log.text);
        for skipped in [
            "trace_id",
            "span_id",
            "ip-10-0-4-192",
            "eyJabc",
            "jane@example.com",
            "component",
        ] {
            assert!(
                !log.text.contains(skipped),
                "{skipped} leaked into {}",
                log.text
            );
        }
    }

    #[test]
    fn json_payload_keys_are_kept_and_schema_keys_dropped() {
        let line = r#"{"trace_id":"abc_def","edge_location":"SJC","level":"error","message":"upstream ERR_CONNECTION_RESET","advisory":"CVE-2024-3094","jwt":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig","user_email":"jane.doe@example.com","stack":"Error: boom\n    at handle_request (/app/a.js:1:2)"}"#;
        let log = normalize_log(line);
        assert_eq!(log.json_lines_detected, 1);
        assert!(log.text.contains("CVE-2024-3094"), "{}", log.text);
        assert!(log.text.contains("ERR_CONNECTION_RESET"), "{}", log.text);
        assert!(!log.text.contains("trace_id") && !log.text.contains("SJC"));
        assert!(!log.text.contains("eyJhbGci") && !log.text.contains("jane.doe"));
    }

    #[test]
    fn rust_tracing_json_fields_are_unwrapped() {
        let line = r#"{"timestamp":"2026-12-24T20:14:02Z","level":"ERROR","target":"auth::db","fields":{"message":"SQLSTATE 23505 on connection pool","err":"ECONNRESET"}}"#;
        let log = normalize_log(line);
        assert_eq!(log.detected_format, LogFormat::Ndjson);
        assert!(log.text.contains("SQLSTATE 23505"), "{}", log.text);
        assert!(log.text.contains("ECONNRESET"), "{}", log.text);
    }

    #[test]
    fn nested_and_array_payloads_are_searched() {
        let line = r#"{"outcome":"exception","exceptions":[{"name":"TypeError","message":"x is undefined","timestamp":1}],"logs":[{"message":["ECONNREFUSED"],"level":"error"}],"error":{"kind":"TimeoutError","code":"ETIMEDOUT","id":"zzz"}}"#;
        assert_eq!(
            norm(line),
            "ETIMEDOUT TimeoutError x is undefined TypeError error ECONNREFUSED"
        );
    }

    #[test]
    fn json_with_plain_prefix_and_key_case() {
        let line =
            "2026-12-13T17:52:01Z stderr {\"Message\":\"SIGKILL received\",\"Level\":\"FATAL\"}";
        assert_eq!(norm(line), "  stderr FATAL SIGKILL received");
    }

    #[test]
    fn json_values_are_cleaned_and_deduplicated() {
        let line = r#"{"msg":"\u001b[31mOOMKilled\u001b[0m","message":"\u001b[31mOOMKilled\u001b[0m","err":"OOMKilled"}"#;
        let log = normalize_log(line);
        assert!(log.ansi_stripped);
        assert_eq!(log.text, "OOMKilled OOMKilled");
    }

    #[test]
    fn non_object_or_invalid_json_stays_plain() {
        for line in [
            "{not json}",
            "[1,2,3]",
            "{\"a\":1",
            "value } tail",
            "\"string\"",
        ] {
            let log = normalize_log(line);
            assert_eq!(log.json_lines_detected, 0, "{line}");
        }
        let log = normalize_log(r#"{"trace_id":"abc","edge_location":"SJC"}"#);
        assert_eq!((log.text.as_str(), log.json_lines_detected), ("", 1));
    }

    #[test]
    fn deeply_nested_json_is_bounded() {
        let mut line = String::new();
        for _ in 0..100 {
            line.push_str("{\"error\":");
        }
        line.push_str("\"deep\"");
        line.push_str(&"}".repeat(100));
        let log = normalize_log(&line);
        assert_eq!(log.json_lines_detected, 1);
        assert_eq!(log.text, "");
    }

    // ---- Multi-line folding ----------------------------------------------

    #[test]
    fn multiline_rust_panic_and_python_traceback_fold_with_parents() {
        let input = "\
2026-12-24T20:35:10Z ERROR worker: thread 'tokio-runtime-worker' panicked at src/wal/segment.rs:142:9:
failed to fsync WAL segment: Os { code: 28, kind: StorageFull, message: \"No space left on device\" }
stack backtrace:
   0: 0x55a9c8f1b240 - std::panicking::begin_panic_handler
   1: 0x55a9c8f204a8 - time_core::wal::Segment::append_batch
   2: 0x55a9c8f4112c - tokio::runtime::task::raw::poll

2026-12-24T20:35:14Z ERROR billing: Unhandled exception during invoice sync
Traceback (most recent call last):
  File \"/app/billing/sync.py\", line 88, in process_batch
    cursor.execute(query, params)
psycopg2.errors.UniqueViolation: duplicate key value violates unique constraint \"invoices_pkey\"
";
        let log = normalize_log(input);
        assert_eq!(log.entry_groups, vec![(1, 6), (8, 12)]);
        assert!(
            log.text.contains("psycopg2.errors.UniqueViolation"),
            "{}",
            log.text
        );
    }

    #[test]
    fn multiline_go_goroutine_folds_completely_under_focus_failures() {
        let mut lines: Vec<String> = (1..=10).map(|i| format!("INFO tick {i}")).collect();
        lines.push("panic: runtime error: index out of range".to_owned());
        lines.push("goroutine 42 [running]:".to_owned());
        for f in 0..8 {
            lines.push(format!("\t/app/server/handler.go:{} +0x1a2", 100 + f));
        }
        for i in 1..=10 {
            lines.push(format!("INFO after {i}"));
        }
        let input = lines.join("\n");
        let focused = normalize_log_with(
            &input,
            &LogOptions {
                focus_failures: true,
                top_k: None,
            },
        );
        assert_eq!(focused.entry_groups, vec![(11, 20)]);
        // Every frame of the 10-line Go panic is kept even though it exceeds 3 lines.
        assert!(
            focused.source_lines.contains(&20),
            "{:?}",
            focused.source_lines
        );
    }

    // ---- noise -----------------------------------------------------------

    #[test]
    fn timestamps_are_stripped() {
        for (input, expected) in [
            ("2026-12-13T17:52:01.123Z ERR_X", "  ERR_X"),
            ("2026-12-13T17:52:01.1234567Z x", "  x"),
            ("2026-12-13 17:52:01 x", "  x"),
            ("2026-12-13T17:52:01+05:30 x", "  x"),
            ("2026/12/13 17:52:01 x", "  x"),
            ("[2026-12-13] x", "[ ] x"),
            ("Dec 13 17:52:01 host x", "  host x"),
            ("Dec  3 07:02:01 host", "  host"),
            ("13/Dec/2026:17:52:01 +0000 x", "  x"),
            ("at 17:52:01.5 x", "at   x"),
            ("t=17:52:01Z", "t= "),
        ] {
            assert_eq!(strip_noise(input), expected, "{input:?}");
        }
        for keep in ["12:34 x", "a2026-12-13", "Decimal 13 x", "v1.2.3"] {
            assert_eq!(strip_noise(keep), keep, "{keep:?}");
        }
    }

    #[test]
    fn urls_uuids_ray_ids_and_hex_are_stripped() {
        for (input, expected) in [
            ("see https://x.dev/a?b=c#d now", "see   now"),
            ("(HTTP://X.DEV/ERR_X)", "( "),
            ("ws://h:1/p 'wss://h'", "  ' '"),
            ("id=123e4567-e89b-12d3-a456-426614174000 ok", "id=  ok"),
            ("ray 8f2c1a9b3d4e5f60-SJC ok", "ray   ok"),
            (
                "commit 3f2a1b9c4d5e6f708192a3b4c5d6e7f809a1b2c3 ok",
                "commit   ok",
            ),
            ("sha256:deadbeef0123 main.3f2a1b9c.js", "sha256:  main. .js"),
        ] {
            assert_eq!(strip_noise(input), expected, "{input:?}");
        }
        for keep in [
            "CVE-2026-12345678",
            "0xC0000005",
            "deadbeefcafe",
            "abc123",
            "a1b2c3d4_handler",
            "12345678",
            "E0382",
            "http://",
        ] {
            assert_eq!(strip_noise(keep), keep, "{keep:?}");
        }
    }

    #[test]
    fn noise_stripping_keeps_utf8_boundaries() {
        let input = "→ 2026-12-13T17:52:01Z — ✖ 3f2a1b9c4d ERR_X café";
        let out = strip_noise(input);
        assert_eq!(out, "→   — ✖   ERR_X café");
    }

    // ---- qualified names -------------------------------------------------

    #[test]
    fn qualified_names_split_java_chains_and_keep_python_and_config_keys() {
        for (input, expected) in [
            (
                "java.lang.NullPointerException: x",
                "java lang NullPointerException: x",
            ),
            (
                "at com.acme.PaymentService.charge(PaymentService.java:42)",
                "at com acme PaymentService charge(PaymentService java:42)",
            ),
            ("call pkg.method() now", "call pkg.method() now"),
            (
                "psycopg2.errors.UniqueViolation: dup",
                "psycopg2.errors.UniqueViolation: dup",
            ),
            (
                "net.ipv4.tcp_keepalive_time=60",
                "net.ipv4.tcp_keepalive_time=60",
            ),
            ("v1.2.3 and 1.5", "v1.2.3 and 1.5"),
            ("end. Next", "end. Next"),
            ("é.foo.bar", "é.foo.bar"),
        ] {
            assert_eq!(split_qualified_names(input), expected, "{input:?}");
        }
    }

    // ---- Markdown --------------------------------------------------------

    #[test]
    fn markdown_hiding_constructs_are_neutralized() {
        assert_eq!(
            neutralize_markdown("[ERROR]: ECONNREFUSED".to_owned()),
            " ERROR]: ECONNREFUSED"
        );
        assert_eq!(neutralize_markdown("  [x]: y".to_owned()), "   x]: y");
        assert_eq!(
            neutralize_markdown("<!-- E0382 never closed".to_owned()),
            "<!   E0382 never closed"
        );
        for keep in ["[^1]: note", "[]: x", "[build] ok", "    [x]: y"] {
            assert_eq!(neutralize_markdown(keep.to_owned()), keep);
        }
    }

    // ---- failure window & framing ----------------------------------------

    #[test]
    fn focus_failures_keeps_context_window() {
        let mut lines: Vec<String> = (1..=20).map(|i| format!("INFO step {i}")).collect();
        lines[9] = "ERROR ECONNREFUSED".to_owned();
        let input = lines.join("\n");
        let log = normalize_log_with(
            &input,
            &LogOptions {
                focus_failures: true,
                top_k: None,
            },
        );
        assert_eq!(log.total_lines, 20);
        assert_eq!(log.processed_lines, 7);
        assert_eq!(log.source_lines, (7..=13).collect::<Vec<_>>());
        assert!(log.text.starts_with("INFO step 7\n"));
        assert!(log.text.ends_with("INFO step 13"));
    }

    #[test]
    fn focus_failures_at_edges_and_without_failures() {
        let focus = LogOptions {
            focus_failures: true,
            top_k: None,
        };
        let log = normalize_log_with("panic: boom\na\nb\nc\nd\ne\nexit code 1", &focus);
        assert_eq!(log.source_lines, vec![1, 2, 3, 4, 5, 6, 7]);
        let log = normalize_log_with("Fatal\n1\n2\n3\n4\n5\n6\n7\n8", &focus);
        assert_eq!(log.source_lines, vec![1, 2, 3, 4]);
        let log = normalize_log_with("all good\nstill good", &focus);
        assert_eq!((log.processed_lines, log.text.as_str()), (0, ""));
        let log = normalize_log_with("", &focus);
        assert_eq!(log.processed_lines, 0);
    }

    #[test]
    fn failure_markers_ignore_stripped_urls() {
        let focus = LogOptions {
            focus_failures: true,
            top_k: None,
        };
        let log = normalize_log_with("GET https://x.dev/errors/fatal 200", &focus);
        assert_eq!(log.processed_lines, 0);
    }

    fn frame(line: &str) -> (usize, Option<char>) {
        let f = parse_frame(line);
        (f.len, f.severity.map(char::from))
    }

    #[test]
    fn syslog_rfc3164_rfc5424_and_journald_framing_are_stripped() {
        let ssh = "Dec 24 06:55:46 LabSZ sshd[24200]: Invalid user webmaster";
        assert_eq!(
            frame(ssh),
            ("Dec 24 06:55:46 LabSZ sshd[24200]:".len(), None)
        );
        assert_eq!(norm(ssh), " Invalid user webmaster");
        let pam = "Jan 04 15:16:01 combo sshd(pam_unix)[19939]: check pass; user unknown";
        assert_eq!(norm(pam), " check pass; user unknown");
        assert_eq!(
            norm("Jun  9 06:06:20 combo kernel: Linux version 2.6"),
            " Linux version 2.6"
        );
        assert_eq!(
            norm("Jan 05 04:06:20 combo logrotate: ALERT exited"),
            " ALERT exited"
        );
        assert_eq!(norm("Dec 24 06:55:46 sshd[1]: hi"), " hi");

        // RFC 5424 syslog (PRI 131 = local0.err -> severity 'E').
        let rfc5424 = "<131>1 2026-12-24T20:14:02Z web-01 app 4821 ID47 - ECONNRESET on upstream";
        assert_eq!(frame(rfc5424).1, Some('E'));
        assert_eq!(norm(rfc5424), " ECONNRESET on upstream");

        // systemd/journald short-iso.
        let journal = "2026-12-24T20:14:02Z web-01 systemd[1]: Failed to start ledger-sync";
        assert_eq!(norm(journal), " Failed to start ledger-sync");

        // GitHub Actions `::error ...::`.
        let gha = "2026-12-24T20:22:10.004Z ::error title=Security Audit::Crate vulnerable to RUSTSEC-2024-0384";
        assert_eq!(frame(gha).1, Some('E'));
        assert_eq!(norm(gha), "Crate vulnerable to RUSTSEC-2024-0384");

        // Nginx error log framing.
        let ngx =
            "2026/12/24 20:30:04 [error] 1042#1042: *98123 upstream timed out (110: ETIMEDOUT)";
        assert_eq!(frame(ngx).1, Some('E'));
        assert_eq!(norm(ngx), " upstream timed out (110: ETIMEDOUT)");

        for line in [
            "Dec 13 17:52:03 host DEBUG request done",
            "Dec 13 17:52:03 host a:b",
            "Dec 13 17:52:03",
            "Dec 24 06:55:46 LabSZ sshd[24200 x]: y",
            "Dec 24 06:55:46 LabSZ sshd(pam: y",
        ] {
            assert_eq!(frame(line), (0, None), "{line:?}");
        }
    }

    #[test]
    fn logcat_framing_carries_severity() {
        let w = "03-17 16:13:45.466  1702 17632 W ActivityManager: Bad activity token";
        assert_eq!(frame(w).1, Some('W'));
        assert_eq!(norm(w), " Bad activity token");
        let e = "03-17 16:13:46.764  2227  2794 E KeyguardUpdateMonitor: isSimPinSecure mSimDatas is null";
        assert_eq!(frame(e), (e.find(": ").unwrap_or(0) + 1, Some('E')));
        assert_eq!(norm(e), " isSimPinSecure mSimDatas is null");
        let time_format = "03-17 16:13:38.811 F/libc( 1702): Fatal signal 11";
        assert_eq!(frame(time_format).1, Some('F'));
        assert_eq!(norm(time_format), " Fatal signal 11");
        for line in [
            "03-17 16:13:45.466  1702 17632 X Tag: msg",
            "03-17 16:13:45.466  1702 17632 E : msg",
            "03-17 16:13:45.466  1702 E Tag: msg",
            "03-17 E/Tag(1): msg",
        ] {
            assert_eq!(frame(line), (0, None), "{line:?}");
        }
    }

    #[test]
    fn framing_is_stripped_after_ansi_and_before_json() {
        let line = "\u{1b}[31mDec 24 06:55:46 web-1 app[7]:\u{1b}[0m {\"msg\":\"boom ECONNRESET\",\"host\":\"web-1\"}";
        let log = normalize_log(line);
        assert_eq!(log.text, "boom ECONNRESET");
        assert_eq!(log.json_lines_detected, 1);
    }

    fn failures(input: &str) -> Vec<usize> {
        normalize_log(input).failure_lines
    }

    #[test]
    fn failure_detection_uses_severity_and_markers() {
        let input = "\
03-17 16:13:46.764  2227  2794 E KeyguardUpdateMonitor: isSimPinSecure mSimDatas is null
03-17 16:13:46.765  2227  2794 W KeyguardUpdateMonitor: registerCallback not in UI.
03-17 16:15:19.993  1702  2644 W ActivityManager: Scheduling restart of crashed service com.x.Y
03-17 16:15:19.993  1702  2644 F DEBUG: signal 6
03-17 16:15:19.993  1702  2644 I Room: zoom bloom
Jan 05 04:06:20 combo logrotate: ALERT exited abnormally with [1]
kernel: Out of memory: oom-killer invoked
read: Connection reset by peer
";
        assert_eq!(failures(input), vec![1, 3, 4, 6, 7, 8]);
    }

    #[test]
    fn benign_init_lines_are_not_failures() {
        let input = "\
Jul 27 14:41:57 combo kernel: Enabling unmasked SIMD FPU exception support... done.
Jul 27 14:41:57 combo kernel: Installing exception handler ready
Jul 27 14:41:57 combo kernel: error_handler registered: done
Jul 27 14:41:57 combo kernel: exception support failed
Jul 27 14:41:57 combo kernel: error_handler: ERR_TIMEOUT ... done
03-17 16:13:46.764  2227  2794 E Init: exception support... done.
";
        assert_eq!(failures(input), vec![4, 5, 6]);
    }

    #[test]
    fn failure_lines_only_list_kept_lines() {
        let mut lines = vec!["ok"; 20];
        lines[10] = "boom: fatal";
        let input = lines.join("\n");
        let all = normalize_log(&input);
        assert_eq!(all.failure_lines, vec![11]);
        let focused = normalize_log_with(
            &input,
            &LogOptions {
                focus_failures: true,
                top_k: None,
            },
        );
        assert_eq!(focused.failure_lines, vec![11]);
        assert_eq!(focused.source_lines, (8..=14).collect::<Vec<_>>());
        assert!(normalize_log("all good\n").failure_lines.is_empty());
    }

    #[test]
    fn normalization_is_deterministic_and_valid_utf8() {
        let input = "\u{1b}[31m✖ → ERR_X\u{1b}[0m — {\"message\":\"日本 TS2322\"}\n{\"message\":\"日本 TS2322\"}\r\n";
        let a = normalize_log(input);
        assert_eq!(a, normalize_log(input));
        for &start in &a.line_starts {
            assert!(a.text.is_char_boundary(start));
        }
    }
}
