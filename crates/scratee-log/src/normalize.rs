//! Log normalization: turns raw console or NDJSON log text into the plain
//! text that `scratee-core` extracts from.
//!
//! Steps, applied line by line (`\n` and `\r\n` both end a line):
//!
//! 1. **Clean**: ANSI escape sequences (CSI such as `ESC[31m`, OSC such as
//!    hyperlinks and window titles, and other `ESC` sequences) are removed,
//!    as are orphan SGR codes like `[31m` whose `ESC` was lost on copy. A
//!    lone `\r` (progress-bar redraws) becomes a space; other control
//!    characters except `\t` are removed.
//! 2. **Detect failures, then strip framing**: the line is checked for a
//!    failure (see below) *before* its framing prefix is removed, so the
//!    severity letter and tag still count. Then a standard prefix is dropped,
//!    so per-line constants (host names, process names, component tags)
//!    never become terms:
//!    * syslog: `Mon DD hh:mm:ss <host> <proc>[(<sub>)][[<pid>]]:`, as in
//!      `Dec 24 06:55:46 LabSZ sshd[24200]:` or
//!      `Jan 04 15:16:01 combo sshd(pam_unix)[19939]:`;
//!    * Android logcat `threadtime`:
//!      `MM-DD hh:mm:ss.mmm <pid> <tid> <V|D|I|W|E|F|A> <Tag>:`, and `time`:
//!      `MM-DD hh:mm:ss.mmm <L>/<Tag>(<pid>):`.
//! 3. **Unwrap JSON**: a line that is a JSON object (optionally after a plain
//!    prefix such as a timestamp) is replaced by the string values of its
//!    payload keys ([`JSON_PAYLOAD_KEYS`]: `message`, `msg`, `error`,
//!    `stack`, …), searched in nested objects and arrays too. Other keys and
//!    their values (`trace_id`, `edge_location`, …) are dropped. Newlines
//!    inside values (stack traces) become separate normalized lines.
//! 4. **Strip noise**: URLs, ISO-8601 / syslog / common-log timestamps,
//!    bare `hh:mm:ss` times, UUIDs, Cloudflare Ray IDs and standalone hex
//!    strings of 8+ characters with both digits and letters (commit SHAs,
//!    content hashes) are each replaced by one space, so neighbouring tokens
//!    never glue together.
//! 5. **Split qualified names**: the dots of a dotted name that is not
//!    called with `()` become spaces, so `java.lang.NullPointerException`
//!    yields `NullPointerException` while `pkg.method()` stays whole.
//! 6. **Neutralize Markdown**: `scratee-core` tokenizes Markdown, so `<!--` and
//!    reference-definition-shaped lines (`[ERROR]: …`) are defused; they
//!    would otherwise hide text.
//!
//! # Failure lines
//!
//! A line is a *failure line* when its logcat severity is `E` (error) or `F`
//! (fatal), or when it contains a [`FAILURE_MARKERS`] entry (ignoring case,
//! and ignoring text that step 4 removes, such as URLs). Without an error
//! severity, a boot or init line that ends in `done` or `ready` is not a
//! failure merely because it names a capability ([`BENIGN_PHRASES`]), as in
//! `Enabling unmasked SIMD FPU exception support... done.`.
//!
//! [`NormalizedLog::failure_lines`] lists the failure lines. With
//! [`LogOptions::focus_failures`], only failure lines plus
//! [`FAILURE_CONTEXT_LINES`] lines on each side are kept.
//!
//! Every step is deterministic and linear in the input length, and works on
//! `char` boundaries only, so the output is always valid UTF-8.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Lines kept before and after each failure line with
/// [`LogOptions::focus_failures`].
pub const FAILURE_CONTEXT_LINES: usize = 3;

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
    "traceback",
    "refused",
    "denied",
    "abort",
    "critical",
    "segfault",
    "sigsegv",
    "sigkill",
    "crashloopbackoff",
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

/// JSON keys whose values are kept, in output order (matched
/// case-insensitively).
pub const JSON_PAYLOAD_KEYS: &[&str] = &[
    "level",
    "severity",
    "code",
    "error_code",
    "errno",
    "signal",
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
    "@x",
    "stack",
    "stack_trace",
    "stacktrace",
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
    /// Keep only failure lines ([`FAILURE_MARKERS`]) and
    /// [`FAILURE_CONTEXT_LINES`] lines around each. Off by default. A log
    /// with no failure line then has no processed lines.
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
    /// Number of lines in the input. A trailing newline does not start a
    /// new line.
    pub total_lines: usize,
    /// Number of input lines kept (all of them unless
    /// [`LogOptions::focus_failures`] is set).
    pub processed_lines: usize,
    /// The kept input lines (1-indexed, ascending) that are failure lines
    /// themselves; see the [module documentation](self). With
    /// [`LogOptions::focus_failures`], every other kept line is context.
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

    let lines: Vec<PreparedLine> = split_lines(input)
        .map(|raw| {
            let line = prepare_line(raw, &mut ansi_stripped);
            json_lines_detected += usize::from(line.is_json);
            line
        })
        .collect();

    let keep = if options.focus_failures {
        failure_window(&lines)
    } else {
        vec![true; lines.len()]
    };

    let mut text = String::with_capacity(input.len());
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
            }
            line_starts.push(text.len());
            source_lines.push(line_no);
            text.push_str(segment);
        }
    }

    NormalizedLog {
        text,
        line_starts,
        source_lines,
        total_lines: lines.len(),
        processed_lines,
        failure_lines,
        json_lines_detected,
        ansi_stripped,
        input_bytes: input.len(),
    }
}

/// One input line after normalization.
struct PreparedLine {
    /// Normalized output lines (one, or more for multi-line JSON values).
    segments: Vec<String>,
    /// Whether the line was a JSON object.
    is_json: bool,
    /// Whether the line is a failure line.
    is_failure: bool,
}

/// Splits on `\n`, dropping a trailing `\r` from each line. A trailing
/// newline does not produce an extra empty line, and empty input has none.
fn split_lines(input: &str) -> impl Iterator<Item = &str> {
    let body = input.strip_suffix('\n').unwrap_or(input);
    let lines = (!input.is_empty()).then(|| body.split('\n'));
    lines
        .into_iter()
        .flatten()
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
}

/// Cleans, unwraps and filters one input line, and decides whether it is
/// a failure line before its framing prefix is dropped.
fn prepare_line(raw: &str, ansi_stripped: &mut bool) -> PreparedLine {
    // Orphan SGR codes are left alone until the JSON check: in raw JSON,
    // `\u001b[31m` is an escaped ESC followed by `[31m`.
    let cleaned = clean(raw, ansi_stripped, false);
    let frame = parse_frame(&cleaned);
    let (head, body) = cleaned
        .split_at_checked(frame.len)
        .unwrap_or(("", &cleaned));
    let (segments, is_json) = match unwrap_json(body) {
        // Decoded JSON strings may carry their own escapes and newlines.
        Some(payload) => (
            payload
                .split('\n')
                .map(|part| finish(&clean(part, ansi_stripped, true)))
                .collect(),
            true,
        ),
        None => (vec![finish(&clean(body, ansi_stripped, true))], false),
    };
    let is_failure = is_failure_line(frame.severity, head, &segments);
    PreparedLine {
        segments,
        is_json,
        is_failure,
    }
}

/// Failure detection for one line; see the [module documentation](self).
/// `head` is the framing prefix (still present at this point) and
/// `segments` the normalized rest of the line.
fn is_failure_line(severity: Option<u8>, head: &str, segments: &[String]) -> bool {
    if matches!(severity, Some(b'E' | b'F')) {
        return true;
    }
    let mut lower = head.to_ascii_lowercase();
    for segment in segments {
        lower.push(' ');
        lower.push_str(&segment.to_ascii_lowercase());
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

/// Steps 4 to 6 on one cleaned line.
fn finish(line: &str) -> String {
    neutralize_markdown(split_qualified_names(&strip_noise(line)))
}

/// Marks lines within [`FAILURE_CONTEXT_LINES`] of a failure line.
fn failure_window(lines: &[PreparedLine]) -> Vec<bool> {
    let mut keep = vec![false; lines.len()];
    for (i, line) in lines.iter().enumerate() {
        if line.is_failure {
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
// Step 1: ANSI escapes and control characters
// ---------------------------------------------------------------------------

/// Removes ANSI escape sequences, orphan SGR codes (when `orphan_sgr`) and
/// control characters (keeping `\t`; a lone `\r` becomes a space). Sets
/// `ansi_stripped` if an escape sequence was removed.
fn clean(line: &str, ansi_stripped: &mut bool, orphan_sgr: bool) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(c) = rest.chars().next() {
        let after = rest.get(c.len_utf8()..).unwrap_or_default();
        rest = match c {
            '\u{1b}' => {
                *ansi_stripped = true;
                skip_escape(after)
            }
            '\u{9b}' => {
                *ansi_stripped = true;
                skip_csi(after)
            }
            '[' if orphan_sgr && orphan_sgr_len(after).is_some() => {
                *ansi_stripped = true;
                tail(after, orphan_sgr_len(after).unwrap_or(0))
            }
            '\r' => {
                out.push(' ');
                after
            }
            '\t' => {
                out.push('\t');
                after
            }
            c if c.is_control() => after,
            c => {
                out.push(c);
                after
            }
        };
    }
    out
}

/// Skips the rest of an escape sequence after `ESC`.
fn skip_escape(rest: &str) -> &str {
    let bytes = rest.as_bytes();
    match bytes.first() {
        Some(b'[') => skip_csi(tail(rest, 1)),
        Some(b']' | b'P' | b'X' | b'^' | b'_') => skip_control_string(tail(rest, 1)),
        Some(0x20..=0x2f) => {
            // nF sequences such as `ESC ( B`: intermediates, then a final.
            let n = bytes
                .iter()
                .take_while(|b| (0x20..=0x2f).contains(*b))
                .count();
            let fin = usize::from(bytes.get(n).is_some_and(|b| (0x30..=0x7e).contains(b)));
            tail(rest, n + fin)
        }
        Some(0x30..=0x7e) => tail(rest, 1),
        _ => rest,
    }
}

/// Skips CSI parameters (`0x30–0x3F`), intermediates (`0x20–0x2F`) and the
/// final byte (`0x40–0x7E`).
fn skip_csi(rest: &str) -> &str {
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
    tail(rest, n + fin)
}

/// Skips an OSC/DCS/SOS/PM/APC string up to and including its terminator:
/// `BEL`, `ESC \` or `U+009C`. Unterminated strings run to the end of line.
fn skip_control_string(rest: &str) -> &str {
    for (i, c) in rest.char_indices() {
        match c {
            '\u{7}' | '\u{9c}' => return tail(rest, i + c.len_utf8()),
            '\u{1b}' => {
                let st = usize::from(rest.as_bytes().get(i + 1) == Some(&b'\\'));
                return tail(rest, i + 1 + st);
            }
            _ => {}
        }
    }
    ""
}

/// Length of `[0-9;]{1,16}m` at the start of `rest` (after a `[`), the
/// visible part of an SGR code whose `ESC` was lost.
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
// Step 2: log framing
// ---------------------------------------------------------------------------

/// A framing prefix at the start of a cleaned line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Frame {
    /// Length in bytes of the prefix, including its final `:`; 0 if none.
    len: usize,
    /// Logcat severity letter (`V`, `D`, `I`, `W`, `E`, `F` or `A`).
    severity: Option<u8>,
}

/// Recognizes a syslog or Android logcat prefix; see the
/// [module documentation](self). All matched bytes are ASCII, so `len` is
/// always a `char` boundary.
fn parse_frame(line: &str) -> Frame {
    let b = line.as_bytes();
    logcat_frame(b)
        .or_else(|| syslog_frame(b))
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

/// Logcat `threadtime` (`03-17 16:13:38.811  1702  2395 E Tag: …`) or
/// `time` (`03-17 16:13:38.811 E/Tag( 1702): …`) prefix.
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
    })
}

/// Syslog prefix: `Mon DD hh:mm:ss [host ]proc[(sub)][[pid]]:` followed by
/// a space or the end of the line.
fn syslog_frame(b: &[u8]) -> Option<Frame> {
    let mut i = syslog_timestamp_len(b, 0)?;
    i += spaces(b, i)?;
    // With a host, then without (some forwarders drop it).
    let with_host = {
        let host = run_len(b, i, |x| !x.is_ascii_whitespace());
        spaces(b, i + host).and_then(|n| syslog_process(b, i + host + n))
    };
    let len = with_host.or_else(|| syslog_process(b, i))?;
    Some(Frame {
        len,
        severity: None,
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

// ---------------------------------------------------------------------------
// Step 3: JSON unwrapping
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
    let mut values = Vec::new();
    collect_object(&map, 0, false, &mut values);

    let mut seen = BTreeSet::new();
    let mut out = trimmed
        .get(..open)
        .unwrap_or_default()
        .trim_end()
        .to_owned();
    for value in values.into_iter().filter(|v| seen.insert(*v)) {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(value);
    }
    Some(out)
}

/// Collects payload values of `map` in [`JSON_PAYLOAD_KEYS`] order (then
/// [`NESTED_PAYLOAD_KEYS`] when `nested`), ties broken by the exact key, so
/// the result never depends on the map's iteration order.
fn collect_object<'a>(
    map: &'a Map<String, Value>,
    depth: usize,
    nested: bool,
    out: &mut Vec<&'a str>,
) {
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
    for (_, _, value) in matched {
        collect_value(value, depth, out);
    }
}

/// Collects the strings in `value`, descending into arrays and objects up
/// to [`MAX_JSON_DEPTH`].
fn collect_value<'a>(value: &'a Value, depth: usize, out: &mut Vec<&'a str>) {
    match value {
        Value::String(s) if !s.trim().is_empty() => out.push(s),
        Value::Array(items) if depth < MAX_JSON_DEPTH => {
            for item in items {
                collect_value(item, depth + 1, out);
            }
        }
        Value::Object(map) if depth < MAX_JSON_DEPTH => collect_object(map, depth + 1, true, out),
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Step 4: high-cardinality noise
// ---------------------------------------------------------------------------

/// ASCII alphanumeric or `_`.
const fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Replaces each noise match (see [`noise_len`]) with one space. Matches
/// start at a word boundary and consist of ASCII bytes only, so every cut
/// falls on a `char` boundary.
fn strip_noise(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut copied = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let at_boundary = i == 0 || bytes.get(i - 1).is_some_and(|&b| !is_word_byte(b));
        match at_boundary.then(|| noise_len(bytes, i)).flatten() {
            Some(len) => {
                out.push_str(line.get(copied..i).unwrap_or_default());
                out.push(' ');
                i += len;
                copied = i;
            }
            None => i += 1,
        }
    }
    out.push_str(line.get(copied..).unwrap_or_default());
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

/// `hh:mm[:ss[.frac]]` at `b[i..]`, with seconds required when
/// `need_seconds`.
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

/// Cloudflare Ray ID: 16 hex digits, `-`, three uppercase letters (the
/// data center), e.g. `8f2c1a9b3d4e5f60-SJC`.
fn ray_id_len(b: &[u8], i: usize) -> Option<usize> {
    let hex = run_len(b, i, |x| x.is_ascii_hexdigit());
    (hex == 16
        && b.get(i + 16) == Some(&b'-')
        && run_len(b, i + 17, |x| x.is_ascii_uppercase()) == 3
        && ends_word(b, i + 20))
    .then_some(20)
}

/// A standalone run of 8+ hex digits with at least one digit and one
/// letter: commit SHAs, content hashes, request IDs. Pure digit runs are
/// kept (they are never terms, but may be part of one, as in a CVE ID).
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
// Step 5: qualified names
// ---------------------------------------------------------------------------

/// Replaces the dots of `a.b.C` chains of ASCII identifiers with spaces,
/// unless the chain is immediately called with `()`.
fn split_qualified_names(line: &str) -> String {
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
        if b.get(end..end + 2) == Some(b"()".as_slice()) {
            dots.truncate(first_dot);
        }
        i = end.max(i + 1);
    }
    if dots.is_empty() {
        return line.to_owned();
    }
    let mut out = String::with_capacity(line.len());
    let mut next = dots.iter().peekable();
    for (pos, c) in line.char_indices() {
        if next.peek() == Some(&&pos) {
            next.next();
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Step 6: Markdown constructs that would hide log text
// ---------------------------------------------------------------------------

/// Defuses HTML comment openers and reference-definition-shaped lines,
/// which `scratee-core`'s Markdown tokenizer would skip.
fn neutralize_markdown(line: String) -> String {
    let line = if line.contains("<!--") {
        line.replace("<!--", "<!  ")
    } else {
        line
    };
    let rest = line.trim_start_matches(' ');
    let indent = line.len() - rest.len();
    if indent <= 3 && looks_like_reference_definition(rest) {
        let (Some(head), Some(tail)) = (line.get(..indent), line.get(indent + 1..)) else {
            return line;
        };
        return format!("{head} {tail}");
    }
    line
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
        let out = clean(input, &mut ansi, true);
        (out, ansi)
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

    // ---- ANSI and control characters --------------------------------------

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
    fn osc_and_other_escapes_are_removed() {
        // OSC 8 hyperlink, terminated by ST and by BEL.
        let link = "\u{1b}]8;;https://ci.example/run/1\u{1b}\\E0382\u{1b}]8;;\u{7} done";
        assert_eq!(cleaned(link).0, "E0382 done");
        // Window title, charset selection, keypad mode, C1 CSI.
        assert_eq!(
            cleaned("\u{1b}]0;title\u{7}\u{1b}(Bx\u{1b}=y\u{9b}32mz").0,
            "xyz"
        );
        // Unterminated OSC runs to the end of the line; a trailing ESC is dropped.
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

    // ---- JSON --------------------------------------------------------------

    #[test]
    fn json_payload_keys_are_kept_and_schema_keys_dropped() {
        let line = r#"{"trace_id":"abc_def","edge_location":"SJC","level":"error","message":"upstream ERR_CONNECTION_RESET","stack":"Error: boom\n    at handle_request (/app/a.js:1:2)"}"#;
        let log = normalize_log(line);
        assert_eq!(log.json_lines_detected, 1);
        assert_eq!(
            log.text,
            "error upstream ERR_CONNECTION_RESET Error: boom\n    at handle_request (/app/a js:1:2)"
        );
        assert_eq!(log.source_lines, vec![1, 1]);
        assert!(!log.text.contains("trace_id") && !log.text.contains("SJC"));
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
        // Valid JSON without payload keys yields an empty line, not the keys.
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

    // ---- noise -------------------------------------------------------------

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
        // Partial or embedded shapes are kept.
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

    // ---- qualified names ---------------------------------------------------

    #[test]
    fn qualified_names_are_split_unless_called() {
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
            ("v1.2.3 and 1.5", "v1.2.3 and 1.5"),
            ("end. Next", "end. Next"),
            ("é.foo.bar", "é.foo.bar"),
        ] {
            assert_eq!(split_qualified_names(input), expected, "{input:?}");
        }
    }

    // ---- Markdown ------------------------------------------------------------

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

    // ---- failure window ------------------------------------------------------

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
    fn syslog_framing_is_recognized_and_stripped() {
        let ssh = "Dec 24 06:55:46 LabSZ sshd[24200]: Invalid user webmaster";
        assert_eq!(
            frame(ssh),
            ("Dec 24 06:55:46 LabSZ sshd[24200]:".len(), None)
        );
        assert_eq!(norm(ssh), " Invalid user webmaster");
        let pam = "Jan 04 15:16:01 combo sshd(pam_unix)[19939]: check pass; user unknown";
        assert_eq!(norm(pam), " check pass; user unknown");
        // No pid, single-digit day, and no host.
        assert_eq!(
            norm("Jun  9 06:06:20 combo kernel: Linux version 2.6"),
            " Linux version 2.6"
        );
        assert_eq!(
            norm("Jan 05 04:06:20 combo logrotate: ALERT exited"),
            " ALERT exited"
        );
        assert_eq!(norm("Dec 24 06:55:46 sshd[1]: hi"), " hi");
        // Not framing: no `proc:`, or a colon inside a word.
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
        // Lines 4-6: a real failure word, an error code, or an error severity.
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
