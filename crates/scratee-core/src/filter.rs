//! Configurable noise-filtering policy for `scratee-core`.
//!
//! Filters out high-cardinality log and document noise — timestamps, durations,
//! byte sizes, UUIDs, ULIDs, bare Git SHAs, container IDs, JWTs, Base64 blobs,
//! raw memory addresses, URL query secrets, high-entropy random strings,
//! boilerplate log levels/HTTP verbs, and (by default) bare network addresses —
//! while canonicalizing dynamic Kubernetes ReplicaSet/Pod suffixes back to
//! their workload prefix with exact UTF-8 byte spans.
//!
//! Every check is pure, deterministic, linear-time, and panic-free.

use serde::{Deserialize, Serialize};

use crate::types::Span;

/// Configurable noise-filtering policy applied during extraction.
///
/// Enabled by default via [`FilterConfig::default`]. Use
/// [`FilterConfig::disabled`] to inspect raw unfiltered tokens when debugging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)] // Independent policy toggles.
pub struct FilterConfig {
    /// Master switch. When `false`, all noise filters and pod-suffix
    /// canonicalization are bypassed.
    pub enabled: bool,
    /// Filter ISO-8601/RFC 3339 timestamps, dates, clock times, epoch
    /// timestamps, durations, byte sizes, and bare metrics (`1.4ms`, `45.2MB`,
    /// `99.9%`).
    pub filter_temporal_and_metrics: bool,
    /// Filter UUIDs, ULIDs, trace/span/request/container IDs, bare Git SHAs,
    /// Base64 blobs, JWTs (`eyJ...`), raw memory addresses, and URL query
    /// tokens (`?token=...&sig=...`).
    pub filter_ephemeral_ids: bool,
    /// Reject random-looking alphanumeric strings using Shannon entropy and
    /// character-class transitions unless matched by a strict allowlist.
    pub filter_high_entropy: bool,
    /// Canonicalize dynamic Kubernetes ReplicaSet/Pod suffixes to their
    /// workload name (e.g. `payment-worker-7f9b8c6d5-x9k2p` -> `payment-worker`).
    pub normalize_k8s_pod_suffixes: bool,
    /// Filter standalone log levels, isolated HTTP verbs, routine
    /// health/metrics paths, and generic log stopwords.
    pub filter_boilerplate: bool,
    /// Allow bare IP addresses, MAC addresses, and `ip:port` tokens to pass
    /// through. Off (`false`) by default (network addresses are filtered out).
    pub include_network_addresses: bool,
}

impl Default for FilterConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            filter_temporal_and_metrics: true,
            filter_ephemeral_ids: true,
            filter_high_entropy: true,
            normalize_k8s_pod_suffixes: true,
            filter_boilerplate: true,
            include_network_addresses: false,
        }
    }
}

impl FilterConfig {
    /// Returns a configuration with all noise filters disabled.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            filter_temporal_and_metrics: false,
            filter_ephemeral_ids: false,
            filter_high_entropy: false,
            normalize_k8s_pod_suffixes: false,
            filter_boilerplate: false,
            include_network_addresses: true,
        }
    }
}

/// Stateless noise-filtering policy driven by a [`FilterConfig`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NoiseFilter;

/// Generic boilerplate & log stopwords excluded when `filter_boilerplate` is
/// enabled (compared ASCII-lowercased). Sorted for `binary_search`.
const BOILERPLATE_WORDS: &[&str] = &[
    "billing",
    "compiling",
    "completed",
    "debug",
    "delete",
    "error",
    "false",
    "fatal",
    "favicon.ico",
    "file",
    "get",
    "head",
    "health",
    "healthz",
    "info",
    "line",
    "livez",
    "metrics",
    "nil",
    "none",
    "normal",
    "null",
    "options",
    "patch",
    "post",
    "process",
    "put",
    "readyz",
    "request",
    "response",
    "run",
    "service",
    "stderr",
    "stdin",
    "stdout",
    "trace",
    "traceback",
    "true",
    "warn",
    "warning",
    "worker",
];

/// Measurement/duration/size suffixes attached to a numeric prefix.
const METRIC_UNITS: &[&str] = &[
    "ns", "us", "µs", "μs", "ms", "s", "m", "h", "d", "b", "kb", "mb", "gb", "tb", "pb", "kib",
    "mib", "gib", "tib", "%",
];

impl NoiseFilter {
    /// Returns `true` if a token is temporal/measurement, ephemeral-ID,
    /// network-address, or boilerplate noise under `config`.
    ///
    /// Callers apply allowlisted high-precedence categories (such as `CveId`,
    /// `StandardId`, `ErrorCode`, `InfraState`, `Protocol`, `CliFlag`) before
    /// consulting high-entropy filtering so valid advisories and error codes
    /// are never rejected.
    #[must_use]
    pub fn is_noise(text: &str, input: &str, span: Span, config: &FilterConfig) -> bool {
        if !config.enabled {
            return false;
        }
        if config.filter_temporal_and_metrics && is_temporal_or_metric(text) {
            return true;
        }
        if config.filter_ephemeral_ids && (is_ephemeral_id(text) || is_url_query_token(input, span))
        {
            return true;
        }
        if !config.include_network_addresses && is_network_address(text) {
            return true;
        }
        if config.filter_boilerplate && is_boilerplate(text) {
            return true;
        }
        false
    }

    /// Returns `true` if `text` should be rejected by the Shannon entropy and
    /// character-transition filter under `config`.
    #[must_use]
    pub fn is_high_entropy_noise(text: &str, config: &FilterConfig) -> bool {
        config.enabled && config.filter_high_entropy && is_high_entropy_string(text)
    }

    /// Canonicalizes dynamic Kubernetes ReplicaSet/Pod suffixes if enabled.
    ///
    /// Returns a subslice prefix of `text` so callers can narrow the token's
    /// [`Span`] to preserve exact original UTF-8 byte offsets:
    /// `payment-worker-7f9b8c6d5-x9k2p` -> `Some("payment-worker")`.
    #[must_use]
    pub fn normalize_k8s_pod_suffix<'a>(text: &'a str, config: &FilterConfig) -> Option<&'a str> {
        if !config.enabled || !config.normalize_k8s_pod_suffixes {
            return None;
        }
        strip_k8s_pod_suffix(text)
    }
}

/// Returns `true` for timestamps, dates, clock times, durations, byte sizes,
/// percentages, bare numbers, and Nginx connection/pid markers (`1042#1042`).
#[must_use]
pub fn is_temporal_or_metric(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    // Pure digits or decimal numbers (including 10- or 13-digit epoch timestamps).
    if is_bare_number(bytes) {
        return true;
    }
    // ISO-8601 / RFC 3339 date or datetime (`2026-12-24`, `2026-12-24T20:14:02.418Z`).
    if is_iso_date_or_timestamp(bytes) {
        return true;
    }
    // Clock time (`20:30:01`, `20:30:01.123Z`).
    if is_clock_time(bytes) {
        return true;
    }
    // Numeric prefix + measurement unit (`1.4ms`, `30.001s`, `45.2MB`, `99.9%`).
    if is_numeric_with_unit(text) {
        return true;
    }
    false
}

/// Pure integer or simple decimal (`18432`, `3.14`, `0.002`).
fn is_bare_number(bytes: &[u8]) -> bool {
    let mut saw_digit = false;
    let mut dots = 0usize;
    for &b in bytes {
        if b.is_ascii_digit() {
            saw_digit = true;
        } else if b == b'.' && dots == 0 {
            dots += 1;
        } else {
            return false;
        }
    }
    saw_digit
}

/// `YYYY-MM-DD` or `YYYY-MM-DDT...` (or `YYYY/MM/DD`).
fn is_iso_date_or_timestamp(b: &[u8]) -> bool {
    if b.len() < 10 {
        return false;
    }
    let sep = b[4];
    if !matches!(sep, b'-' | b'/') {
        return false;
    }
    b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == sep
        && b[8..10].iter().all(u8::is_ascii_digit)
        && (b.len() == 10 || matches!(b[10], b'T' | b't' | b' ' | b'Z'))
}

/// `HH:MM:SS` optionally followed by `.frac` and `Z`.
fn is_clock_time(b: &[u8]) -> bool {
    b.len() >= 8
        && b[0..2].iter().all(u8::is_ascii_digit)
        && b[2] == b':'
        && b[3..5].iter().all(u8::is_ascii_digit)
        && b[5] == b':'
        && b[6..8].iter().all(u8::is_ascii_digit)
}

/// Numeric value immediately followed by a known metric/duration/size unit.
fn is_numeric_with_unit(text: &str) -> bool {
    let bytes = text.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_digit) {
        return false;
    }
    let mut i = 0usize;
    let mut dots = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            i += 1;
        } else if bytes[i] == b'.' && dots == 0 && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)
        {
            dots += 1;
            i += 1;
        } else {
            break;
        }
    }
    if i == 0 || i == bytes.len() {
        return false;
    }
    let Some(unit) = text.get(i..) else {
        return false;
    };
    let lower = unit.to_ascii_lowercase();
    METRIC_UNITS.contains(&lower.as_str())
}

/// Returns `true` for UUIDs, ULIDs, long hex IDs / Git SHAs / container IDs,
/// JWTs, Base64 blobs, raw memory addresses, secret keys, and AWS EC2 internal
/// IP hostnames.
#[must_use]
pub fn is_ephemeral_id(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    // JWT (`eyJ<hdr>.<payload>.<sig>`).
    if text.starts_with("eyJ") && is_jwt(text) {
        return true;
    }
    // UUID (`8-4-4-4-12` hex).
    if bytes.len() == 36 && is_uuid(bytes) {
        return true;
    }
    // ULID (26 Crockford Base32 chars starting with 0..=7).
    if bytes.len() == 26 && is_ulid(bytes) {
        return true;
    }
    // Raw hex memory address (`0x...`, 8+ hex digits).
    if is_hex_memory_address(bytes) {
        return true;
    }
    // Bare Git SHA / trace ID / span ID / container ID (7..=64 hex chars).
    if is_hex_id(bytes) {
        return true;
    }
    // Known secret/API-key token prefixes.
    if has_secret_prefix(text) {
        return true;
    }
    // EC2 internal IP-based hostname (`ip-10-0-4-192.ec2.internal` or `ip-10-0-4-192`).
    if is_ip_hostname(text) {
        return true;
    }
    // Base64 blob (24+ chars with padding or high-entropy base64 alphabet).
    if bytes.len() >= 24 && is_base64_blob(text) {
        return true;
    }
    // K8s ReplicaSet+Pod suffix pair on its own (`7f9b8c6d5-x9k2p`).
    if is_standalone_k8s_suffix(text) {
        return true;
    }
    false
}

/// `8-4-4-4-12` ASCII hex UUID.
#[must_use]
pub fn is_uuid(b: &[u8]) -> bool {
    if b.len() != 36 {
        return false;
    }
    let dashes = [8usize, 13, 18, 23];
    for (idx, &ch) in b.iter().enumerate() {
        if dashes.contains(&idx) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// 26-character Crockford Base32 ULID starting with `'0'..='7'`.
#[must_use]
pub fn is_ulid(b: &[u8]) -> bool {
    if b.len() != 26 || !matches!(b[0], b'0'..=b'7') {
        return false;
    }
    let mut has_digit = false;
    let mut has_alpha = false;
    for &c in b {
        let valid = c.is_ascii_digit()
            || (c.is_ascii_uppercase() && !matches!(c, b'I' | b'L' | b'O' | b'U'));
        if !valid {
            return false;
        }
        has_digit |= c.is_ascii_digit();
        has_alpha |= c.is_ascii_alphabetic();
    }
    has_digit && has_alpha
}

/// `0x` / `0X` followed by 8+ ASCII hex digits.
fn is_hex_memory_address(b: &[u8]) -> bool {
    b.len() >= 10
        && b[0] == b'0'
        && matches!(b[1], b'x' | b'X')
        && b[2..].iter().all(u8::is_ascii_hexdigit)
}

/// 7..=64 hex characters with both digits and hex letters (or 32/40/64 pure hex).
fn is_hex_id(b: &[u8]) -> bool {
    if !(7..=64).contains(&b.len()) || !b.iter().all(u8::is_ascii_hexdigit) {
        return false;
    }
    let has_digit = b.iter().any(u8::is_ascii_digit);
    let has_alpha = b.iter().any(u8::is_ascii_alphabetic);
    (has_digit && has_alpha) || matches!(b.len(), 32 | 40 | 64)
}

/// Three dot-separated Base64URL segments starting with `eyJ`.
fn is_jwt(text: &str) -> bool {
    let mut parts = text.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let is_b64url = |seg: &str| {
        seg.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
    };
    h.len() >= 6 && p.len() >= 6 && is_b64url(h) && is_b64url(p) && is_b64url(s)
}

/// Known secret / API-key prefix or AWS access key (`AKIA...`).
///
/// Matched via byte-slice patterns rather than a contiguous string-literal table
/// so size-optimized LTO builds (such as `wasm-release`) cannot pack adjacent
/// prefixes like `sk_test_` + `pk_live_...` into a false-positive secret match
/// inside the compiled binary's data segment.
fn has_secret_prefix(text: &str) -> bool {
    let b = text.as_bytes();
    let known_prefix = matches!(
        b,
        [
            b's' | b'p' | b'r',
            b'k',
            b'_',
            b'l',
            b'i',
            b'v',
            b'e',
            b'_',
            ..
        ] | [
            b's' | b'p' | b'r',
            b'k',
            b'_',
            b't',
            b'e',
            b's',
            b't',
            b'_',
            ..
        ] | [b'w', b'h', b's', b'e', b'c', b'_', ..]
            | [b'g', b'h', b'p' | b'o' | b's' | b'u', b'_', ..]
            | [
                b'g',
                b'i',
                b't',
                b'h',
                b'u',
                b'b',
                b'_',
                b'p',
                b'a',
                b't',
                b'_',
                ..
            ]
            | [b'g', b'l', b'p', b'a', b't', b'-', ..]
            | [b'x', b'o', b'x', b'b' | b'p' | b'a' | b'r', b'-', ..]
            | [b'd', b'p', b'l', b'_', ..]
    );
    if known_prefix {
        return true;
    }
    b.len() == 20
        && matches!(b, [b'A', b'K' | b'S', b'I', b'A', ..])
        && b[4..]
            .iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

/// Cloud IP-based hostnames such as `ip-10-0-4-192.ec2.internal` or `ip-10-0-4-192`.
fn is_ip_hostname(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("ip-") else {
        return false;
    };
    let host_part = rest.split('.').next().unwrap_or(rest);
    let mut parts = host_part.split('-');
    let mut count = 0usize;
    for part in &mut parts {
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count == 4
}

/// Long Base64/Base64URL blob (24+ chars) without normal identifier structure.
fn is_base64_blob(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() < 24 {
        return false;
    }
    if !b
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'_' | b'-'))
    {
        return false;
    }
    // Reject structured snake_case or dotted paths that happen to be long.
    if text.contains("::") || text.contains('.') {
        return false;
    }
    let has_padding = text.ends_with('=') && b.len().is_multiple_of(4);
    let has_upper = b.iter().any(u8::is_ascii_uppercase);
    let has_lower = b.iter().any(u8::is_ascii_lowercase);
    let has_digit = b.iter().any(u8::is_ascii_digit);
    let has_b64_punct = b.iter().any(|&c| matches!(c, b'+' | b'/'));
    if has_padding && has_upper && has_lower {
        return true;
    }
    if (has_b64_punct || (has_upper && has_lower && has_digit))
        && shannon_entropy(b) >= 4.2
        && class_transitions(b) >= 6
    {
        return true;
    }
    false
}

/// Returns `true` if `text` is a bare IPv4 address (with optional `:port`),
/// IPv6 address, or MAC address.
#[must_use]
pub fn is_network_address(text: &str) -> bool {
    is_ipv4_or_host_port(text) || is_mac_address(text) || is_ipv6(text)
}

/// IPv4 address `a.b.c.d` or `a.b.c.d:port`.
fn is_ipv4_or_host_port(text: &str) -> bool {
    let (ip, port) = match text.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (text, None),
    };
    if let Some(p) = port
        && (p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let mut octets = 0usize;
    for part in ip.split('.') {
        if part.is_empty()
            || part.len() > 3
            || !part.bytes().all(|b| b.is_ascii_digit())
            || part.parse::<u16>().is_err_and(|_| true)
            || part.parse::<u16>().is_ok_and(|v| v > 255)
        {
            return false;
        }
        octets += 1;
    }
    octets == 4
}

/// MAC address (`aa:bb:cc:dd:ee:ff` or `aa-bb-cc-dd-ee-ff`).
fn is_mac_address(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() != 17 {
        return false;
    }
    let sep = b[2];
    if !matches!(sep, b':' | b'-') {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if idx % 3 == 2 {
            if ch != sep {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Basic IPv6 address (`fe80::1`, `2001:db8::8a2e:370:7334`).
fn is_ipv6(text: &str) -> bool {
    if !text.contains(':') || text.len() < 3 || text.len() > 39 {
        return false;
    }
    let colons = text.bytes().filter(|&b| b == b':').count();
    if colons < 2 {
        return false;
    }
    // Avoid matching Rust `::` paths (`std::mem::drop`): an IPv6 address only
    // contains hex digits and colons, and at least one group must contain a
    // digit or `::` at start/end.
    text.bytes().all(|b| b.is_ascii_hexdigit() || b == b':')
        && text.bytes().any(|b| b.is_ascii_digit())
}

/// Returns `true` if `text` is a standalone boilerplate word (log level,
/// isolated HTTP verb, health/metrics path, or generic log stopword).
#[must_use]
pub fn is_boilerplate(text: &str) -> bool {
    let trimmed = text.strip_prefix('/').unwrap_or(text);
    let len = trimmed.len();
    if len == 0 || len > 16 || !trimmed.is_ascii() {
        return false;
    }
    let mut buf = [0u8; 16];
    for (dst, &src) in buf.iter_mut().zip(trimmed.as_bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    let Ok(lower) = std::str::from_utf8(&buf[..len]) else {
        return false;
    };
    BOILERPLATE_WORDS.binary_search(&lower).is_ok()
}

/// Returns `true` if `span` sits inside a URL query-string value such as
/// `?token=sk_live_99a8b7c6d5e4f3&sig=8f9e2a1b`.
///
/// Bounded backward byte scan: strictly `O(1)` per token.
#[must_use]
pub fn is_url_query_token(input: &str, span: Span) -> bool {
    const MAX_BACKSCAN: usize = 512;
    let bytes = input.as_bytes();
    if span.start == 0 || span.start > bytes.len() {
        return false;
    }
    let floor = span.start.saturating_sub(MAX_BACKSCAN);
    let mut i = span.start;
    let mut saw_eq = false;
    while i > floor {
        i -= 1;
        let b = bytes[i];
        if b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'<' | b'>' | b'(' | b'[') {
            return false;
        }
        if b == b'=' {
            saw_eq = true;
        } else if b == b'?' {
            return saw_eq;
        }
    }
    false
}

/// Shannon entropy of `bytes` in bits per byte.
#[must_use]
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    #[allow(clippy::cast_precision_loss)]
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Counts transitions between ASCII character classes (digit, lower, upper,
/// other) across `bytes`.
#[must_use]
pub fn class_transitions(bytes: &[u8]) -> usize {
    const fn cls(b: u8) -> u8 {
        if b.is_ascii_digit() {
            0
        } else if b.is_ascii_lowercase() {
            1
        } else if b.is_ascii_uppercase() {
            2
        } else {
            3
        }
    }
    bytes.windows(2).filter(|w| cls(w[0]) != cls(w[1])).count()
}

/// Rejects random-looking alphanumeric strings using Shannon entropy and
/// character-class transition density.
#[must_use]
pub fn is_high_entropy_string(text: &str) -> bool {
    // Check underscore-delimited segments individually for trailing random hex/id
    // payloads (e.g. `tok_99a8b7c6d5e4f3` or `req_a8f3k9m2p5q7`).
    if text.contains('_') {
        for seg in text.split('_') {
            if is_random_alnum_segment(seg) {
                return true;
            }
        }
        return false;
    }
    if text.contains('-') {
        // Standalone random segments in a hyphenated token (not a valid workload
        // prefix, which is stripped beforehand).
        let parts: Vec<&str> = text.split('-').collect();
        if parts.iter().any(|seg| is_random_alnum_segment(seg)) {
            return true;
        }
        return false;
    }
    is_random_alnum_segment(text)
}

/// Returns `true` if a single unsegmented alphanumeric token looks randomly
/// generated rather than a human-authored identifier.
fn is_random_alnum_segment(seg: &str) -> bool {
    let b = seg.as_bytes();
    if b.len() < 5 || !b.iter().all(u8::is_ascii_alphanumeric) {
        return false;
    }
    let digits = b.iter().filter(|c| c.is_ascii_digit()).count();
    let lowers = b.iter().filter(|c| c.is_ascii_lowercase()).count();
    let uppers = b.iter().filter(|c| c.is_ascii_uppercase()).count();
    let letters = lowers + uppers;

    // Must mix digits and letters to be treated as random alnum entropy noise;
    // pure-letter words are handled by casing/stopword rules.
    if digits == 0 || letters == 0 {
        return false;
    }
    let transitions = class_transitions(b);

    // Short K8s/pod random suffixes like `x9k2p`, `m4n8q`, `7f9b8c6d5`:
    // lowercase + digits only, 5..=9 chars, with rapid digit/letter switching.
    if (5..=9).contains(&b.len()) && uppers == 0 && digits >= 2 && lowers >= 2 && transitions >= 3 {
        return true;
    }

    // Medium/long mixed-digit alphanumeric strings (10+ chars): check Shannon
    // entropy + transition count.
    if b.len() >= 10 {
        let h = shannon_entropy(b);
        if digits >= 2 && letters >= 2 && transitions >= 4 && h >= 3.3 {
            return true;
        }
        // Long base62/random IDs with mixed case + digits.
        #[allow(clippy::cast_precision_loss)]
        let ratio = transitions as f64 / b.len() as f64;
        if b.len() >= 16 && uppers >= 2 && lowers >= 2 && digits >= 2 && h >= 3.8 && ratio >= 0.30 {
            return true;
        }
    }

    false
}

/// Returns `true` if `seg` looks like a Kubernetes ReplicaSet template hash
/// (8..=10 lowercase alnum chars containing both digits and letters).
fn is_k8s_rs_hash(seg: &str) -> bool {
    let b = seg.as_bytes();
    (8..=10).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter().any(u8::is_ascii_digit)
        && b.iter().any(u8::is_ascii_lowercase)
}

/// Returns `true` if `seg` looks like a Kubernetes 5-character generated pod
/// suffix (e.g. `x9k2p`, `m4n8q`).
fn is_k8s_pod_hash(seg: &str) -> bool {
    let b = seg.as_bytes();
    b.len() == 5
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter().any(u8::is_ascii_digit)
        && b.iter().any(u8::is_ascii_lowercase)
}

/// Matches a standalone `<rs_hash>-<pod_hash>` fragment such as `7f9b8c6d5-x9k2p`.
fn is_standalone_k8s_suffix(text: &str) -> bool {
    let Some((a, b)) = text.split_once('-') else {
        return false;
    };
    is_k8s_rs_hash(a) && is_k8s_pod_hash(b)
}

/// Strips a dynamic Kubernetes ReplicaSet + Pod suffix (and optional trailing
/// `_<namespace>`, e.g. `payment-worker-7f9b8c6d5-x9k2p_prod`) and returns the
/// exact workload prefix slice (`"payment-worker"`).
#[must_use]
pub fn strip_k8s_pod_suffix(text: &str) -> Option<&str> {
    // Allow optional `_<namespace>` at the end (seen in kubelet logs like
    // `payment-worker-7f9b8c6d5-x9k2p_prod`).
    let without_ns = match text.rfind('_') {
        Some(idx) if idx > 0 => {
            let ns = text.get(idx + 1..)?;
            if !ns.is_empty()
                && ns
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                text.get(..idx)?
            } else {
                text
            }
        }
        _ => text,
    };

    // Split off the trailing `-<pod_hash>`.
    let (before_pod, pod_hash) = without_ns.rsplit_once('-')?;
    if !is_k8s_pod_hash(pod_hash) {
        return None;
    }

    // Split off `-<rs_hash>` for Deployment pods (`<workload>-<rs>-<pod>`).
    let workload = if let Some((before_rs, rs_hash)) = before_pod.rsplit_once('-')
        && is_k8s_rs_hash(rs_hash)
    {
        before_rs
    } else {
        return None;
    };

    if workload.len() >= 2
        && workload
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_lowercase)
        && workload
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        text.get(..workload.len())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boilerplate_table_is_sorted_and_lowercase() {
        assert!(BOILERPLATE_WORDS.windows(2).all(|w| w[0] < w[1]));
        assert!(
            BOILERPLATE_WORDS
                .iter()
                .all(|w| w.bytes().all(|b| !b.is_ascii_uppercase()))
        );
    }

    #[test]
    fn temporal_and_metric_noise_is_detected() {
        for noise in [
            "2026-12-24",
            "2026-12-24T20:14:02.418Z",
            "20:30:01",
            "1765648392441",
            "1.4ms",
            "3000ms",
            "30.001s",
            "0.002s",
            "45.2MB",
            "128KiB",
            "18432",
            "99.9%",
        ] {
            assert!(is_temporal_or_metric(noise), "{noise:?}");
        }
        for keep in ["HTTP/2.0", "TLSv1.3", "E0382", "OOMKilled", "fsync"] {
            assert!(!is_temporal_or_metric(keep), "{keep:?}");
        }
    }

    #[test]
    fn ephemeral_ids_and_secrets_are_detected() {
        for noise in [
            "550e8400-e29b-41d4-a716-446655440000",
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "4bf92f3577b34da6a3ce929d0e0e4736",
            "00f067aa0ba902b7",
            "9f8e7d6c5b4a3210fedcba98765432109f8e7d6c5b4a3210fedcba9876543210",
            "a1b2c3d4e5f678901234567890abcdef12345678",
            "8f9e2a1b",
            "0x55a9c8f1b240",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "sk_live_99a8b7c6d5e4f3",
            "ip-10-0-4-192.ec2.internal",
            "7f9b8c6d5-x9k2p",
        ] {
            assert!(is_ephemeral_id(noise), "{noise:?}");
        }
        for keep in [
            "CVE-2024-3094",
            "E0382",
            "ABCDEF",
            "unique_violation",
            "payment-worker",
            "scratee-core",
        ] {
            assert!(!is_ephemeral_id(keep), "{keep:?}");
        }
    }

    #[test]
    fn k8s_pod_suffixes_normalize_to_workload_prefix() {
        assert_eq!(
            strip_k8s_pod_suffix("payment-worker-7f9b8c6d5-x9k2p"),
            Some("payment-worker")
        );
        assert_eq!(
            strip_k8s_pod_suffix("payment-worker-7f9b8c6d5-x9k2p_prod"),
            Some("payment-worker")
        );
        assert_eq!(
            strip_k8s_pod_suffix("ingestor-api-5c4d3b2a1-m4n8q"),
            Some("ingestor-api")
        );
        assert_eq!(strip_k8s_pod_suffix("ledger-sync"), None);
        assert_eq!(strip_k8s_pod_suffix("scratee-core"), None);
    }

    #[test]
    fn network_addresses_are_detected_and_toggleable() {
        for addr in [
            "192.168.1.44",
            "203.0.113.88",
            "10.96.0.1:443",
            "10.0.2.15:8080",
            "00:1a:2b:3c:4d:5e",
            "fe80::1",
        ] {
            assert!(is_network_address(addr), "{addr:?}");
        }
        assert!(!is_network_address("std::mem::drop"));
        assert!(!is_network_address("999.1.1.1"));

        let default_cfg = FilterConfig::default();
        assert!(NoiseFilter::is_noise(
            "192.168.1.44",
            "192.168.1.44",
            Span::new(0, 12),
            &default_cfg
        ));
        let keep_net = FilterConfig {
            include_network_addresses: true,
            ..FilterConfig::default()
        };
        assert!(!NoiseFilter::is_noise(
            "192.168.1.44",
            "192.168.1.44",
            Span::new(0, 12),
            &keep_net
        ));
    }

    #[test]
    fn high_entropy_filter_rejects_random_tokens_and_keeps_identifiers() {
        for noise in [
            "x9k2p",
            "m4n8q",
            "7f9b8c6d5",
            "tok_99a8b7c6d5e4f3",
            "a8f3k9m2p5q7",
        ] {
            assert!(is_high_entropy_string(noise), "{noise:?}");
        }
        for keep in [
            "retryWithBackoff",
            "max_retry_count",
            "sync_ledger_state",
            "unique_violation",
            "OOMKilled",
            "BM25",
            "UTF8",
            "queue_depth_3",
            "RAG_197",
            "LedgerSync1",
        ] {
            assert!(!is_high_entropy_string(keep), "{keep:?}");
        }
    }

    #[test]
    fn url_query_tokens_are_detected() {
        let input = "POST /v1/webhooks/stripe?token=sk_live_99a8b7c6d5e4f3&sig=8f9e2a1b HTTP/2.0";
        let start_tok = input.find("sk_live_99a8b7c6d5e4f3").unwrap_or(0);
        let start_sig = input.find("8f9e2a1b").unwrap_or(0);
        let start_http = input.find("HTTP").unwrap_or(0);
        assert!(is_url_query_token(
            input,
            Span::new(start_tok, start_tok + "sk_live_99a8b7c6d5e4f3".len())
        ));
        assert!(is_url_query_token(
            input,
            Span::new(start_sig, start_sig + "8f9e2a1b".len())
        ));
        assert!(!is_url_query_token(
            input,
            Span::new(start_http, start_http + 4)
        ));
    }

    #[test]
    fn disabled_config_passes_everything() {
        let disabled = FilterConfig::disabled();
        assert!(!NoiseFilter::is_noise(
            "2026-12-24T20:14:02.418Z",
            "2026-12-24T20:14:02.418Z",
            Span::new(0, 24),
            &disabled
        ));
        assert!(!NoiseFilter::is_high_entropy_noise("x9k2p", &disabled));
        assert_eq!(
            NoiseFilter::normalize_k8s_pod_suffix("payment-worker-7f9b8c6d5-x9k2p", &disabled),
            None
        );
    }
}
