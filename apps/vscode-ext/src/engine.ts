/**
 * Typed wrapper around `scratee-wasm` (built with `--target nodejs` into
 * `../wasm`). Kept free of `vscode` imports so it can be tested with plain
 * Node.
 *
 * Shapes mirror `scratee_core::ExtractionResult` and
 * `scratee_log::LogExtractionResult`; all spans are UTF-8 byte offsets.
 */

import * as wasm from '../wasm/scratee_wasm';
import { OffsetRange, utf8SpansToUtf16 } from './utf8';

export type TermKind =
  | 'cve_id'
  | 'standard_id'
  | 'error_code'
  | 'infra_state'
  | 'protocol'
  | 'function_symbol'
  | 'config_key'
  | 'cli_flag'
  | 'identifier'
  | 'acronym'
  | 'technical_phrase';

/** All kinds, in matcher precedence order. */
export const TERM_KINDS: readonly TermKind[] = [
  'cve_id',
  'standard_id',
  'error_code',
  'infra_state',
  'protocol',
  'function_symbol',
  'config_key',
  'cli_flag',
  'identifier',
  'acronym',
  'technical_phrase',
];

export interface FilterConfig {
  enabled: boolean;
  filter_temporal_and_metrics: boolean;
  filter_ephemeral_ids: boolean;
  filter_high_entropy: boolean;
  normalize_k8s_pod_suffixes: boolean;
  filter_boilerplate: boolean;
  include_network_addresses: boolean;
}

export interface RemediationHint {
  cause: string;
  fix: string;
  verify_cmd?: string;
}

export interface Span {
  start: number;
  end: number;
}

export interface ExtractedTerm {
  term: string;
  normalized: string;
  kind: TermKind;
  score: number;
  signal_score?: number;
  count: number;
  /** UTF-8 byte spans into the input text, ascending. */
  spans: Span[];
}

export interface ExtractionResult {
  engine_version: string;
  profile: string;
  input_bytes: number;
  terms: ExtractedTerm[];
  metadata_tags: string[];
  remediations?: Record<string, RemediationHint>;
}

export interface LogTerm extends ExtractedTerm {
  /**
   * 1-indexed input lines with an occurrence. Note: `spans` index the
   * *normalized* log text (see {@link normalizeLog}), not the input.
   */
  lines: number[];
  raw_spans?: Span[];
}

export interface LogExtractionResult {
  engine_version: string;
  profile: string;
  detected_format?: string;
  total_lines: number;
  processed_lines: number;
  json_lines_detected: number;
  ansi_stripped: boolean;
  input_bytes: number;
  normalized_bytes: number;
  terms: LogTerm[];
  metadata_tags: string[];
  remediations?: Record<string, RemediationHint>;
}

export function engineVersion(): string {
  return wasm.version();
}

/** Terms from Markdown or plain text (`default-tech` profile). */
export function extractText(text: string, topK?: number): ExtractionResult {
  return wasm.extract(text, topK ?? null) as ExtractionResult;
}

/** Terms from log text (`logs` profile). */
export function extractLog(text: string, topK: number | undefined, focusFailures: boolean): LogExtractionResult {
  return wasm.extract_log(text, topK ?? null, focusFailures) as LogExtractionResult;
}

/** The normalized log text that {@link extractLog} spans index. */
export function normalizeLog(text: string, focusFailures: boolean): string {
  return wasm.normalize_log(text, focusFailures);
}

/** An occurrence as a UTF-16 range into the extracted text. */
export interface Occurrence extends OffsetRange {
  /**
   * `true` when the range covers the term itself; `false` for a whole-line
   * fallback, which is a jump target but not highlighted.
   */
  exact: boolean;
}

/** Occurrences of each text term, as UTF-16 ranges into `text`. */
export function textOccurrences(text: string, terms: readonly ExtractedTerm[]): Occurrence[][] {
  const all = utf8SpansToUtf16(
    text,
    terms.flatMap((t) => t.spans),
  );
  let k = 0;
  return terms.map((t) => t.spans.map(() => ({ ...all[k++], exact: true })));
}

/**
 * Occurrences of each log term in the *original* log text, as UTF-16
 * ranges.
 *
 * `extract_log` spans index the normalized text (ANSI codes, timestamps,
 * URLs and JSON wrappers removed), and the wasm API exposes no offset map
 * back to the input; it does report each term's 1-indexed source `lines`.
 * So each term is located on those lines by an ASCII-case-insensitive,
 * token-bounded search for its `normalized` form (which is the ASCII
 * lowercase of every occurrence). A line where it cannot be found (for
 * example inside an escaped JSON string) gets one whole-line occurrence with
 * `exact: false`, so jump-to-line still works.
 */
export function logOccurrences(text: string, terms: readonly LogTerm[]): Occurrence[][] {
  const lineStarts = [0];
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) {
    lineStarts.push(i + 1);
  }
  const lowerCache = new Map<number, string>();
  const lineAt = (n: number): { start: number; lower: string } | undefined => {
    if (n < 1 || n > lineStarts.length) return undefined;
    const start = lineStarts[n - 1];
    let lower = lowerCache.get(n);
    if (lower === undefined) {
      let end = n < lineStarts.length ? lineStarts[n] - 1 : text.length;
      if (end > start && text.charCodeAt(end - 1) === 0x0d) end--;
      lower = asciiLower(text.slice(start, end));
      lowerCache.set(n, lower);
    }
    return { start, lower };
  };

  return terms.map((term) => {
    const out: Occurrence[] = [];
    const needle = term.normalized;
    for (const n of term.lines) {
      const line = lineAt(n);
      if (!line) continue;
      let found = false;
      for (let i = line.lower.indexOf(needle); i !== -1 && needle.length > 0; i = line.lower.indexOf(needle, i)) {
        if (isTokenBoundary(line.lower, i, needle)) {
          out.push({ start: line.start + i, end: line.start + i + needle.length, exact: true });
          found = true;
          i += needle.length;
        } else {
          i += 1;
        }
      }
      if (!found) {
        out.push({ start: line.start, end: line.start + line.lower.length, exact: false });
      }
    }
    return out;
  });
}

/** Compact JSON for an AI prompt: ranked terms without spans, plus tags. */
export function compactJson(result: ExtractionResult | LogExtractionResult): string {
  const terms = result.terms.map((t) => {
    const base = { term: t.term, kind: t.kind, count: t.count, score: Math.round(t.score * 1000) / 1000 };
    return 'lines' in t ? { ...base, lines: (t as LogTerm).lines } : base;
  });
  return JSON.stringify({ terms, metadata_tags: result.metadata_tags });
}

/** Rough token estimate (≈4 characters per token for English and code). */
export function estimateTokens(text: string): number {
  return Math.ceil(text.length / 4);
}

const WORD = /[A-Za-z0-9_]/;

/** `true` unless the match glues onto a neighbouring word character. */
function isTokenBoundary(haystack: string, at: number, needle: string): boolean {
  const before = at > 0 ? haystack[at - 1] : '';
  const after = haystack[at + needle.length] ?? '';
  const startsWord = WORD.test(needle[0]);
  const endsWord = WORD.test(needle[needle.length - 1]);
  return !(startsWord && before && WORD.test(before)) && !(endsWord && after && WORD.test(after));
}

/** Lowercases ASCII letters only, so the length never changes. */
function asciiLower(s: string): string {
  return s.replace(/[A-Z]+/g, (m) => m.toLowerCase());
}
