/* tslint:disable */
/* eslint-disable */

export type TermKind =
| "cve_id"
| "standard_id"
| "error_code"
| "infra_state"
| "protocol"
| "function_symbol"
| "config_key"
| "cli_flag"
| "identifier"
| "acronym"
| "technical_phrase";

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



/**
 * `default_filter_config()`: the default `FilterConfig` object.
 *
 * # Errors
 *
 * Throws if serialization fails.
 */
export function default_filter_config(): any;

/**
 * `extract(text, topK?)`: terms from Markdown or plain text.
 *
 * # Errors
 *
 * Throws if extraction or serialization fails.
 */
export function extract(text: string, top_k?: number | null): any;

/**
 * `extract_log(text, topK?, focusFailures?)`: terms from CI/CD, build or
 * platform log text. Spans index the text `normalize_log` returns.
 *
 * # Errors
 *
 * Throws if extraction or serialization fails.
 */
export function extract_log(text: string, top_k?: number | null, focus_failures?: boolean | null): any;

/**
 * `extract_log_with_options(text, topK?, focusFailures?, filterConfig?, includeFixes?)`:
 * log extraction with custom `FilterConfig` and optional deduplicated
 * `remediations` (default `true`).
 *
 * # Errors
 *
 * Throws if `filterConfig` is malformed or extraction/serialization fails.
 */
export function extract_log_with_options(text: string, top_k: number | null | undefined, focus_failures: boolean | null | undefined, filter_config: any, include_fixes?: boolean | null): any;

/**
 * `extract_pdf(bytes, topK?)`: per-page terms and a document summary.
 *
 * # Errors
 *
 * Throws for invalid, corrupted, encrypted or oversized PDFs.
 */
export function extract_pdf(bytes: Uint8Array | number[], top_k?: number | null): any;

/**
 * `extract_with_options(text, topK?, filterConfig?, includeFixes?)`:
 * terms from Markdown or plain text with custom `FilterConfig` and optional
 * deduplicated `remediations`.
 *
 * # Errors
 *
 * Throws if `filterConfig` is malformed or extraction/serialization fails.
 */
export function extract_with_options(text: string, top_k: number | null | undefined, filter_config: any, include_fixes?: boolean | null): any;

/**
 * `lookup_remediation(term, kind)`: deterministic remediation hint or `null`.
 *
 * # Errors
 *
 * Throws if `kind` is not a valid `TermKind` name.
 */
export function lookup_remediation(term: string, kind: string): any;

/**
 * `normalize_log(text, focusFailures?)`: the normalized log text that the
 * spans of `extract_log` index.
 */
export function normalize_log(text: string, focus_failures?: boolean | null): string;

/**
 * `term_kinds()`: every `TermKind` name in matcher precedence order.
 *
 * # Errors
 *
 * Throws if serialization fails.
 */
export function term_kinds(): any;

/**
 * `version()`: the crate version (the workspace version, which is also the
 * `scratee-core` version).
 */
export function version(): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly default_filter_config: () => [number, number, number];
    readonly extract: (a: number, b: number, c: number) => [number, number, number];
    readonly extract_log: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly extract_log_with_options: (a: number, b: number, c: number, d: number, e: any, f: number) => [number, number, number];
    readonly extract_pdf: (a: number, b: number, c: number) => [number, number, number];
    readonly extract_with_options: (a: number, b: number, c: number, d: any, e: number) => [number, number, number];
    readonly lookup_remediation: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly normalize_log: (a: number, b: number, c: number) => [number, number];
    readonly term_kinds: () => [number, number, number];
    readonly version: () => [number, number];
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
