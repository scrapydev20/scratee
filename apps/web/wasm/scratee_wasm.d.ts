/* tslint:disable */
/* eslint-disable */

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
 * `extract_pdf(bytes, topK?)`: per-page terms and a document summary.
 *
 * # Errors
 *
 * Throws for invalid, corrupted, encrypted or oversized PDFs.
 */
export function extract_pdf(bytes: Uint8Array | number[], top_k?: number | null): any;

/**
 * `normalize_log(text, focusFailures?)`: the normalized log text that the
 * spans of `extract_log` index.
 */
export function normalize_log(text: string, focus_failures?: boolean | null): string;

/**
 * `version()`: the crate version (the workspace version, which is also the
 * `scratee-core` version).
 */
export function version(): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly extract: (a: number, b: number, c: number) => [number, number, number];
    readonly extract_log: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly extract_pdf: (a: number, b: number, c: number) => [number, number, number];
    readonly normalize_log: (a: number, b: number, c: number) => [number, number];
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
