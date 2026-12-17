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
