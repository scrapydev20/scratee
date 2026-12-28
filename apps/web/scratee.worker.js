// Module Web Worker for scratee-wasm so large logs and PDFs never block the UI thread.

import initWasm, { initSync } from './wasm/scratee_wasm.js';
import * as scratee from './wasm/scratee_wasm.js';

const WASM_VERSION = '0.2.1';
const MAX_DIFF_BYTES = 256 * 1024;

const DISABLED_FILTER = {
  enabled: false,
  filter_temporal_and_metrics: false,
  filter_ephemeral_ids: false,
  filter_high_entropy: false,
  normalize_k8s_pod_suffixes: false,
  filter_boilerplate: false,
  include_network_addresses: true,
};

let initialized = null;

function ensureInit(wasmModule) {
  if (!initialized) {
    if (wasmModule instanceof WebAssembly.Module) {
      initSync({ module: wasmModule });
      initialized = Promise.resolve();
    } else {
      initialized = initWasm({
        module_or_path: new URL(`./wasm/scratee_wasm_bg.wasm?v=${WASM_VERSION}`, self.location.href),
      });
    }
  }
  return initialized;
}

self.onmessage = async (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== 'object') return;

  if (msg.type === 'init') {
    try {
      await ensureInit(msg.wasmModule);
      self.postMessage({
        type: 'ready',
        version: String(scratee.version() || '').trim(),
        defaultFilterConfig: typeof scratee.default_filter_config === 'function' ? scratee.default_filter_config() : null,
        termKinds: typeof scratee.term_kinds === 'function' ? scratee.term_kinds() : null,
      });
    } catch (err) {
      self.postMessage({
        type: 'init-error',
        error: err && err.message ? err.message : String(err),
      });
    }
    return;
  }

  if (msg.type === 'extract') {
    const { id, kind, text, bytes, topK, focusFailures, filterConfig, includeFixes } = msg;
    try {
      await ensureInit();
      const t0 = performance.now();
      let result;
      if (kind === 'pdf') {
        result = scratee.extract_pdf(new Uint8Array(bytes), topK);
      } else if (kind === 'log') {
        result = typeof scratee.extract_log_with_options === 'function'
          ? scratee.extract_log_with_options(text, topK, focusFailures, filterConfig, includeFixes)
          : scratee.extract_log(text, topK, focusFailures);
      } else {
        result = typeof scratee.extract_with_options === 'function'
          ? scratee.extract_with_options(text, topK, filterConfig, includeFixes)
          : scratee.extract(text, topK);
      }
      const ms = performance.now() - t0;
      const normalized = kind === 'log' ? scratee.normalize_log(text, focusFailures) : undefined;

      // Measure how many unique noisy terms FilterConfig suppressed on inputs <= 256 KB.
      let noiseSuppressed = null;
      if (
        kind !== 'pdf' &&
        filterConfig &&
        filterConfig.enabled &&
        typeof text === 'string' &&
        text.length <= MAX_DIFF_BYTES
      ) {
        try {
          const raw = kind === 'log'
            ? scratee.extract_log_with_options(text, undefined, focusFailures, DISABLED_FILTER, false)
            : scratee.extract_with_options(text, undefined, DISABLED_FILTER, false);
          const filteredAll = kind === 'log'
            ? scratee.extract_log_with_options(text, undefined, focusFailures, filterConfig, false)
            : scratee.extract_with_options(text, undefined, filterConfig, false);
          const rawTerms = raw.terms ? raw.terms.length : 0;
          const keptTerms = filteredAll.terms ? filteredAll.terms.length : 0;
          noiseSuppressed = Math.max(0, rawTerms - keptTerms);
        } catch {
          noiseSuppressed = null;
        }
      }

      self.postMessage({
        type: 'result',
        id,
        result,
        ms,
        normalized,
        noiseSuppressed,
      });
    } catch (err) {
      self.postMessage({
        type: 'error',
        id,
        error: err && err.message ? err.message : String(err),
      });
    }
  }
};
