// SCRATEE landing page and local WebAssembly workbench.
//
// Extraction runs in this tab: the only network requests are same-origin static
// assets (the compiled WASM binary and optional sample PDF). Zero bytes of user
// documents leave the browser.

const WASM_MODULE = './wasm/scratee_wasm.js';
// Bump on every release so browsers drop cached immutable .wasm payloads.
const WASM_VERSION = '0.2.1';
const SAMPLE_PDF_URL = './samples/sample-spec.pdf';
const MAX_FILE_BYTES = 10 * 1024 * 1024;
const MAX_HIGHLIGHT_BYTES = 2 * 1024 * 1024;
const MAX_TOP_K = 1_000_000;
const COPY_FLASH_MS = 1500;

const TEXT_EXTS = new Set(['md', 'mdx', 'txt']);
const LOG_EXTS = new Set(['log']);
const ALL_KINDS = [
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
const KIND_SET = new Set(ALL_KINDS);

const IS_MAC = /Mac|iPhone|iPad|iPod/i.test(
  (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || navigator.userAgent,
);

const SAMPLE_MD = [
  '# L2 Settlement Spec: v0.3',
  '',
  '## Fee market & transport',
  '',
  'Base fees follow EIP-1559 and ERC-20 transfers follow RFC-9110 over HTTP/2.0 and TLSv1.3.',
  'The café relay → mainnet bridge settles every batch in USDC, and the BFT committee signs each `state_root`.',
  '',
  '## Security advisory',
  '',
  'Patch CVE-2024-3094 (CWE-79) and RUSTSEC-2024-0384 in `@org/webhook-parser`. Under load the relay returns',
  '`ERR_CONNECTION_RESET`; clients should call `retryWithBackoff()`, tune `net.ipv4.tcp_keepalive_time`, and',
  'build with `cargo build --release`.',
  '',
  '```rust',
  'fn verify(root: &StateRoot) -> Result<(), SyncError> {',
  '    std::mem::drop(root.clone());',
  '    Ok(())',
  '}',
  '```',
  '',
  'Naïve résumé · 東京 → 🚀: multi-byte UTF-8 never shifts a byte span. RAG pipelines index',
  'BM25 sparse scores alongside vectors.',
  '',
].join('\n');

const SAMPLE_NOISE = [
  '2026-12-24T20:14:02.418Z INFO GET /healthz 200 OK 1.4ms 45.2MB 99.9% trace_id=550e8400-e29b-41d4-a716-446655440000',
  '2026-12-24T20:14:02.990Z WARN token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U addr=0x55a9c8f1b240 host=192.168.1.44',
  '2026-12-24T20:14:03.112Z ERROR pod/payment-worker-7f9b8c6d5-x9k2p hit OOMKilled (exitCode=137) after No space left on device on WAL segment',
  '2026-12-24T20:14:03.405Z ERROR psycopg2.errors.UniqueViolation SQLSTATE 23505 on connection pool via HTTP/2.0 502 and TLSv1.3',
  '2026-12-24T20:14:03.810Z ERROR RUSTSEC-2024-0384 (OSV-2023-1234) in @org/pkg: run cargo build --release with -Xmx4g and net.ipv4.tcp_keepalive_time',
  '',
].join('\n');

const ESC = '\u001b';
const INFO = `${ESC}[36mINFO${ESC}[0m`;
const WARN = `${ESC}[33mWARN${ESC}[0m`;
const SAMPLE_LOG = [
  'Started by GitHub push by octocat (build 8c1d6e2f-0b4a-4c7e-9a51-2f8e7d6c5b4a)',
  '[Pipeline] Start of Pipeline',
  '[Pipeline] node',
  'Running on ci-runner-07 in /var/lib/jenkins/workspace/checkout-web',
  '[Pipeline] stage (Install)',
  `2026-12-13T17:51:58.004Z ${INFO} + npm ci --no-audit`,
  `2026-12-13T17:51:59.310Z ${WARN} npm warn deprecated inflight@1.0.6: This module is not supported`,
  `2026-12-13T17:51:59.312Z ${WARN} npm warn deprecated glob@7.2.3: Glob versions prior to v9 are no longer supported`,
  `2026-12-13T17:52:04.551Z ${INFO} added 1287 packages in 3s`,
  `2026-12-13T17:52:04.702Z ${INFO} cache saved for key node-modules-3f2a1b9c`,
  '[Pipeline] stage (Build)',
  `2026-12-13T17:52:04.990Z ${INFO} + next build`,
  `2026-12-13T17:52:05.002Z ${INFO} Creating an optimized production build ...`,
  `2026-12-13T17:52:08.417Z ${INFO} Compiled client and server bundles in 3.4s`,
  `2026-12-13T17:52:08.420Z ${INFO} Linting and checking validity of types ...`,
  `2026-12-13T17:52:09.874Z ${ESC}[31mFailed to compile.${ESC}[39m`,
  `2026-12-13T17:52:09.875Z ./src/lib/payments.ts:42:7 ${ESC}[31mType error${ESC}[39m: TS2322: Type 'string | undefined' is not assignable to type 'string'.`,
  `2026-12-13T17:52:10.010Z ${ESC}[1m${ESC}[31m✖${ESC}[39m${ESC}[22m build failed → exit code 1 (commit 3f2a1b9c4d5e6f708192a3b4c5d6e7f809a1b2c3)`,
  '[Pipeline] stage (Preview runtime logs)',
  `2026-12-13T17:53:10.002Z ${INFO} GET /api/health 200 in 3ms`,
  '{"timestamp":"2026-12-13T17:53:11.120Z","level":"info","message":"GET /api/cart 200 in 41ms","trace_id":"0af7651916cd43dd8448eb211c80319c"}',
  `2026-12-13T17:53:11.502Z ${INFO} GET /api/health 200 in 2ms`,
  `2026-12-13T17:53:11.933Z ${INFO} GET /api/products 200 in 18ms`,
  `2026-12-13T17:53:12.004Z ${INFO} GET /api/health 200 in 2ms`,
  '{"timestamp":"2026-12-13T17:53:12.441Z","level":"error","message":"fetch failed: ERR_CONNECTION_RESET","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","edge_location":"SJC","stack":"TypeError: fetch failed\\n    at async getPaymentIntent (/var/task/.next/server/app/api/checkout/route.js:1:2203)"}',
  '{"outcome":"exception","scriptName":"edge-router","exceptions":[{"name":"Error","message":"Network connection lost: ECONNREFUSED"}],"logs":[{"message":["upstream timed out: ETIMEDOUT"],"level":"error"}],"rayId":"8f2c1a9b3d4e5f60-SJC"}',
  `2026-12-13T17:53:13.010Z ${INFO} GET /api/health 200 in 2ms`,
  `2026-12-13T17:53:13.512Z ${INFO} GET /api/products 200 in 16ms`,
  `2026-12-13T17:53:14.004Z ${INFO} GET /api/health 200 in 3ms`,
  `2026-12-13T17:53:14.488Z ${WARN} slow request: GET /api/checkout took 2210ms`,
  `2026-12-13T17:53:15.002Z ${INFO} GET /api/health 200 in 2ms`,
  `2026-12-13T17:53:15.507Z ${INFO} GET /api/products 200 in 17ms`,
  `2026-12-13T17:53:16.001Z ${INFO} GET /api/health 200 in 2ms`,
  `Dec 13 17:54:02 ip-10-0-3-7 kubelet[1123]: Container api in pod checkout-7d9f8 was ${ESC}[1mOOMKilled${ESC}[0m (exit code 137, signal SIGKILL)`,
  'Dec 13 17:54:05 ip-10-0-3-7 kubelet[1123]: Back-off restarting failed container; pod status CrashLoopBackOff',
  'Exception in thread "main" java.lang.NullPointerException at com.acme.billing.InvoiceService.render(InvoiceService.java:88)',
  'See https://vercel.com/acme/checkout/deployments for details. Advisory CVE-2026-18421 (CWE-79) applies.',
  '##[error]Process completed with exit code 1.',
  '',
].join('\n');

const LOAD_HELP =
  'Could not load ./wasm/scratee_wasm.js.\n' +
  'Build with apps/web/build-wasm.sh and serve apps/web over HTTP (python3 -m http.server 8080 -d apps/web). Opening via file:// is blocked by browsers.';

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8');

const $ = (id) => document.getElementById(id);
const els = {
  versionBadge: $('version-badge'),
  wasmState: $('wasm-state'),
  wasmStateText: $('wasm-state-text'),
  profilePill: $('profile-pill'),
  kbdHint: $('kbd-hint'),
  modeTabs: $('mode-tabs'),
  drop: $('drop'),
  file: $('file'),
  paste: $('paste'),
  sampleLog: $('sample-log'),
  sampleNoise: $('sample-noise'),
  sampleMd: $('sample-md'),
  samplePdf: $('sample-pdf'),
  profiles: [...document.querySelectorAll('input[name="profile"]')],
  profileHint: $('profile-hint'),
  focus: $('focus'),
  focusWrap: $('focus-wrap'),
  focusHint: $('focus-hint'),
  includeFixes: $('include-fixes'),
  fixesWrap: $('fixes-wrap'),
  topk: $('topk'),
  run: $('run'),
  copy: $('copy'),
  download: $('download'),
  clear: $('clear'),
  filterSummary: $('filter-summary'),
  fcEnabled: $('fc-enabled'),
  fcTemporal: $('fc-temporal'),
  fcEphemeral: $('fc-ephemeral'),
  fcEntropy: $('fc-entropy'),
  fcK8s: $('fc-k8s'),
  fcBoilerplate: $('fc-boilerplate'),
  fcNetwork: $('fc-network'),
  fcReset: $('fc-reset'),
  fcDisableAll: $('fc-disable-all'),
  scanWarning: $('scan-warning'),
  error: $('error'),
  statusMain: $('status-main'),
  output: $('output'),
  outStats: $('out-stats'),
  viewTabs: $('view-tabs'),
  viewHighlight: $('view-highlight'),
  remCount: $('rem-count'),
  remEmpty: $('rem-empty'),
  remList: $('rem-list'),
  summaryEmpty: $('summary-empty'),
  summaryWrap: $('summary-wrap'),
  summaryBody: $('summary-body'),
  lastCol: $('last-col'),
  tags: $('tags'),
  tagsList: $('tags-list'),
  kindLegend: $('kind-legend'),
  highlightEmpty: $('highlight-empty'),
  highlighted: $('highlighted'),
  json: $('json'),
  playground: $('pg'),
};

let wasm = null;
let worker = null;
const workerPending = new Map();
let defaultFilterCfg = {
  enabled: true,
  filter_temporal_and_metrics: true,
  filter_ephemeral_ids: true,
  filter_high_entropy: true,
  normalize_k8s_pod_suffixes: true,
  filter_boilerplate: true,
  include_network_addresses: false,
};
let source = null;
let current = null;
let runSeq = 0;
let mode = 'paste';
let busy = false;
let activeKinds = new Set(ALL_KINDS);

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ESCAPES[c]);

function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

const fmtMs = (ms) => `${ms.toFixed(2)} ms`;
const extOf = (name) => (name.includes('.') ? name.split('.').pop().toLowerCase() : '');
const plural = (n, word, pluralWord = `${word}s`) => `${n} ${n === 1 ? word : pluralWord}`;
const nextPaint = () => new Promise((resolve) => requestAnimationFrame(() => setTimeout(resolve, 0)));

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.className = 'sr-only';
    document.body.append(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch { ok = false; }
    ta.remove();
    return ok;
  }
}

function flashButton(btn, ok, label) {
  const text = btn.querySelector('.btn-label') || btn;
  text.textContent = ok ? 'Copied' : 'Copy failed';
  btn.classList.toggle('copied', ok);
  btn.classList.toggle('copy-failed', !ok);
  clearTimeout(btn._flash);
  btn._flash = setTimeout(() => {
    text.textContent = label;
    btn.classList.remove('copied', 'copy-failed');
  }, COPY_FLASH_MS);
}

// ---------------------------------------------------------------------------
// Accessible Tabs (roving tabindex, arrow keys, Home/End)
// ---------------------------------------------------------------------------

function setupTabs(tablist, onSelect) {
  const tabs = [...tablist.querySelectorAll('[role="tab"]')];
  const isDisabled = (t) => t.getAttribute('aria-disabled') === 'true';
  const selectedTab = () => tabs.find((t) => t.getAttribute('aria-selected') === 'true');

  function select(tab, focus = false) {
    if (!tab || isDisabled(tab)) return;
    for (const t of tabs) {
      const selected = t === tab;
      t.setAttribute('aria-selected', String(selected));
      t.tabIndex = selected ? 0 : -1;
      const panel = document.getElementById(t.getAttribute('aria-controls'));
      if (panel) panel.hidden = !selected;
    }
    if (focus) tab.focus();
    if (onSelect) onSelect(tab);
  }

  tablist.addEventListener('click', (e) => {
    const tab = e.target.closest('[role="tab"]');
    if (tab && tabs.includes(tab)) select(tab);
  });

  tablist.addEventListener('keydown', (e) => {
    const enabled = tabs.filter((t) => !isDisabled(t));
    const i = enabled.indexOf(document.activeElement);
    if (i < 0) return;
    let next = null;
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') next = enabled[(i + 1) % enabled.length];
    else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') next = enabled[(i - 1 + enabled.length) % enabled.length];
    else if (e.key === 'Home') next = enabled[0];
    else if (e.key === 'End') next = enabled[enabled.length - 1];
    if (next) {
      e.preventDefault();
      select(next, true);
    }
  });

  return {
    select: (id, focus = false) => select(document.getElementById(id), focus),
    selected: selectedTab,
  };
}

const modeTabs = setupTabs(els.modeTabs, (tab) => {
  mode = tab.id === 'mode-paste' ? 'paste' : 'upload';
  updateButtons();
});
const viewTabs = setupTabs(els.viewTabs);
setupTabs($('hero-tabs'));
setupTabs($('qs-tabs'));

// ---------------------------------------------------------------------------
// FilterConfig State
// ---------------------------------------------------------------------------

function readFilterConfig() {
  return {
    enabled: els.fcEnabled.checked,
    filter_temporal_and_metrics: els.fcTemporal.checked,
    filter_ephemeral_ids: els.fcEphemeral.checked,
    filter_high_entropy: els.fcEntropy.checked,
    normalize_k8s_pod_suffixes: els.fcK8s.checked,
    filter_boilerplate: els.fcBoilerplate.checked,
    include_network_addresses: els.fcNetwork.checked,
  };
}

function writeFilterConfig(cfg) {
  els.fcEnabled.checked = Boolean(cfg.enabled);
  els.fcTemporal.checked = Boolean(cfg.filter_temporal_and_metrics);
  els.fcEphemeral.checked = Boolean(cfg.filter_ephemeral_ids);
  els.fcEntropy.checked = Boolean(cfg.filter_high_entropy);
  els.fcK8s.checked = Boolean(cfg.normalize_k8s_pod_suffixes);
  els.fcBoilerplate.checked = Boolean(cfg.filter_boilerplate);
  els.fcNetwork.checked = Boolean(cfg.include_network_addresses);
  updateFilterSummary();
}

function updateFilterSummary() {
  const cfg = readFilterConfig();
  const subBoxes = [els.fcTemporal, els.fcEphemeral, els.fcEntropy, els.fcK8s, els.fcBoilerplate, els.fcNetwork];
  for (const box of subBoxes) box.disabled = !cfg.enabled;
  if (!cfg.enabled) {
    els.filterSummary.textContent = 'disabled (raw unfiltered)';
    return;
  }
  const activeCount = [
    cfg.filter_temporal_and_metrics,
    cfg.filter_ephemeral_ids,
    cfg.filter_high_entropy,
    cfg.normalize_k8s_pod_suffixes,
    cfg.filter_boilerplate,
    !cfg.include_network_addresses,
  ].filter(Boolean).length;
  els.filterSummary.textContent = `${activeCount}/6 noise guards active`;
}

// ---------------------------------------------------------------------------
// Status, Banners & Controls
// ---------------------------------------------------------------------------

function setStatus(parts) {
  els.statusMain.replaceChildren();
  for (const p of parts) {
    const span = document.createElement('span');
    if (p.badge) {
      span.className = 'status-badge';
      span.textContent = p.badge;
      els.statusMain.append(span);
      continue;
    }
    if (p.label) {
      const b = document.createElement('b');
      b.textContent = `${p.label} `;
      span.append(b);
    }
    const value = document.createElement('span');
    value.textContent = p.text;
    if (p.cls) value.className = p.cls;
    span.append(value);
    els.statusMain.append(span);
  }
}

function showError(message) {
  els.error.textContent = message;
  els.error.hidden = !message;
}

function showPdfNotes(summary) {
  const notes = summary ? summary.warnings || [] : [];
  const scanned = Boolean(summary && summary.is_likely_scanned);
  els.scanWarning.replaceChildren();
  if (scanned) {
    const strong = document.createElement('strong');
    strong.textContent = 'Likely a scanned PDF. ';
    els.scanWarning.append(
      strong,
      'This PDF has little or no extractable text (probably image-only). SCRATEE does no OCR, so few or no terms were found.',
    );
  } else if (notes.length) {
    const strong = document.createElement('strong');
    strong.textContent = 'Note: ';
    els.scanWarning.append(strong, notes.join(' · '));
  }
  els.scanWarning.hidden = !scanned && !notes.length;
}

const PROFILE_HINTS = {
  'default-tech': 'Markdown and plain text: headings, inline code, fenced blocks, and 11 term kinds.',
  logs: 'Strips ANSI escapes, timestamps, UUIDs, and SHAs; unwraps NDJSON payloads.',
};

const selectedProfile = () => (els.profiles.find((r) => r.checked) || els.profiles[0]).value;

function setProfile(value) {
  for (const r of els.profiles) r.checked = r.value === value;
  els.profileHint.textContent = PROFILE_HINTS[value] || '';
}

function focusApplies() {
  if (mode === 'paste') return selectedProfile() === 'logs';
  const uploaded = source && (source.origin === 'file' || source.kind === 'pdf');
  return !uploaded || source.kind === 'log';
}

function activeProfile() {
  if (mode === 'paste') return selectedProfile();
  const uploaded = source && (source.origin === 'file' || source.kind === 'pdf');
  if (uploaded) return source.kind === 'log' ? 'logs' : 'default-tech';
  if (source && source.kind === 'log') return 'logs';
  return els.focus.checked && !els.focus.disabled ? 'logs' : 'default-tech';
}

function updateButtons() {
  const ready = Boolean(wasm || worker) && !busy;
  const focusOn = focusApplies();
  els.focus.disabled = !focusOn;
  els.focusWrap.classList.toggle('disabled', !focusOn);
  els.focusHint.textContent = focusOn ? 'logs only' : 'needs logs profile or .log file';
  els.sampleLog.disabled = !ready;
  els.sampleNoise.disabled = !ready;
  els.sampleMd.disabled = !ready;
  els.samplePdf.disabled = !ready;
  els.drop.classList.toggle('disabled', !ready);
  els.run.disabled = !ready || (mode === 'upload' && !(source && source.origin === 'file'));
  els.run.textContent = mode === 'upload' && source && source.origin === 'file' ? 'Run Again' : 'Run';
  els.copy.disabled = !current || busy;
  els.download.disabled = !current || busy;
  els.clear.disabled = busy || (!current && !source && !els.paste.value && els.error.hidden);

  const profile = activeProfile();
  els.profilePill.textContent = profile;
  els.profilePill.classList.toggle('is-logs', profile === 'logs');
}

function setWasmState(state, text) {
  els.wasmState.classList.toggle('is-ready', state === 'ready');
  els.wasmState.classList.toggle('is-error', state === 'error');
  els.wasmStateText.textContent = text;
}

function renderKbdHint() {
  const key = document.createElement('kbd');
  key.textContent = IS_MAC ? 'Cmd' : 'Ctrl';
  const enter = document.createElement('kbd');
  enter.textContent = 'Enter';
  els.kbdHint.replaceChildren(key, ' + ', enter);
}

function flashOutputBorder() {
  els.output.classList.remove('flash');
  void els.output.offsetWidth;
  els.output.classList.add('flash');
  clearTimeout(els.output._flashTimer);
  els.output._flashTimer = setTimeout(() => els.output.classList.remove('flash'), 450);
}

// ---------------------------------------------------------------------------
// Extraction
// ---------------------------------------------------------------------------

function readTopK() {
  const raw = els.topk.value.trim();
  if (raw === '') return { value: undefined };
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0 || n > MAX_TOP_K) {
    return { error: `top_k must be a whole number from 0 to ${MAX_TOP_K.toLocaleString('en-US')}, or empty for all terms.` };
  }
  return { value: n };
}

function runInWorker(payload) {
  return new Promise((resolve, reject) => {
    workerPending.set(payload.id, { resolve, reject });
    worker.postMessage({ type: 'extract', ...payload });
  });
}

async function run(src) {
  if ((!wasm && !worker) || !src) return;
  const topK = readTopK();
  els.topk.setAttribute('aria-invalid', String(Boolean(topK.error)));
  if (topK.error) {
    showError(topK.error);
    updateButtons();
    return;
  }

  const id = ++runSeq;
  source = src;
  busy = true;
  showError('');
  showPdfNotes(null);
  updateButtons();
  setStatus([
    { label: 'Source', text: src.label },
    { label: 'Type', text: src.typeLabel },
    { label: 'Size', text: fmtBytes(src.size) },
    { text: 'Extracting...' },
  ]);
  await nextPaint();
  if (id !== runSeq) return;

  try {
    const focus = els.focus.checked;
    const includeFixes = els.includeFixes.checked;
    const filterCfg = readFilterConfig();
    let result;
    let ms;
    let normalized;
    let noiseSuppressed = null;

    if (worker) {
      const resp = await runInWorker({
        id,
        kind: src.kind,
        text: src.kind === 'pdf' ? undefined : src.text,
        bytes: src.kind === 'pdf' ? src.bytes : undefined,
        topK: topK.value,
        focusFailures: focus,
        filterConfig: filterCfg,
        includeFixes,
      });
      if (id !== runSeq) return;
      result = resp.result;
      ms = resp.ms;
      normalized = resp.normalized;
      noiseSuppressed = resp.noiseSuppressed;
    } else {
      const t0 = performance.now();
      if (src.kind === 'pdf') {
        result = wasm.extract_pdf(src.bytes, topK.value);
      } else if (src.kind === 'log') {
        result = wasm.extract_log_with_options
          ? wasm.extract_log_with_options(src.text, topK.value, focus, filterCfg, includeFixes)
          : wasm.extract_log(src.text, topK.value, focus);
      } else {
        result = wasm.extract_with_options
          ? wasm.extract_with_options(src.text, topK.value, filterCfg, includeFixes)
          : wasm.extract(src.text, topK.value);
      }
      ms = performance.now() - t0;
      normalized = src.kind === 'log' ? wasm.normalize_log(src.text, focus) : undefined;
      if (
        src.kind !== 'pdf' &&
        filterCfg.enabled &&
        typeof src.text === 'string' &&
        src.text.length <= 256 * 1024 &&
        wasm.extract_with_options &&
        wasm.extract_log_with_options
      ) {
        const disabled = {
          enabled: false,
          filter_temporal_and_metrics: false,
          filter_ephemeral_ids: false,
          filter_high_entropy: false,
          normalize_k8s_pod_suffixes: false,
          filter_boilerplate: false,
          include_network_addresses: true,
        };
        const raw = src.kind === 'log'
          ? wasm.extract_log_with_options(src.text, undefined, focus, disabled, false)
          : wasm.extract_with_options(src.text, undefined, disabled, false);
        const kept = src.kind === 'log'
          ? wasm.extract_log_with_options(src.text, undefined, focus, filterCfg, false)
          : wasm.extract_with_options(src.text, undefined, filterCfg, false);
        noiseSuppressed = Math.max(0, (raw.terms?.length || 0) - (kept.terms?.length || 0));
      }
    }
    current = { source: src, result, ms, normalized, noiseSuppressed };
    render();
  } catch (err) {
    if (id !== runSeq) return;
    current = null;
    clearOutput();
    setStatus([{ text: 'Ready. Drop a file, paste text, or choose a sample.' }]);
    showError(`${src.label}: ${err && err.message ? err.message : String(err)}`);
  } finally {
    if (id === runSeq) {
      busy = false;
      updateButtons();
    }
  }
}

function textSource(text, label, origin, typeLabel = 'Markdown / text') {
  return { kind: 'text', origin, label, typeLabel, size: encoder.encode(text).length, text };
}

function logSource(text, label, origin) {
  return { ...textSource(text, label, origin, 'Log'), kind: 'log' };
}

async function handleFile(file) {
  if ((!wasm && !worker) || !file) return;
  els.file.value = '';
  const ext = extOf(file.name);
  const isPdf = ext === 'pdf' || (!ext && file.type === 'application/pdf');
  const isLog = LOG_EXTS.has(ext);
  const isText = TEXT_EXTS.has(ext);

  if (!isPdf && !isText && !isLog) {
    showError(`Unsupported file type "${ext ? `.${ext}` : file.name}". Use .md, .mdx, .txt, .log, or .pdf.`);
    updateButtons();
    return;
  }
  if (file.size > MAX_FILE_BYTES) {
    showError(`${file.name} is ${fmtBytes(file.size)}. The workbench limit is 10 MB so the browser tab stays responsive.`);
    updateButtons();
    return;
  }

  modeTabs.select('mode-upload');
  try {
    if (isPdf) {
      const bytes = new Uint8Array(await file.arrayBuffer());
      await run({ kind: 'pdf', origin: 'file', label: file.name, typeLabel: 'PDF', size: file.size, bytes });
    } else if (isLog) {
      await run({ ...logSource(await file.text(), file.name, 'file'), size: file.size });
    } else {
      const text = await file.text();
      await run({ ...textSource(text, file.name, 'file', ext === 'txt' ? 'Plain text' : 'Markdown'), size: file.size });
    }
  } catch (err) {
    showError(`Could not read ${file.name}: ${err && err.message ? err.message : String(err)}`);
    updateButtons();
  }
}

function runPaste() {
  const text = els.paste.value;
  if (!text.trim()) {
    showError('Paste a log, Markdown, or plain text first, or load one of the sample buttons.');
    els.paste.focus();
    updateButtons();
    return;
  }
  run(selectedProfile() === 'logs' ? logSource(text, 'Pasted log', 'paste') : textSource(text, 'Pasted text', 'paste'));
}

async function runSamplePdf() {
  if (!wasm && !worker) return;
  try {
    const res = await fetch(SAMPLE_PDF_URL, { cache: 'force-cache' });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const bytes = new Uint8Array(await res.arrayBuffer());
    modeTabs.select('mode-upload');
    await run({ kind: 'pdf', origin: 'sample', label: 'sample-spec.pdf', typeLabel: 'PDF', size: bytes.length, bytes });
  } catch (err) {
    showError(`Sample PDF not found at ${SAMPLE_PDF_URL} (${err.message}).`);
    updateButtons();
  }
}

function runCurrent() {
  if (els.run.disabled) return;
  if (mode === 'paste') runPaste();
  else if (source && source.origin === 'file') run(source);
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

function clearOutput() {
  els.summaryBody.replaceChildren();
  els.summaryWrap.hidden = true;
  els.summaryEmpty.hidden = false;
  els.summaryEmpty.textContent = 'Run an extraction to inspect ranked terms.';
  els.tags.hidden = true;
  els.tagsList.replaceChildren();
  els.remCount.textContent = '0';
  els.remList.replaceChildren();
  els.remList.hidden = true;
  els.remEmpty.hidden = false;
  els.highlighted.hidden = true;
  els.highlighted.replaceChildren();
  els.highlightEmpty.hidden = false;
  els.highlightEmpty.textContent = 'Highlighting is available for pasted text, Markdown/text, and log files.';
  const note = document.getElementById('highlight-note');
  if (note) note.remove();
  els.json.value = '';
  els.outStats.textContent = '';
  setHighlightEnabled(true);
}

function setHighlightEnabled(enabled) {
  els.viewHighlight.setAttribute('aria-disabled', String(!enabled));
  els.viewHighlight.title = enabled ? '' : 'PDF spans index per-page normalized text; highlighting applies to Markdown, text, and logs.';
  if (!enabled && viewTabs.selected() === els.viewHighlight) viewTabs.select('view-summary');
}

function getRemediationsMap(result, terms) {
  if (result && result.remediations && typeof result.remediations === 'object') {
    return result.remediations;
  }
  // For PDFs when Include Fixes is enabled, look up summary terms directly.
  if (els.includeFixes.checked && wasm && wasm.lookup_remediation && Array.isArray(terms)) {
    const out = {};
    for (const t of terms) {
      if (out[t.term]) continue;
      try {
        const hint = wasm.lookup_remediation(t.term, t.kind);
        if (hint) out[t.term] = hint;
      } catch { /* skip unknown */ }
    }
    return out;
  }
  return {};
}

function render() {
  if (!current) return clearOutput();
  const { source: src, result, ms } = current;
  const isPdf = src.kind === 'pdf';
  const isLog = src.kind === 'log';
  const terms = isPdf ? result.summary.terms : result.terms;
  const tags = isPdf ? result.summary.metadata_tags : result.metadata_tags;
  const remediations = getRemediationsMap(result, terms);
  const remEntries = Object.entries(remediations);

  let typeLabel = src.typeLabel;
  if (isPdf) typeLabel = `PDF · ${plural(result.summary.total_pages, 'page')} (${result.summary.pages_with_text} with text)`;
  else if (isLog) typeLabel = `Log · ${result.profile} profile`;

  const parts = [
    { label: 'Source', text: src.label },
    { label: 'Type', text: typeLabel },
    { label: 'Size', text: fmtBytes(src.size) },
    { label: 'Time', text: fmtMs(ms), cls: 'ok' },
    { label: 'Terms', text: String(terms.length) },
  ];
  if (isLog) {
    const reduced = result.processed_lines < result.total_lines;
    parts.push(
      { label: 'Lines', text: `${result.processed_lines}/${result.total_lines}`, cls: reduced ? 'reduced' : '' },
      { label: 'NDJSON', text: String(result.json_lines_detected) },
    );
    if (result.ansi_stripped) parts.push({ badge: 'ANSI stripped' });
  }
  if (remEntries.length) parts.push({ label: 'Fixes', text: String(remEntries.length), cls: 'ok' });
  if (typeof current.noiseSuppressed === 'number' && current.noiseSuppressed > 0) {
    parts.push({ badge: `${current.noiseSuppressed} noise terms filtered` });
  }

  setStatus(parts);
  showPdfNotes(isPdf ? result.summary : null);
  els.outStats.textContent = `${plural(terms.length, 'term')} · ${plural(remEntries.length, 'fix', 'fixes')} · ${fmtMs(ms)}`;
  els.remCount.textContent = String(remEntries.length);

  renderSummary(terms, isPdf ? 'pdf' : isLog ? 'log' : 'text', remediations);
  renderRemediations(remEntries, terms);
  renderTags(tags);
  els.json.value = JSON.stringify(result, null, 2);
  els.json.scrollTop = 0;

  setHighlightEnabled(!isPdf);
  if (isPdf) {
    els.highlighted.hidden = true;
    els.highlightEmpty.hidden = false;
    els.highlightEmpty.textContent = 'PDF spans index each page’s normalized text. Inspect Summary or Pretty JSON for page citations.';
  } else {
    renderHighlightPanel();
  }
  flashOutputBorder();
}

function renderSummary(terms, format, remediations) {
  const isPdf = format === 'pdf';
  const isLog = format === 'log';
  els.lastCol.textContent = isPdf ? 'Pages' : isLog ? 'Lines' : 'Spans';
  els.summaryBody.replaceChildren();
  if (!terms.length) {
    els.summaryWrap.hidden = true;
    els.summaryEmpty.hidden = false;
    els.summaryEmpty.textContent = 'No technical terms matched with the current settings.';
    return;
  }
  els.summaryEmpty.hidden = true;
  els.summaryWrap.hidden = false;

  const frag = document.createDocumentFragment();
  terms.forEach((t, i) => {
    const tr = document.createElement('tr');
    tr.className = 'term-row';

    const rank = document.createElement('td');
    rank.className = 'num rank';
    rank.textContent = String(i + 1);

    const termCell = document.createElement('td');
    termCell.className = 'term';
    termCell.append(document.createTextNode(t.term));

    const hint = remediations[t.term];
    let fixRow = null;
    if (hint) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'fix-toggle';
      btn.textContent = 'Fix';
      btn.setAttribute('aria-expanded', 'false');
      termCell.append(btn);

      fixRow = document.createElement('tr');
      fixRow.className = 'fix-row';
      fixRow.hidden = true;
      const td = document.createElement('td');
      td.colSpan = 7;
      const box = document.createElement('div');
      box.className = 'fix-inline';

      const causeLine = document.createElement('div');
      const cb = document.createElement('strong');
      cb.textContent = 'Cause: ';
      causeLine.append(cb, hint.cause);

      const fixLine = document.createElement('div');
      const fb = document.createElement('strong');
      fb.textContent = 'Fix: ';
      fixLine.append(fb, hint.fix);

      box.append(causeLine, fixLine);
      if (hint.verify_cmd) {
        const cmdWrap = document.createElement('div');
        cmdWrap.className = 'rem-cmd-wrap';
        const code = document.createElement('code');
        code.className = 'mono';
        code.textContent = hint.verify_cmd;
        const copyBtn = document.createElement('button');
        copyBtn.type = 'button';
        copyBtn.className = 'btn btn-sm btn-copy';
        copyBtn.innerHTML = '<span class="btn-label">Copy cmd</span>';
        copyBtn.addEventListener('click', async () => {
          flashButton(copyBtn, await copyText(hint.verify_cmd), 'Copy cmd');
        });
        cmdWrap.append(code, copyBtn);
        box.append(cmdWrap);
      }
      td.append(box);
      fixRow.append(td);

      btn.addEventListener('click', () => {
        const open = fixRow.hidden;
        fixRow.hidden = !open;
        btn.setAttribute('aria-expanded', String(open));
      });
    }

    const kind = document.createElement('td');
    const badge = document.createElement('span');
    badge.className = KIND_SET.has(t.kind) ? `kind kind-${t.kind}` : 'kind';
    badge.textContent = t.kind;
    kind.append(badge);

    const score = document.createElement('td');
    score.className = 'num';
    const scoreWrap = document.createElement('span');
    scoreWrap.className = 'score';
    const bar = document.createElement('span');
    bar.className = 'score-bar';
    bar.setAttribute('aria-hidden', 'true');
    const fill = document.createElement('i');
    fill.style.width = `${Math.max(0, Math.min(1, t.score)) * 100}%`;
    bar.append(fill);
    scoreWrap.append(bar, document.createTextNode(t.score.toFixed(3)));
    score.append(scoreWrap);

    const signal = document.createElement('td');
    signal.className = 'num';
    signal.textContent = typeof t.signal_score === 'number' ? t.signal_score.toFixed(2) : '-';

    const count = document.createElement('td');
    count.className = 'num';
    count.textContent = String(t.count);

    const where = document.createElement('td');
    where.className = 'where';
    if (isPdf) {
      where.textContent = `p. ${t.pages.join(', ')}`;
    } else if (isLog) {
      const shown = t.lines.slice(0, 3).join(', ');
      const more = t.lines.length > 3 ? ` +${t.lines.length - 3}` : '';
      where.textContent = `L${shown}${more}`;
    } else {
      const shown = t.spans.slice(0, 2).map((s) => `${s.start}–${s.end}`).join(', ');
      const more = t.spans.length > 2 ? ` +${t.spans.length - 2}` : '';
      where.textContent = `${t.spans.length} · ${shown}${more}`;
    }

    tr.append(rank, termCell, kind, score, signal, count, where);
    frag.append(tr);
    if (fixRow) frag.append(fixRow);
  });
  els.summaryBody.append(frag);
  els.summaryWrap.parentElement.scrollTop = 0;
}

function renderRemediations(remEntries, terms) {
  els.remList.replaceChildren();
  if (!remEntries.length) {
    els.remList.hidden = true;
    els.remEmpty.hidden = false;
    return;
  }
  els.remEmpty.hidden = true;
  els.remList.hidden = false;

  const kindByTerm = new Map(terms.map((t) => [t.term, t.kind]));
  const frag = document.createDocumentFragment();
  for (const [term, hint] of remEntries) {
    const card = document.createElement('article');
    card.className = 'rem-card';

    const head = document.createElement('div');
    head.className = 'rem-head';
    const title = document.createElement('span');
    title.className = 'rem-term';
    title.textContent = term;
    head.append(title);
    const kind = kindByTerm.get(term);
    if (kind && KIND_SET.has(kind)) {
      const badge = document.createElement('span');
      badge.className = `kind kind-${kind}`;
      badge.textContent = kind;
      head.append(badge);
    }

    const cause = document.createElement('p');
    cause.className = 'rem-line';
    const cb = document.createElement('strong');
    cb.textContent = 'Cause: ';
    cause.append(cb, hint.cause);

    const fix = document.createElement('p');
    fix.className = 'rem-line';
    const fb = document.createElement('strong');
    fb.textContent = 'Fix: ';
    fix.append(fb, hint.fix);

    card.append(head, cause, fix);

    if (hint.verify_cmd) {
      const cmdWrap = document.createElement('div');
      cmdWrap.className = 'rem-cmd-wrap';
      const code = document.createElement('code');
      code.className = 'mono';
      code.textContent = hint.verify_cmd;
      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'btn btn-sm btn-copy';
      copyBtn.innerHTML = '<span class="btn-label">Copy</span>';
      copyBtn.addEventListener('click', async () => {
        flashButton(copyBtn, await copyText(hint.verify_cmd), 'Copy');
      });
      cmdWrap.append(code, copyBtn);
      card.append(cmdWrap);
    }
    frag.append(card);
  }
  els.remList.append(frag);
}

function renderTags(tags) {
  els.tagsList.replaceChildren();
  els.tags.hidden = !tags.length;
  for (const tag of tags) {
    const chip = document.createElement('span');
    chip.className = 'tag';
    chip.textContent = tag;
    els.tagsList.append(chip);
  }
}

function buildKindLegend() {
  els.kindLegend.replaceChildren();
  for (const kind of ALL_KINDS) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `kind kind-${kind} legend-btn`;
    btn.textContent = kind;
    btn.dataset.kind = kind;
    btn.setAttribute('aria-pressed', 'true');
    btn.title = `Toggle ${kind} highlights`;
    btn.addEventListener('click', () => {
      if (activeKinds.has(kind)) activeKinds.delete(kind);
      else activeKinds.add(kind);
      btn.setAttribute('aria-pressed', String(activeKinds.has(kind)));
      renderHighlightPanel();
    });
    els.kindLegend.append(btn);
  }
}

function highlightHtml(text, terms) {
  const bytes = encoder.encode(text);
  const marks = [];
  for (const t of terms) {
    if (!KIND_SET.has(t.kind) || !activeKinds.has(t.kind)) continue;
    for (const s of t.spans) {
      marks.push({ start: s.start, end: s.end, kind: t.kind, normalized: t.normalized });
    }
  }
  marks.sort((a, b) => a.start - b.start || b.end - a.end);

  const out = [];
  let pos = 0;
  let shown = 0;
  let verified = 0;
  for (const m of marks) {
    if (m.start < pos || m.end > bytes.length || m.end <= m.start) continue;
    const slice = decoder.decode(bytes.subarray(m.start, m.end));
    const lower = m.kind === 'acronym' ? slice.toLowerCase().replaceAll('.', '') : slice.toLowerCase();
    if (lower === m.normalized || slice.toLowerCase().startsWith(m.normalized)) verified++;
    out.push(escapeHtml(decoder.decode(bytes.subarray(pos, m.start))));
    out.push(
      `<mark class="k-${m.kind}" title="${escapeHtml(`${m.kind} · bytes ${m.start}..${m.end}`)}">${escapeHtml(slice)}</mark>`,
    );
    pos = m.end;
    shown++;
  }
  out.push(escapeHtml(decoder.decode(bytes.subarray(pos))));
  return { html: out.join(''), shown, verified };
}

function renderHighlightPanel() {
  if (!current || current.source.kind === 'pdf') return;
  const isLog = current.source.kind === 'log';
  const text = isLog ? (current.normalized || '') : current.source.text;
  const caption = isLog
    ? 'Normalized log text (ANSI escapes, timestamps, IDs, and JSON keys removed): spans index these UTF-8 bytes.'
    : '';
  const old = document.getElementById('highlight-note');
  if (old) old.remove();

  const size = encoder.encode(text).length;
  if (size > MAX_HIGHLIGHT_BYTES) {
    els.highlighted.hidden = true;
    els.highlightEmpty.hidden = false;
    els.highlightEmpty.textContent = `Input is ${fmtBytes(size)}; highlighting is capped at ${fmtBytes(MAX_HIGHLIGHT_BYTES)}.`;
    return;
  }

  const { html, shown, verified } = highlightHtml(text, current.result.terms);
  els.highlighted.innerHTML = html;
  els.highlighted.hidden = false;
  els.highlightEmpty.hidden = true;

  const note = document.createElement('p');
  note.id = 'highlight-note';
  note.className = 'highlight-note mono tnum';
  const check = shown === 0
    ? 'No spans match active kind filters.'
    : `✓ ${plural(shown, 'span')} sliced from UTF-8 bytes (${verified}/${shown} verified). Click kind chips above to filter.`;
  note.textContent = caption ? `${caption} ${check}` : check;
  els.highlighted.before(note);
}

// ---------------------------------------------------------------------------
// Event Wiring
// ---------------------------------------------------------------------------

els.drop.addEventListener('click', () => els.file.click());
els.drop.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault();
    els.file.click();
  }
});
els.file.addEventListener('change', () => handleFile(els.file.files && els.file.files[0]));

const hasFiles = (e) => Boolean(e.dataTransfer && [...e.dataTransfer.types].includes('Files'));
let dragDepth = 0;
els.playground.addEventListener('dragenter', (e) => {
  if (!hasFiles(e)) return;
  e.preventDefault();
  dragDepth++;
  if (mode !== 'upload' && wasm && !busy) modeTabs.select('mode-upload');
  els.drop.classList.add('over');
});
els.playground.addEventListener('dragleave', (e) => {
  if (!hasFiles(e)) return;
  dragDepth = Math.max(0, dragDepth - 1);
  if (!dragDepth) els.drop.classList.remove('over');
});
els.playground.addEventListener('drop', async (e) => {
  if (!hasFiles(e)) return;
  e.preventDefault();
  dragDepth = 0;
  els.drop.classList.remove('over');
  const files = e.dataTransfer.files;
  if (!files.length || busy) return;
  await handleFile(files[0]);
});
for (const ev of ['dragover', 'drop']) {
  window.addEventListener(ev, (e) => {
    if (hasFiles(e)) e.preventDefault();
  });
}

els.run.addEventListener('click', runCurrent);
els.playground.addEventListener('keydown', (e) => {
  if (e.key !== 'Enter' || !(e.metaKey || e.ctrlKey) || e.isComposing) return;
  e.preventDefault();
  runCurrent();
});
els.paste.addEventListener('input', updateButtons);

function loadSampleLog() {
  setProfile('logs');
  modeTabs.select('mode-paste');
  els.paste.value = SAMPLE_LOG;
  run(logSource(SAMPLE_LOG, 'CI + K8s sample log', 'sample'));
}

els.sampleLog.addEventListener('click', loadSampleLog);
els.sampleNoise.addEventListener('click', () => {
  setProfile('logs');
  modeTabs.select('mode-paste');
  els.paste.value = SAMPLE_NOISE;
  run(logSource(SAMPLE_NOISE, 'Noise filter stress test', 'sample'));
});
els.sampleMd.addEventListener('click', () => {
  setProfile('default-tech');
  modeTabs.select('mode-paste');
  els.paste.value = SAMPLE_MD;
  run(textSource(SAMPLE_MD, 'L2 spec Markdown', 'sample'));
});
els.samplePdf.addEventListener('click', runSamplePdf);

els.focus.addEventListener('change', () => {
  updateButtons();
  if (source && current && source.kind === 'log') run(source);
});
els.includeFixes.addEventListener('change', () => {
  if (source && current) run(source);
});

for (const radio of els.profiles) {
  radio.addEventListener('change', () => {
    setProfile(selectedProfile());
    updateButtons();
    const fromPaste = source && source.origin !== 'file' && source.kind !== 'pdf';
    if (mode === 'paste' && current && fromPaste && els.paste.value.trim() && !busy) runPaste();
  });
}

for (const box of [els.fcEnabled, els.fcTemporal, els.fcEphemeral, els.fcEntropy, els.fcK8s, els.fcBoilerplate, els.fcNetwork]) {
  box.addEventListener('change', () => {
    updateFilterSummary();
    if (source && current && source.kind !== 'pdf') run(source);
  });
}

els.fcReset.addEventListener('click', () => {
  writeFilterConfig(defaultFilterCfg);
  if (source && current && source.kind !== 'pdf') run(source);
});
els.fcDisableAll.addEventListener('click', () => {
  writeFilterConfig({
    enabled: false,
    filter_temporal_and_metrics: false,
    filter_ephemeral_ids: false,
    filter_high_entropy: false,
    normalize_k8s_pod_suffixes: false,
    filter_boilerplate: false,
    include_network_addresses: true,
  });
  if (source && current && source.kind !== 'pdf') run(source);
});

let topkTimer = 0;
els.topk.addEventListener('input', () => {
  clearTimeout(topkTimer);
  topkTimer = setTimeout(() => {
    if (source && current) run(source);
    else {
      const { error } = readTopK();
      els.topk.setAttribute('aria-invalid', String(Boolean(error)));
      showError(error || '');
      updateButtons();
    }
  }, 260);
});

els.copy.addEventListener('click', async () => {
  if (!current) return;
  flashButton(els.copy, await copyText(JSON.stringify(current.result, null, 2)), 'Copy JSON');
});

els.download.addEventListener('click', () => {
  if (!current) return;
  const blob = new Blob([`${JSON.stringify(current.result, null, 2)}\n`], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'scratee-result.json';
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

els.clear.addEventListener('click', () => {
  runSeq++;
  clearTimeout(topkTimer);
  busy = false;
  source = null;
  current = null;
  els.file.value = '';
  els.paste.value = '';
  els.topk.removeAttribute('aria-invalid');
  showError('');
  showPdfNotes(null);
  clearOutput();
  setStatus([{ text: wasm ? 'Ready. Drop a file, paste text, or load a sample.' : 'WebAssembly unavailable.' }]);
  updateButtons();
});

for (const btn of document.querySelectorAll('.copy-code')) {
  btn.addEventListener('click', async () => {
    const target = document.getElementById(btn.dataset.copy);
    if (target) flashButton(btn, await copyText(target.textContent), 'Copy');
  });
}

// ---------------------------------------------------------------------------
// URL Hash Deep-Links (#preset=log|noise|md|pdf & #tab=summary|remediations|highlight|json)
// ---------------------------------------------------------------------------

function applyInitialPresetFromHash() {
  const raw = window.location.hash.replace(/^#/, '');
  const params = new URLSearchParams(raw.includes('=') ? raw : '');
  const tab = params.get('tab');
  const tabMap = {
    summary: 'view-summary',
    remediations: 'view-remediations',
    highlight: 'view-highlight',
    json: 'view-json',
  };
  if (tab && tabMap[tab]) viewTabs.select(tabMap[tab]);

  const preset = params.get('preset');
  if (preset === 'noise') {
    setProfile('logs');
    modeTabs.select('mode-paste');
    els.paste.value = SAMPLE_NOISE;
    run(logSource(SAMPLE_NOISE, 'Noise filter stress test', 'sample'));
    return;
  }
  if (preset === 'md') {
    setProfile('default-tech');
    modeTabs.select('mode-paste');
    els.paste.value = SAMPLE_MD;
    run(textSource(SAMPLE_MD, 'L2 spec Markdown', 'sample'));
    return;
  }
  if (preset === 'pdf') {
    runSamplePdf();
    return;
  }
  loadSampleLog();
}

window.addEventListener('hashchange', () => {
  if (wasm || worker) applyInitialPresetFromHash();
});

// ---------------------------------------------------------------------------
// Same-origin Crate Download Stats (./data/crate-stats.json)
// ---------------------------------------------------------------------------

async function loadCrateStats() {
  const meta = $('crate-stats-meta');
  if (!meta) return;
  try {
    const res = await fetch('./data/crate-stats.json', { cache: 'no-cache' });
    if (!res.ok) return;
    const data = await res.json();
    const fmt = (n) => Number(n).toLocaleString('en-US');
    for (const c of data.crates || []) {
      const dlEl = document.querySelector(`[data-crate-dl="${c.name}"]`);
      const subEl = document.querySelector(`[data-crate-sub="${c.name}"]`);
      if (dlEl && typeof c.downloads === 'number') {
        dlEl.textContent = `${fmt(c.downloads)} downloads`;
      }
      if (subEl && typeof c.recent_downloads === 'number') {
        const ver = c.version ? `v${c.version} · ` : '';
        subEl.textContent = `${ver}${fmt(c.recent_downloads)} in last 90 days`;
      }
    }
    const pieces = [];
    if (typeof data.total_crate_downloads === 'number') {
      pieces.push(`Total crates.io: ${fmt(data.total_crate_downloads)}`);
    }
    if (typeof data.github_release_downloads === 'number') {
      pieces.push(`GitHub Release archives: ${fmt(data.github_release_downloads)}`);
    }
    if (data.updated_at) {
      pieces.push(`Updated ${data.updated_at}`);
    } else {
      pieces.push('Run GitHub Action "Update Crate Install Stats" to sync live crates.io counts');
    }
    const left = document.createElement('span');
    left.textContent = pieces.join(' · ');
    const right = document.createElement('span');
    right.innerHTML = 'Same-origin snapshot: <a href="./data/crate-stats.json">data/crate-stats.json</a>';
    meta.replaceChildren(left, right);
  } catch {
    // Keep static fallback markup if stats file is unavailable.
  }
}

// ---------------------------------------------------------------------------
// Load WebAssembly (module Web Worker with main-thread fallback)
// ---------------------------------------------------------------------------

async function loadWasmMainThread() {
  const mod = await import(WASM_MODULE);
  await mod.default({
    module_or_path: new URL(`./wasm/scratee_wasm_bg.wasm?v=${WASM_VERSION}`, document.baseURI),
  });
  wasm = {
    extract: mod.extract,
    extract_with_options: mod.extract_with_options,
    extract_pdf: mod.extract_pdf,
    extract_log: mod.extract_log,
    extract_log_with_options: mod.extract_log_with_options,
    normalize_log: mod.normalize_log,
    lookup_remediation: mod.lookup_remediation,
    default_filter_config: mod.default_filter_config,
    term_kinds: mod.term_kinds,
    version: mod.version,
  };
  if (typeof wasm.default_filter_config === 'function') {
    defaultFilterCfg = wasm.default_filter_config();
    writeFilterConfig(defaultFilterCfg);
  }
  const v = String(wasm.version() || '').trim();
  if (v) els.versionBadge.textContent = `v${v}`;
  setWasmState('ready', 'WASM Ready');
  updateButtons();
  applyInitialPresetFromHash();
}

async function loadWasm() {
  setWasmState('', 'Loading WASM');
  const wasmUrl = new URL(`./wasm/scratee_wasm_bg.wasm?v=${WASM_VERSION}`, document.baseURI);
  if (typeof Worker !== 'undefined') {
    try {
      let wasmModule = null;
      if (typeof WebAssembly.compileStreaming === 'function') {
        try {
          wasmModule = await WebAssembly.compileStreaming(fetch(wasmUrl));
        } catch {
          const res = await fetch(wasmUrl);
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          wasmModule = await WebAssembly.compile(await res.arrayBuffer());
        }
      }
      const w = new Worker(new URL('./scratee.worker.js', document.baseURI), { type: 'module' });
      const initInfo = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          w.terminate();
          reject(new Error('Worker init timed out'));
        }, 15000);
        const cleanup = () => {
          clearTimeout(timer);
          w.removeEventListener('message', onMessage);
          w.removeEventListener('error', onError);
        };
        const onMessage = (e) => {
          const msg = e.data;
          if (!msg) return;
          if (msg.type === 'ready') {
            cleanup();
            resolve(msg);
          } else if (msg.type === 'init-error') {
            cleanup();
            reject(new Error(msg.error || 'Worker WASM init failed'));
          }
        };
        const onError = (err) => {
          cleanup();
          reject(new Error(err.message || 'Worker failed to start'));
        };
        w.addEventListener('message', onMessage);
        w.addEventListener('error', onError);
        w.postMessage({ type: 'init', wasmModule });
      });

      worker = w;
      worker.addEventListener('message', (e) => {
        const msg = e.data;
        if (!msg || typeof msg.id === 'undefined') return;
        const pending = workerPending.get(msg.id);
        if (!pending) return;
        workerPending.delete(msg.id);
        if (msg.type === 'result') pending.resolve(msg);
        else pending.reject(new Error(msg.error || 'Worker extraction failed'));
      });

      if (initInfo.defaultFilterConfig) {
        defaultFilterCfg = initInfo.defaultFilterConfig;
        writeFilterConfig(defaultFilterCfg);
      }
      if (initInfo.version) els.versionBadge.textContent = `v${initInfo.version}`;
      setWasmState('ready', 'WASM Ready (Worker)');
      updateButtons();
      applyInitialPresetFromHash();
      return;
    } catch {
      worker = null;
    }
  }

  try {
    await loadWasmMainThread();
  } catch (err) {
    wasm = null;
    setWasmState('error', 'WASM unavailable');
    setStatus([{ label: 'Error', text: 'WebAssembly module failed to load.' }]);
    showError(`${LOAD_HELP}${err && err.message ? `\n(${err.message})` : ''}`);
    updateButtons();
  }
}

renderKbdHint();
buildKindLegend();
setProfile(selectedProfile());
updateFilterSummary();
clearOutput();
updateButtons();
loadCrateStats();
loadWasm();
