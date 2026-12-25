// SCRATEE landing page and WebAssembly playground.
//
// Extraction runs in this tab: the only requests it makes are same-origin
// static files (the WASM module and the optional sample PDF). Nothing is
// ever sent anywhere.
//
// WASM API (crates/scratee-wasm/src/lib.rs):
//   extract(text, topK?)                     -> ExtractionResult
//   extract_pdf(bytes, topK?)                -> PdfExtractionResult
//   extract_log(text, topK?, focusFailures?) -> LogExtractionResult
//   normalize_log(text, focusFailures?)      -> string (the text log spans index)
//   version()                                -> string

const WASM_MODULE = './wasm/scratee_wasm.js';
// Bump with every release: it changes the .wasm URL, so browsers drop the
// year-long cached copy (vercel.json marks /wasm/*.wasm immutable).
const WASM_VERSION = '0.2.1';
const SAMPLE_PDF_URL = './samples/sample-spec.pdf';
const MAX_FILE_BYTES = 10 * 1024 * 1024;
const MAX_HIGHLIGHT_BYTES = 2 * 1024 * 1024;
// scratee-wasm takes top_k as a u32; larger values would wrap around.
const MAX_TOP_K = 1_000_000;
const TEXT_EXTS = new Set(['md', 'mdx', 'txt']);
const LOG_EXTS = new Set(['log']);
const KINDS = new Set([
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
]);
const COPY_FLASH_MS = 1500;

const REDUCED_MOTION = window.matchMedia('(prefers-reduced-motion: reduce)');
const FINE_POINTER = window.matchMedia('(hover: hover) and (pointer: fine)');
const IS_MAC = /Mac|iPhone|iPad|iPod/i.test(
  (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || navigator.userAgent,
);

// Multi-byte characters (é, →, 東京, 🚀, ·) show that spans never drift.
const SAMPLE_MD = [
  '# L2 Settlement Spec: v0.3',
  '',
  '## Fee market',
  '',
  'Base fees follow EIP-1559 and ERC-20 transfers follow RFC-9110. The café relay → mainnet bridge settles every batch in USDC,',
  'and the BFT committee signs each `state_root` before finality.',
  '',
  '## Security advisory',
  '',
  'Patch CVE-2024-3094 (CWE-79) in the webhook parser. Under load the relay returns',
  '`ERR_CONNECTION_RESET`; clients should call `retryWithBackoff()` and cap retries at',
  '`MAX_RETRY_COUNT`.',
  '',
  '```rust',
  'fn verify(root: &StateRoot) -> Result<(), SyncError> {',
  '    std::mem::drop(root.clone());',
  '    Ok(())',
  '}',
  '```',
  '',
  'Naïve résumé · 東京 → 🚀: multi-byte UTF-8 never shifts a span. RAG pipelines index',
  'BM25 sparse scores next to vectors over TLS.',
  '',
].join('\n');

// A failing CI run as it reaches a log drain: Jenkins/GitHub Actions console
// output with ANSI colors, Vercel and Cloudflare NDJSON lines, and a
// Kubernetes event. Timestamps, UUIDs, SHAs, Ray IDs and URLs are noise that
// the normalizer strips. The INFO/WARN lines carry no failure marker, so
// focus_failures drops the ones more than 3 lines from a failure.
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
  'The WebAssembly module could not be loaded from ./wasm/scratee_wasm.js.\n' +
  'Build it with apps/web/build-wasm.sh, then serve apps/web over http ' +
  '(python3 -m http.server 8080 -d apps/web). Opening index.html from file:// will not work.';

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
  sampleMd: $('sample-md'),
  samplePdf: $('sample-pdf'),
  sampleLog: $('sample-log'),
  profiles: [...document.querySelectorAll('input[name="profile"]')],
  profileHint: $('profile-hint'),
  focus: $('focus'),
  focusWrap: $('focus-wrap'),
  focusHint: $('focus-hint'),
  topk: $('topk'),
  run: $('run'),
  copy: $('copy'),
  clear: $('clear'),
  scanWarning: $('scan-warning'),
  error: $('error'),
  statusMain: $('status-main'),
  output: $('output'),
  outStats: $('out-stats'),
  viewTabs: $('view-tabs'),
  viewHighlight: $('view-highlight'),
  summaryEmpty: $('summary-empty'),
  summaryWrap: $('summary-wrap'),
  summaryBody: $('summary-body'),
  lastCol: $('last-col'),
  tags: $('tags'),
  tagsList: $('tags-list'),
  highlightEmpty: $('highlight-empty'),
  highlighted: $('highlighted'),
  json: $('json'),
  playground: document.querySelector('.playground'),
};

/** @type {null | { extract: Function, extract_pdf: Function, extract_log: Function, normalize_log: Function, version: Function }} */
let wasm = null;
/** The last input that was (or is being) extracted. */
let source = null;
/** The last successful run: { source, result, ms, normalized? }. */
let current = null;
let runSeq = 0;
let mode = 'paste';
let busy = false;

// ---------------------------------------------------------------------------
// Small helpers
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
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

/** Resolves after the browser has painted, so status text shows before a synchronous WASM call. */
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

/** Swaps a copy button to an emerald check and "Copied" for 1.5s, then reverts. */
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
// Accessible tabs (roving tabindex, arrow keys, Home/End) with a sliding pill
// ---------------------------------------------------------------------------

function setupTabs(tablist, onSelect) {
  const tabs = [...tablist.querySelectorAll('[role="tab"]')];
  const isDisabled = (t) => t.getAttribute('aria-disabled') === 'true';
  const selectedTab = () => tabs.find((t) => t.getAttribute('aria-selected') === 'true');

  // One absolutely positioned pill per tab group, moved with transform and width.
  const pill = document.createElement('span');
  pill.className = 'tab-pill no-anim';
  pill.setAttribute('aria-hidden', 'true');
  tablist.classList.add('has-pill');
  tablist.prepend(pill);

  function movePill() {
    const tab = selectedTab();
    if (!tab || !tab.offsetWidth) return;
    pill.style.width = `${tab.offsetWidth}px`;
    pill.style.transform = `translateX(${tab.offsetLeft}px)`;
  }

  function select(tab, focus = false) {
    if (!tab || isDisabled(tab)) return;
    for (const t of tabs) {
      const selected = t === tab;
      t.setAttribute('aria-selected', String(selected));
      t.tabIndex = selected ? 0 : -1;
      const panel = document.getElementById(t.getAttribute('aria-controls'));
      if (panel) panel.hidden = !selected;
    }
    movePill();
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

  // Fonts loading or a resize change tab widths: keep the pill on its tab.
  if ('ResizeObserver' in window) {
    const ro = new ResizeObserver(movePill);
    ro.observe(tablist);
    for (const t of tabs) ro.observe(t);
  }
  movePill();
  requestAnimationFrame(() => requestAnimationFrame(() => pill.classList.remove('no-anim')));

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
// Status, banners, toolbar and buttons
// ---------------------------------------------------------------------------

/** Renders status parts with textContent only: file names and errors are untrusted. */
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
  'default-tech': 'Markdown and text: headings, inline code and fenced blocks.',
  logs: 'Strips ANSI codes, timestamps, UUIDs and SHAs; unwraps NDJSON.',
};

const selectedProfile = () => (els.profiles.find((r) => r.checked) || els.profiles[0]).value;

function setProfile(value) {
  for (const r of els.profiles) r.checked = r.value === value;
  els.profileHint.textContent = PROFILE_HINTS[value] || '';
}

/**
 * Whether focus_failures affects the next run: pasted text with the logs
 * profile, or in upload mode a .log file (or no file yet, so it can be set
 * before dropping one).
 */
function focusApplies() {
  if (mode === 'paste') return selectedProfile() === 'logs';
  const uploaded = source && (source.origin === 'file' || source.kind === 'pdf');
  return !uploaded || source.kind === 'log';
}

/**
 * The profile shown in the toolbar pill: logs when the pasted text uses the
 * logs profile, a .log file or the CI log sample is loaded, or Focus
 * Failures is on; otherwise default-tech.
 */
function activeProfile() {
  if (mode === 'paste') return selectedProfile();
  const uploaded = source && (source.origin === 'file' || source.kind === 'pdf');
  if (uploaded) return source.kind === 'log' ? 'logs' : 'default-tech';
  if (source && source.kind === 'log') return 'logs';
  return els.focus.checked && !els.focus.disabled ? 'logs' : 'default-tech';
}

function updateProfilePill() {
  const profile = activeProfile();
  els.profilePill.textContent = profile;
  els.profilePill.classList.toggle('is-logs', profile === 'logs');
}

function updateButtons() {
  const ready = Boolean(wasm) && !busy;
  const focusOn = focusApplies();
  els.focus.disabled = !focusOn;
  els.focusWrap.classList.toggle('disabled', !focusOn);
  els.focusHint.textContent = focusOn ? 'logs only' : 'needs the CI / Platform Logs profile or a .log file';
  els.sampleMd.disabled = !ready;
  els.samplePdf.disabled = !ready;
  els.sampleLog.disabled = !ready;
  els.drop.classList.toggle('disabled', !ready);
  els.run.disabled = !ready || (mode === 'upload' && !(source && source.origin === 'file'));
  els.run.textContent = mode === 'upload' && source && source.origin === 'file' ? 'Run Again' : 'Run Extraction';
  els.copy.disabled = !current || busy;
  els.clear.disabled = busy || (!current && !source && !els.paste.value && els.error.hidden);
  updateProfilePill();
}

function readyStatus() {
  setStatus([{ text: wasm ? 'Ready. Drop a file, paste text, or try a sample.' : 'WebAssembly module not loaded.' }]);
}

/** Toolbar WASM state: '' (loading), 'ready' or 'error'. */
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
  els.kbdHint.title = `Press ${IS_MAC ? 'Cmd' : 'Ctrl'} + Enter inside the playground to run extraction`;
}

/** Pulses the output border cyan; restarts the animation on every run. */
function pulseOutput() {
  if (REDUCED_MOTION.matches) return;
  els.output.classList.remove('pulse');
  void els.output.offsetWidth; // force a reflow so the animation restarts
  els.output.classList.add('pulse');
}
els.output.addEventListener('animationend', () => els.output.classList.remove('pulse'));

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

async function run(src) {
  if (!wasm || !src) return;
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
    const t0 = performance.now();
    let result;
    if (src.kind === 'pdf') result = wasm.extract_pdf(src.bytes, topK.value);
    else if (src.kind === 'log') result = wasm.extract_log(src.text, topK.value, focus);
    else result = wasm.extract(src.text, topK.value);
    const ms = performance.now() - t0;
    // Log spans index the normalized text, so highlight that text.
    const normalized = src.kind === 'log' ? wasm.normalize_log(src.text, focus) : undefined;
    current = { source: src, result, ms, normalized };
    render();
  } catch (err) {
    current = null;
    clearOutput();
    readyStatus();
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
  if (!wasm || !file) return;
  els.file.value = ''; // allow picking the same file again
  const ext = extOf(file.name);
  const isPdf = ext === 'pdf' || (!ext && file.type === 'application/pdf');
  const isLog = LOG_EXTS.has(ext);
  const isText = TEXT_EXTS.has(ext);

  if (!isPdf && !isText && !isLog) {
    showError(`Unsupported file type "${ext ? `.${ext}` : file.name}". Use .md, .mdx, .txt, .log or .pdf.`);
    updateButtons();
    return;
  }
  if (file.size > MAX_FILE_BYTES) {
    showError(`${file.name} is ${fmtBytes(file.size)}. The limit is 10 MB so the tab stays responsive.`);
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
      const typeLabel = ext === 'txt' ? 'Plain text' : 'Markdown';
      await run({ ...textSource(text, file.name, 'file', typeLabel), size: file.size });
    }
  } catch (err) {
    showError(`Could not read ${file.name}: ${err && err.message ? err.message : String(err)}`);
    updateButtons();
  }
}

function runPaste() {
  const text = els.paste.value;
  if (!text.trim()) {
    showError('Paste some Markdown, text or a log first, or try a sample.');
    els.paste.focus();
    updateButtons();
    return;
  }
  run(selectedProfile() === 'logs' ? logSource(text, 'Pasted log', 'paste') : textSource(text, 'Pasted text', 'paste'));
}

async function runSamplePdf() {
  if (!wasm) return;
  try {
    const res = await fetch(SAMPLE_PDF_URL, { cache: 'force-cache' });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const bytes = new Uint8Array(await res.arrayBuffer());
    modeTabs.select('mode-upload');
    await run({ kind: 'pdf', origin: 'sample', label: 'sample-spec.pdf (sample)', typeLabel: 'PDF', size: bytes.length, bytes });
  } catch (err) {
    showError(`Sample PDF not found at ${SAMPLE_PDF_URL} (${err.message}).`);
    updateButtons();
  }
}

/** Runs the current input, as the Run button would. */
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
  els.summaryEmpty.textContent = 'Run an extraction to see ranked terms.';
  els.tags.hidden = true;
  els.tagsList.replaceChildren();
  els.highlighted.hidden = true;
  els.highlighted.replaceChildren();
  els.highlightEmpty.hidden = false;
  els.highlightEmpty.textContent = 'Highlighting is available for pasted text, Markdown/text and log files.';
  const note = document.getElementById('highlight-note');
  if (note) note.remove();
  els.json.value = '';
  els.outStats.textContent = '';
  setHighlightEnabled(true);
}

function setHighlightEnabled(enabled) {
  els.viewHighlight.setAttribute('aria-disabled', String(!enabled));
  els.viewHighlight.title = enabled ? '' : 'Highlighting needs the original text: available for Markdown, text and log inputs.';
  if (!enabled && viewTabs.selected() === els.viewHighlight) viewTabs.select('view-summary');
}

function render() {
  if (!current) return clearOutput();
  const { source: src, result, ms } = current;
  const isPdf = src.kind === 'pdf';
  const isLog = src.kind === 'log';
  const terms = isPdf ? result.summary.terms : result.terms;
  const tags = isPdf ? result.summary.metadata_tags : result.metadata_tags;

  let typeLabel = src.typeLabel;
  if (isPdf) {
    typeLabel = `PDF · ${plural(result.summary.total_pages, 'page')} (${result.summary.pages_with_text} with text)`;
  } else if (isLog) {
    typeLabel = `Log · ${result.profile} profile`;
  }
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
      { label: 'total_lines', text: String(result.total_lines) },
      { label: 'processed_lines', text: String(result.processed_lines), cls: reduced ? 'reduced' : '' },
      { label: 'json_lines_detected', text: String(result.json_lines_detected) },
    );
    if (result.ansi_stripped === true) parts.push({ badge: 'ANSI stripped' });
  }
  setStatus(parts);
  showPdfNotes(isPdf ? result.summary : null);
  els.outStats.textContent = `${plural(terms.length, 'term')} · ${fmtMs(ms)}`;

  renderSummary(terms, isPdf ? 'pdf' : isLog ? 'log' : 'text');
  renderTags(tags);
  els.json.value = JSON.stringify(result, null, 2);
  els.json.scrollTop = 0;

  setHighlightEnabled(!isPdf);
  if (isPdf) {
    els.highlighted.hidden = true;
    els.highlightEmpty.hidden = false;
    els.highlightEmpty.textContent = 'PDF spans index each page’s normalized text, so highlighting is shown for Markdown, text and log inputs only.';
  } else if (isLog) {
    renderHighlight(current.normalized || '', result.terms, 'Showing the normalized log (ANSI codes, timestamps, IDs and JSON keys removed): spans index this text.');
  } else {
    renderHighlight(src.text, result.terms);
  }
  pulseOutput();
}

function renderSummary(terms, format) {
  const isPdf = format === 'pdf';
  const isLog = format === 'log';
  els.lastCol.textContent = isPdf ? 'Pages' : isLog ? 'Lines' : 'Spans';
  els.summaryBody.replaceChildren();
  if (!terms.length) {
    els.summaryWrap.hidden = true;
    els.summaryEmpty.hidden = false;
    els.summaryEmpty.textContent = 'No technical terms found.';
    return;
  }
  els.summaryEmpty.hidden = true;
  els.summaryWrap.hidden = false;

  const frag = document.createDocumentFragment();
  terms.forEach((t, i) => {
    const tr = document.createElement('tr');

    const rank = document.createElement('td');
    rank.className = 'num rank';
    rank.textContent = String(i + 1);

    const term = document.createElement('td');
    term.className = 'term';
    term.textContent = t.term;

    const kind = document.createElement('td');
    const badge = document.createElement('span');
    badge.className = KINDS.has(t.kind) ? `kind kind-${t.kind}` : 'kind';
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
      where.title = '1-indexed lines of the original log';
    } else {
      const shown = t.spans.slice(0, 2).map((s) => `${s.start}–${s.end}`).join(', ');
      const more = t.spans.length > 2 ? ` +${t.spans.length - 2}` : '';
      where.textContent = `${t.spans.length} · ${shown}${more}`;
      where.title = 'UTF-8 byte offsets [start, end)';
    }

    tr.append(rank, term, kind, score, count, where);
    frag.append(tr);
  });
  els.summaryBody.append(frag);
  els.summaryWrap.parentElement.scrollTop = 0;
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

/**
 * Builds highlighted HTML by slicing the UTF-8 bytes of `text` at each span.
 * Spans are UTF-8 byte offsets, not UTF-16 indexes, so slicing the JS string
 * directly would drift after characters such as é, → or 東. Every piece of
 * text is HTML-escaped.
 */
function highlightHtml(text, terms) {
  const bytes = encoder.encode(text);
  const marks = [];
  for (const t of terms) {
    if (!KINDS.has(t.kind)) continue;
    for (const s of t.spans) marks.push({ start: s.start, end: s.end, kind: t.kind, normalized: t.normalized });
  }
  marks.sort((a, b) => a.start - b.start || b.end - a.end);

  const out = [];
  let pos = 0;
  let shown = 0;
  let verified = 0;
  for (const m of marks) {
    // Skip overlapping or out-of-range spans rather than corrupting the text.
    if (m.start < pos || m.end > bytes.length || m.end <= m.start) continue;
    const slice = decoder.decode(bytes.subarray(m.start, m.end));
    // Dotted acronyms (`R.A.M.`) are normalized without their dots (`ram`).
    const lower = m.kind === 'acronym' ? slice.toLowerCase().replaceAll('.', '') : slice.toLowerCase();
    if (lower === m.normalized) verified++;
    out.push(escapeHtml(decoder.decode(bytes.subarray(pos, m.start))));
    out.push(
      `<mark class="k-${m.kind}" title="${escapeHtml(`${m.kind} · bytes ${m.start}–${m.end}`)}">${escapeHtml(slice)}</mark>`,
    );
    pos = m.end;
    shown++;
  }
  out.push(escapeHtml(decoder.decode(bytes.subarray(pos))));
  return { html: out.join(''), shown, verified };
}

function renderHighlight(text, terms, caption = '') {
  const old = document.getElementById('highlight-note');
  if (old) old.remove();
  const size = encoder.encode(text).length;
  if (size > MAX_HIGHLIGHT_BYTES) {
    els.highlighted.hidden = true;
    els.highlightEmpty.hidden = false;
    els.highlightEmpty.textContent = `This input is ${fmtBytes(size)}; highlighting is limited to ${fmtBytes(MAX_HIGHLIGHT_BYTES)}. Use Summary or Pretty JSON.`;
    return;
  }
  const { html, shown, verified } = highlightHtml(text, terms);
  els.highlighted.innerHTML = html;
  els.highlighted.hidden = false;
  els.highlightEmpty.hidden = true;

  const note = document.createElement('p');
  note.id = 'highlight-note';
  note.className = 'highlight-note mono';
  const check = shown === 0
    ? 'No spans to highlight.'
    : verified === shown
      ? `✓ ${plural(shown, 'span')} sliced from UTF-8 bytes; every slice matches its term. Hover a mark for its byte range.`
      : `⚠ ${verified} of ${plural(shown, 'span')} match their term.`;
  note.textContent = caption ? `${caption} ${check}` : check;
  els.highlighted.before(note);
  els.highlighted.parentElement.scrollTop = 0;
}

// ---------------------------------------------------------------------------
// Wiring
// ---------------------------------------------------------------------------

els.drop.addEventListener('click', () => els.file.click());
els.drop.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault();
    els.file.click();
  }
});
els.file.addEventListener('change', () => handleFile(els.file.files && els.file.files[0]));

// Accept file drops anywhere on the playground window, and never let a stray
// file drop navigate the page away. Text drags (e.g. into the textarea) are
// left alone.
const hasFiles = (e) => Boolean(e.dataTransfer && [...e.dataTransfer.types].includes('Files'));
let dragDepth = 0;
els.playground.addEventListener('dragenter', (e) => {
  if (!hasFiles(e)) return;
  e.preventDefault();
  dragDepth++;
  // Show the dropzone (and its overlay) while a file is dragged in.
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
  if (files.length > 1 && els.error.hidden) {
    showError(`${files.length} files were dropped; only "${files[0].name}" was processed.`);
    updateButtons();
  }
});
for (const ev of ['dragover', 'drop']) {
  window.addEventListener(ev, (e) => {
    if (hasFiles(e)) e.preventDefault();
  });
}

els.run.addEventListener('click', runCurrent);

// Cmd+Enter / Ctrl+Enter runs extraction, only while focus is inside the
// playground window.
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
  run(logSource(SAMPLE_LOG, 'Sample CI log', 'sample'));
}

els.sampleMd.addEventListener('click', () => {
  setProfile('default-tech');
  modeTabs.select('mode-paste');
  els.paste.value = SAMPLE_MD;
  run(textSource(SAMPLE_MD, 'Sample Markdown', 'sample'));
});
els.samplePdf.addEventListener('click', runSamplePdf);
els.sampleLog.addEventListener('click', loadSampleLog);
els.focus.addEventListener('change', () => {
  updateProfilePill();
  if (source && current && source.kind === 'log') run(source);
});
for (const radio of els.profiles) {
  radio.addEventListener('change', () => {
    setProfile(selectedProfile());
    updateButtons();
    // Re-run pasted text or a sample shown in the paste box with the new profile.
    const fromPasteBox = source && source.origin !== 'file' && source.kind !== 'pdf';
    if (mode === 'paste' && current && fromPasteBox && els.paste.value.trim() && !busy) runPaste();
  });
}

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
  }, 300);
});

els.copy.addEventListener('click', async () => {
  if (!current) return;
  flashButton(els.copy, await copyText(JSON.stringify(current.result, null, 2)), 'Copy JSON');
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
  readyStatus();
  updateButtons();
});

for (const btn of document.querySelectorAll('.copy-code')) {
  btn.addEventListener('click', async () => {
    const target = document.getElementById(btn.dataset.copy);
    if (target) flashButton(btn, await copyText(target.textContent), 'Copy');
  });
}

// ---------------------------------------------------------------------------
// Cursor spotlight on .bento-card and .crate-card
//
// One delegated mousemove listener, throttled with requestAnimationFrame,
// sets --mouse-x / --mouse-y on the hovered card. Skipped on touch devices.
// ---------------------------------------------------------------------------

function setupSpotlight() {
  if (!FINE_POINTER.matches) return;
  let frame = 0;
  let last = null;
  document.addEventListener('mousemove', (e) => {
    last = e;
    if (frame) return;
    frame = requestAnimationFrame(() => {
      frame = 0;
      const target = last && last.target;
      const card = target instanceof Element ? target.closest('.bento-card, .compare-card, .crate-card') : null;
      if (!card) return;
      const r = card.getBoundingClientRect();
      card.style.setProperty('--mouse-x', `${last.clientX - r.left}px`);
      card.style.setProperty('--mouse-y', `${last.clientY - r.top}px`);
    });
  }, { passive: true });
}

// ---------------------------------------------------------------------------
// Scroll reveals
//
// Elements with .reveal fade and lift in once. The hiding class is added
// here, so content stays visible if this script fails, and nothing is
// hidden under prefers-reduced-motion. Items inside [data-reveal-group]
// are staggered by 60ms.
// ---------------------------------------------------------------------------

function setupReveals() {
  const items = [...document.querySelectorAll('.reveal')];
  if (!items.length || REDUCED_MOTION.matches || !('IntersectionObserver' in window)) return;

  for (const group of document.querySelectorAll('[data-reveal-group]')) {
    [...group.querySelectorAll('.reveal')].forEach((el, i) => {
      el.style.transitionDelay = `${i * 60}ms`;
    });
  }

  const io = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      if (!entry.isIntersecting) continue;
      const el = entry.target;
      io.unobserve(el);
      el.classList.add('revealed');
      // Drop the reveal classes afterwards so hover transitions are not delayed.
      el.addEventListener('transitionend', () => {
        el.classList.remove('reveal-init', 'revealed');
        el.style.transitionDelay = '';
      }, { once: true });
    }
  }, { threshold: 0.08, rootMargin: '0px 0px -6% 0px' });

  for (const el of items) {
    el.classList.add('reveal-init');
    io.observe(el);
  }
}

// ---------------------------------------------------------------------------
// Load WebAssembly
// ---------------------------------------------------------------------------

async function loadWasm() {
  setWasmState('', 'Loading WASM');
  try {
    const mod = await import(WASM_MODULE);
    await mod.default({
      module_or_path: new URL(`./wasm/scratee_wasm_bg.wasm?v=${WASM_VERSION}`, document.baseURI),
    });
    wasm = {
      extract: mod.extract,
      extract_pdf: mod.extract_pdf,
      extract_log: mod.extract_log,
      normalize_log: mod.normalize_log,
      version: mod.version,
    };
    if (typeof wasm.extract_log !== 'function' || typeof wasm.normalize_log !== 'function') {
      throw new Error('this scratee_wasm build has no extract_log; rebuild it with apps/web/build-wasm.sh');
    }
    const v = String(wasm.version() || '').trim();
    if (v) els.versionBadge.textContent = `v${v}`;
    setWasmState('ready', 'WASM Ready');
    readyStatus();
    updateButtons();
    loadSampleLog();
    return;
  } catch (err) {
    wasm = null;
    setWasmState('error', 'WASM unavailable');
    setStatus([{ label: 'Error', text: 'WebAssembly module failed to load.' }]);
    showError(`${LOAD_HELP}${err && err.message ? `\n(${err.message})` : ''}`);
  }
  updateButtons();
}

renderKbdHint();
setProfile(selectedProfile());
clearOutput();
updateButtons();
setupSpotlight();
setupReveals();
loadWasm();
