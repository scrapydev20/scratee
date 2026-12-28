// Shared docs navigation, copy buttons, section filter, and live WASM labs for wasm.html.

const WASM_MODULE = './wasm/scratee_wasm.js';
const WASM_VERSION = '0.2.1';
const COPY_FLASH_MS = 1500;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8');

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
  const span = btn.querySelector('.btn-label') || btn;
  span.textContent = ok ? 'Copied' : 'Failed';
  btn.classList.toggle('copied', ok);
  btn.classList.toggle('copy-failed', !ok);
  clearTimeout(btn._t);
  btn._t = setTimeout(() => {
    span.textContent = label;
    btn.classList.remove('copied', 'copy-failed');
  }, COPY_FLASH_MS);
}

// 1. Copy buttons on all docs code blocks
function initCopyButtons() {
  for (const wrap of document.querySelectorAll('.docs-code-wrap')) {
    const code = wrap.querySelector('pre code');
    if (!code || wrap.querySelector('.copy-code')) continue;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-sm btn-copy copy-code';
    btn.innerHTML =
      '<svg class="icon icon-copy" viewBox="0 0 16 16" aria-hidden="true"><rect x="5.5" y="5.5" width="8" height="8" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M10.5 3.5v-.5A1.5 1.5 0 009 1.5H4A1.5 1.5 0 002.5 3v5A1.5 1.5 0 004 9.5h.5" fill="none" stroke="currentColor" stroke-width="1.4"/></svg>' +
      '<svg class="icon icon-check" viewBox="0 0 16 16" aria-hidden="true"><path d="M3 8.5l3 3 7-7" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>' +
      '<span class="btn-label">Copy</span>';
    btn.addEventListener('click', async () => {
      flashButton(btn, await copyText(code.textContent), 'Copy');
    });
    wrap.append(btn);
  }
}

// 2. Sidebar instant search filter (`/` shortcut)
function initSidebarSearch() {
  const input = document.getElementById('docs-search');
  if (!input) return;
  const links = [...document.querySelectorAll('.docs-nav-list a')];
  const groups = [...document.querySelectorAll('.docs-nav-group')];
  const sections = [...document.querySelectorAll('.docs-body > section[id]')];

  function filter(q) {
    const term = q.trim().toLowerCase();
    for (const a of links) {
      const id = a.getAttribute('href').replace('#', '');
      const sec = document.getElementById(id);
      const hay = `${a.textContent} ${sec ? sec.textContent.slice(0, 600) : ''}`.toLowerCase();
      a.parentElement.hidden = Boolean(term) && !hay.includes(term);
    }
    for (const g of groups) {
      const visible = [...g.querySelectorAll('li')].some((li) => !li.hidden);
      g.hidden = !visible;
    }
  }

  input.addEventListener('input', () => filter(input.value));
  document.addEventListener('keydown', (e) => {
    if (e.key === '/' && document.activeElement !== input && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) {
      e.preventDefault();
      input.focus();
      input.select();
    } else if (e.key === 'Escape' && document.activeElement === input) {
      input.value = '';
      filter('');
      input.blur();
    }
  });

  if ('IntersectionObserver' in window && sections.length) {
    const linkById = new Map(links.map((a) => [a.getAttribute('href').replace('#', ''), a]));
    const io = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        for (const a of links) a.classList.remove('is-active');
        const active = linkById.get(entry.target.id);
        if (active) active.classList.add('is-active');
      }
    }, { rootMargin: '-12% 0px -72% 0px' });
    for (const s of sections) io.observe(s);
  }
}

// 3. Interactive WASM Labs (only active on wasm.html)
async function initWasmLabs() {
  const statusEl = document.getElementById('wasm-lab-status');
  if (!statusEl) return;

  let mod;
  try {
    mod = await import(WASM_MODULE);
    await mod.default({
      module_or_path: new URL(`./wasm/scratee_wasm_bg.wasm?v=${WASM_VERSION}`, document.baseURI),
    });
    statusEl.textContent = `WASM v${mod.version()} ready · ${mod.term_kinds().length} kinds loaded locally`;
    statusEl.classList.add('is-ready');
  } catch (err) {
    statusEl.textContent = `WASM failed to load: ${err && err.message ? err.message : err}`;
    statusEl.classList.add('is-error');
    return;
  }

  // Lab 1: UTF-8 Byte-Span Slicer
  const spanInput = document.getElementById('lab-span-input');
  const spanRun = document.getElementById('lab-span-run');
  const spanUtf8 = document.getElementById('lab-span-utf8');
  const spanUtf16 = document.getElementById('lab-span-utf16');

  function runSpanLab() {
    if (!spanInput || !spanUtf8 || !spanUtf16) return;
    const text = spanInput.value;
    const bytes = encoder.encode(text);
    const res = mod.extract(text, 8);
    const okLines = [];
    const badLines = [];
    for (const t of res.terms) {
      const s = t.spans[0];
      if (!s) continue;
      const right = decoder.decode(bytes.subarray(s.start, s.end));
      const wrong = text.slice(s.start, s.end);
      okLines.push(`${t.kind.padEnd(16)} [${s.start}..${s.end}] => "${right}"`);
      badLines.push(`${t.kind.padEnd(16)} [${s.start}..${s.end}] => "${wrong}"${wrong !== right ? '  <-- DRIFT' : ''}`);
    }
    spanUtf8.textContent = okLines.length ? okLines.join('\n') : '(no terms matched)';
    spanUtf16.textContent = badLines.length ? badLines.join('\n') : '(no terms matched)';
  }
  if (spanRun) spanRun.addEventListener('click', runSpanLab);
  if (spanInput) spanInput.addEventListener('input', runSpanLab);
  runSpanLab();

  // Lab 2: Live FilterConfig Inspector
  const fcBoxes = {
    enabled: document.getElementById('lab-fc-enabled'),
    filter_temporal_and_metrics: document.getElementById('lab-fc-temporal'),
    filter_ephemeral_ids: document.getElementById('lab-fc-ephemeral'),
    filter_high_entropy: document.getElementById('lab-fc-entropy'),
    normalize_k8s_pod_suffixes: document.getElementById('lab-fc-k8s'),
    filter_boilerplate: document.getElementById('lab-fc-boilerplate'),
    include_network_addresses: document.getElementById('lab-fc-network'),
  };
  const fcSample = document.getElementById('lab-fc-sample');
  const fcJsonOut = document.getElementById('lab-fc-json');
  const fcTermsOut = document.getElementById('lab-fc-terms');

  function runFilterLab() {
    if (!fcSample || !fcJsonOut || !fcTermsOut) return;
    const cfg = {};
    for (const [k, el] of Object.entries(fcBoxes)) {
      if (el) cfg[k] = el.checked;
    }
    fcJsonOut.textContent = JSON.stringify(cfg, null, 2);
    const res = mod.extract_with_options(fcSample.value, 25, cfg, false);
    const lines = res.terms.map((t) => `${t.term.padEnd(28)} ${t.kind.padEnd(17)} signal=${t.signal_score.toFixed(2)}`);
    fcTermsOut.textContent = lines.length ? `${res.terms.length} terms extracted:\n\n${lines.join('\n')}` : '0 terms extracted.';
  }
  for (const el of Object.values(fcBoxes)) {
    if (el) el.addEventListener('change', runFilterLab);
  }
  if (fcSample) fcSample.addEventListener('input', runFilterLab);
  runFilterLab();

  // Lab 3: Interactive lookup_remediation(term, kind)
  const remTerm = document.getElementById('lab-rem-term');
  const remKind = document.getElementById('lab-rem-kind');
  const remRun = document.getElementById('lab-rem-run');
  const remOut = document.getElementById('lab-rem-out');
  const remPresets = [...document.querySelectorAll('[data-rem-preset]')];

  function runRemLab() {
    if (!remTerm || !remKind || !remOut) return;
    try {
      const hint = mod.lookup_remediation(remTerm.value.trim(), remKind.value);
      remOut.textContent = hint
        ? JSON.stringify(hint, null, 2)
        : `null // No static remediation entry for (${JSON.stringify(remTerm.value.trim())}, ${JSON.stringify(remKind.value)})`;
    } catch (err) {
      remOut.textContent = `Error: ${err && err.message ? err.message : err}`;
    }
  }
  if (remRun) remRun.addEventListener('click', runRemLab);
  if (remTerm) remTerm.addEventListener('input', runRemLab);
  if (remKind) remKind.addEventListener('change', runRemLab);
  for (const btn of remPresets) {
    btn.addEventListener('click', () => {
      const [t, k] = btn.dataset.remPreset.split('|');
      remTerm.value = t;
      remKind.value = k;
      runRemLab();
    });
  }
  runRemLab();
}

// 4. Hydrate same-origin crate download counts on docs.html
async function initCrateStats() {
  const cells = [...document.querySelectorAll('[data-crate-dl]')];
  if (!cells.length) return;
  try {
    const res = await fetch('./data/crate-stats.json', { cache: 'no-cache' });
    if (!res.ok) return;
    const data = await res.json();
    for (const c of data.crates || []) {
      const el = document.querySelector(`[data-crate-dl="${c.name}"]`);
      if (el && typeof c.downloads === 'number') {
        el.textContent = Number(c.downloads).toLocaleString('en-US');
      }
    }
  } catch {
    // Keep '-' fallback if unavailable.
  }
}

initCopyButtons();
initSidebarSearch();
initCrateStats();
initWasmLabs();
