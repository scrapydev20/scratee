import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  compactJson,
  engineVersion,
  extractLog,
  extractText,
  logOccurrences,
  normalizeLog,
  textOccurrences,
} from '../engine';

const asciiLower = (s: string) => s.replace(/[A-Z]/g, (c) => c.toLowerCase());

test('scratee-wasm loads under Node', () => {
  assert.match(engineVersion(), /^\d+\.\d+\.\d+/);
});

test('text spans map to exact UTF-16 slices after multi-byte characters', () => {
  const text =
    '# Café → `parseFlow()` — résumé\n\n🚀 Patch CVE-2026-18421: ERR_CONNECTION_RESET in `parseFlow()`, state_root, RAG.\r\n日本語 RAG é';
  const result = extractText(text);
  assert.ok(result.terms.length >= 4);
  const occurrences = textOccurrences(text, result.terms);
  result.terms.forEach((t, i) => {
    assert.equal(occurrences[i].length, t.spans.length);
    for (const o of occurrences[i]) {
      assert.equal(asciiLower(text.slice(o.start, o.end)), t.normalized, t.term);
    }
  });
});

test('top-K limits terms and tags', () => {
  const result = extractText('RAG BM25 TLS E0382 `parseFlow()`', 2);
  assert.equal(result.terms.length, 2);
  assert.equal(result.metadata_tags.length, 2);
});

test('log terms are located on their source lines in the original text', () => {
  const text = [
    '2026-12-13T17:52:01Z \u001b[31mERROR\u001b[0m → ✖ ERR_CONNECTION_RESET',
    '{"level":"error","message":"pod OOMKilled","trace_id":"t_1"}',
    'INFO GET /health 200 OK',
    'at java.lang.NullPointerException → é',
  ].join('\r\n');
  const result = extractLog(text, undefined, false);
  const occurrences = logOccurrences(text, result.terms);
  const byTerm = new Map(result.terms.map((t, i) => [t.term, occurrences[i]]));

  for (const [term, line] of [
    ['ERR_CONNECTION_RESET', 1],
    ['OOMKilled', 2],
    ['NullPointerException', 4],
  ] as const) {
    const found = byTerm.get(term);
    assert.ok(found && found.length === 1, `${term}: ${JSON.stringify(found)}`);
    assert.equal(found[0].exact, true);
    assert.equal(text.slice(found[0].start, found[0].end), term);
    const lineNo = text.slice(0, found[0].start).split('\n').length;
    assert.equal(lineNo, line);
  }
});

test('log matches respect token boundaries and fall back to the whole line', () => {
  const text = 'xERR_FOO ERR_FOO\nnothing here';
  const terms = [
    { term: 'ERR_FOO', normalized: 'err_foo', kind: 'error_code' as const, score: 1, count: 2, spans: [], lines: [1, 2] },
  ];
  const [occ] = logOccurrences(text, terms);
  assert.deepEqual(occ, [
    { start: 9, end: 16, exact: true },
    { start: 17, end: 29, exact: false },
  ]);
});

test('focus_failures keeps failure context and compact JSON drops spans', () => {
  let text = '';
  for (let i = 1; i <= 30; i++) text += `INFO tick RAG_${i}\n`;
  text += 'panic: SIGSEGV in worker\n';
  const result = extractLog(text, 5, true);
  assert.equal(result.processed_lines, 4);
  assert.equal(result.terms[0].term, 'SIGSEGV');
  assert.ok(normalizeLog(text, true).endsWith('panic: SIGSEGV in worker'));

  const compact = JSON.parse(compactJson(result));
  assert.deepEqual(Object.keys(compact), ['terms', 'metadata_tags']);
  assert.deepEqual(Object.keys(compact.terms[0]), ['term', 'kind', 'count', 'score', 'lines']);
});
