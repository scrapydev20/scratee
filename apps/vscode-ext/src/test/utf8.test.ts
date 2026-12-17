import assert from 'node:assert/strict';
import { test } from 'node:test';
import { utf8ByteLength, utf8SpansToUtf16, utf8ToUtf16Offset, utf8ToUtf16Offsets } from '../utf8';

/** Reference: UTF-16 index of every UTF-8 code point boundary, via Buffer. */
function boundaries(text: string): Map<number, number> {
  const map = new Map<number, number>();
  let units = 0;
  for (const ch of text) {
    map.set(Buffer.byteLength(text.slice(0, units), 'utf8'), units);
    units += ch.length;
  }
  map.set(Buffer.byteLength(text, 'utf8'), text.length);
  return map;
}

test('ASCII offsets are unchanged', () => {
  assert.deepEqual(utf8ToUtf16Offsets('hello world', [0, 5, 11]), [0, 5, 11]);
});

test('every code point boundary matches Buffer, for 1-4 byte characters', () => {
  const text = 'café → state_root — résumé 🚀 then `parseFlow()` 日本語 é';
  const expected = boundaries(text);
  const bytes = [...expected.keys()];
  assert.deepEqual(utf8ToUtf16Offsets(text, bytes), bytes.map((b) => expected.get(b)));
  assert.equal(utf8ByteLength(text), Buffer.byteLength(text, 'utf8'));
});

test('unsorted and repeated offsets keep their order', () => {
  const text = 'é→x';
  // é = 2 bytes, → = 3 bytes, x = 1 byte.
  assert.deepEqual(utf8ToUtf16Offsets(text, [5, 0, 2, 5, 6]), [2, 0, 1, 2, 3]);
});

test('an offset inside a character maps to its start; past the end clamps', () => {
  const text = 'a→b';
  assert.equal(utf8ToUtf16Offset(text, 2), 1);
  assert.equal(utf8ToUtf16Offset(text, 3), 1);
  assert.equal(utf8ToUtf16Offset(text, 4), 2);
  assert.equal(utf8ToUtf16Offset(text, 99), 3);
  assert.equal(utf8ToUtf16Offset(text, -1), 0);
});

test('surrogate pairs count 4 bytes, lone surrogates 3 (U+FFFD)', () => {
  assert.equal(utf8ToUtf16Offset('🚀x', 4), 2);
  const lone = '\ud800x';
  assert.equal(utf8ByteLength(lone), Buffer.byteLength(lone, 'utf8'));
  assert.equal(utf8ToUtf16Offset(lone, 3), 1);
});

test('spans convert to slices of the same text', () => {
  const text = 'résumé — ERR_CONNECTION_RESET';
  const start = Buffer.byteLength('résumé — ', 'utf8');
  const [range] = utf8SpansToUtf16(text, [{ start, end: start + 'ERR_CONNECTION_RESET'.length }]);
  assert.equal(text.slice(range.start, range.end), 'ERR_CONNECTION_RESET');
});
