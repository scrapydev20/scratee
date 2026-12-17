/**
 * UTF-8 byte offsets ⇄ JavaScript UTF-16 code-unit indices.
 *
 * `scratee-core` and `scratee-log` report spans as UTF-8 byte offsets into the text
 * they were given, while JavaScript strings and VS Code's
 * `TextDocument.positionAt()` count UTF-16 code units. The two agree only on
 * ASCII: `é` is 2 bytes but 1 unit, `—` and `→` are 3 bytes but 1 unit, and
 * `🚀` is 4 bytes but 2 units (a surrogate pair). Using byte offsets directly
 * would drift one or more columns after every such character.
 *
 * wasm-bindgen encodes JS strings with `TextEncoder`, which turns a lone
 * surrogate into U+FFFD (3 bytes); the widths below match that, so offsets
 * stay aligned even on malformed text.
 */

/** A half-open `[start, end)` range. */
export interface OffsetRange {
  start: number;
  end: number;
}

const ASCII_ONLY = /^[\x00-\x7f]*$/;

/**
 * UTF-8 width of the code point starting at `text[i]`, and how many UTF-16
 * units it occupies.
 */
function codePointWidths(text: string, i: number): { bytes: number; units: number } {
  const c = text.charCodeAt(i);
  if (c < 0x80) return { bytes: 1, units: 1 };
  if (c < 0x800) return { bytes: 2, units: 1 };
  if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length) {
    const next = text.charCodeAt(i + 1);
    if (next >= 0xdc00 && next <= 0xdfff) return { bytes: 4, units: 2 };
  }
  // BMP characters from U+0800, and lone surrogates (encoded as U+FFFD).
  return { bytes: 3, units: 1 };
}

/** Number of bytes `text` occupies when encoded as UTF-8. */
export function utf8ByteLength(text: string): number {
  if (ASCII_ONLY.test(text)) return text.length;
  let bytes = 0;
  for (let i = 0; i < text.length; ) {
    const w = codePointWidths(text, i);
    bytes += w.bytes;
    i += w.units;
  }
  return bytes;
}

/**
 * Converts UTF-8 byte offsets into `text` to UTF-16 indices into the same
 * string, in one linear pass however many offsets there are.
 *
 * Offsets may be given in any order and may repeat; the result has the same
 * order. An offset inside a multi-byte character maps to the start of that
 * character, and one past the end of the text maps to `text.length`, so the
 * result is always a valid index.
 */
export function utf8ToUtf16Offsets(text: string, byteOffsets: readonly number[]): number[] {
  const out = new Array<number>(byteOffsets.length);
  if (ASCII_ONLY.test(text)) {
    for (let k = 0; k < byteOffsets.length; k++) {
      out[k] = clamp(byteOffsets[k], text.length);
    }
    return out;
  }

  const order = byteOffsets.map((_, k) => k).sort((a, b) => byteOffsets[a] - byteOffsets[b]);
  let bytes = 0;
  let units = 0;
  for (const k of order) {
    const target = byteOffsets[k];
    while (units < text.length) {
      const w = codePointWidths(text, units);
      if (bytes + w.bytes > target) break;
      bytes += w.bytes;
      units += w.units;
    }
    out[k] = target <= 0 ? 0 : units;
  }
  return out;
}

/** Converts one UTF-8 byte offset; prefer {@link utf8ToUtf16Offsets} for many. */
export function utf8ToUtf16Offset(text: string, byteOffset: number): number {
  return utf8ToUtf16Offsets(text, [byteOffset])[0];
}

/** Converts UTF-8 byte spans into UTF-16 ranges over the same string. */
export function utf8SpansToUtf16(text: string, spans: readonly OffsetRange[]): OffsetRange[] {
  const flat = new Array<number>(spans.length * 2);
  spans.forEach((s, k) => {
    flat[2 * k] = s.start;
    flat[2 * k + 1] = s.end;
  });
  const mapped = utf8ToUtf16Offsets(text, flat);
  return spans.map((_, k) => ({ start: mapped[2 * k], end: mapped[2 * k + 1] }));
}

function clamp(offset: number, length: number): number {
  return Math.min(Math.max(offset, 0), length);
}
