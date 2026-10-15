/**
 * Char-free glyph LUT — env-logger safe reconstituter.
 *
 * `("A").char(n)` / `string.char(n)` blow up when a logger wraps `char` as a
 * method (first arg becomes self → invalid char / nil). A 256-entry table of
 * 1-byte string literals needs no function call.
 */

export type GlyphRng = () => number;

/** Lua 1-char string literal for byte 0..255. Never `.char`. */
export function luaGlyphLiteral(b: number): string {
  b &= 255;
  if (b >= 32 && b <= 126 && b !== 34 && b !== 92) {
    return `"${String.fromCharCode(b)}"`;
  }
  const d = String(b).padStart(3, "0");
  return `"\\${d}"`;
}

/** Mini LUT: only the bytes in `need`. `_g[b]="…"` */
export function emitMiniGlyphLut(name: string, need: Iterable<number>): string {
  const seen = new Set<number>();
  const parts: string[] = [];
  for (const raw of need) {
    const b = raw & 255;
    if (seen.has(b)) continue;
    seen.add(b);
    parts.push(`[${b}]=${luaGlyphLiteral(b)}`);
  }
  return `local ${name}={${parts.join(",")}};`;
}

/** Full 256-entry 1-based LUT: gly[1] = byte 0. Optional permutation of init order. */
export function emitGlyphLutLua(name: string, rng?: GlyphRng): string {
  const entries: string[] = new Array(256);
  for (let i = 0; i < 256; i++) entries[i] = luaGlyphLiteral(i);
  if (rng) {
    /* order in the constructor is identity; shuffle would break index. keep identity. */
    void rng;
  }
  return `local ${name}={${entries.join(",")}};`;
}

/** `${lut}[((byteExpr)%256)+1]` */
export function glyphIndex(lut: string, byteExpr: string): string {
  return `${lut}[((${byteExpr})%256)+1]`;
}

/**
 * Emit LUT + a `string.char`-shaped function that never calls `string.char`.
 * Method-safe: env loggers that wrap `char` as a method pass `self` first.
 * Non-number args (self / nil) are skipped so `nil%256` and invalid-char
 * never fire.
 */
export function emitGlyphCharFn(
  fnName: string,
  lutName: string,
  rng?: GlyphRng
): string {
  void rng;
  return (
    emitGlyphLutLua(lutName) +
    `local function ${fnName}(...)` +
    `local _a={...};local _s="";` +
    `for _i=1,#_a do local _b=_a[_i];` +
    `if type(_b)=="number" then _s=_s..${lutName}[((_b%256)+256)%256+1] end;` +
    `end;return _s end;`
  );
}


/** Concatenate known plaintext without `.char` and without spelling it as one literal. */
export function emitGlyphConcatPlain(s: string): string {
  if (s.length === 0) return `""`;
  const parts: string[] = [];
  for (let i = 0; i < s.length; i++) parts.push(luaGlyphLiteral(s.charCodeAt(i) & 255));
  return `(${parts.join("..")})`;
}
