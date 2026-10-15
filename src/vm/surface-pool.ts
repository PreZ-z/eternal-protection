/**
 * Per-build name pool: every stdlib/AT string is PolyFold-encrypted.
 * Ship source never contains `\103\101\116` or the word `debug`.
 *
 * Phase 75: reconstitutes via glyph LUT, never `("A").char`.
 */

import {
  createChaosProfile,
  emitChaosLua,
  chaosEncryptBytes,
  type ChaosProfile,
  type ChaosRng,
} from "./chaos-field.js";
import { setDecimalEscIntern } from "./custom-strings.js";
import { emitGlyphLutLua, glyphIndex } from "./eternal-glyph.js";

let names: string[] = [];
let index = new Map<string, number>();
let pr: ChaosProfile | null = null;
let ids = { n: "_epn", g: "_epG", t: "_epT", k: "_epK", h: "_epH", pfx: "_ep" };

function pid(rng: ChaosRng): string {
  const a = "abcdefghjkmnpqrstuvwxyz";
  let s = "_";
  for (let i = 0; i < 3; i++) s += a[Math.floor(rng() * a.length)]!;
  return s;
}

function intern(s: string): number {
  let i = index.get(s);
  if (!i) {
    names.push(s);
    i = names.length;
    index.set(s, i);
  }
  return i;
}

export function surfaceGlyphName(): string {
  return ids.g;
}

export function surfacePoolFnName(): string {
  return ids.n;
}

export function beginSurfacePool(rng: ChaosRng): ChaosProfile {
  names = [];
  index = new Map();
  ids = { n: pid(rng), g: pid(rng), t: pid(rng), k: pid(rng), h: pid(rng), pfx: pid(rng) };
  pr = createChaosProfile(rng);
  for (let i = 0; i < 24; i++) {
    intern("\x7f" + String.fromCharCode(0x41 + (i % 26)) + i.toString(36));
  }
  setDecimalEscIntern((s) => `${ids.n}(${intern(s)})`);
  return pr;
}

export function emitSurfacePrelude(): string {
  const profile = pr;
  if (!profile) return `local function ${ids.n}(_i) return "" end;`;
  const rows = names.map((n) => {
    const bytes = [];
    for (let i = 0; i < n.length; i++) bytes.push(n.charCodeAt(i) & 255);
    return `{${chaosEncryptBytes(bytes, profile, false).join(",")}}`;
  });
  const gly = ids.g;
  return (
    emitChaosLua(profile, { k: ids.k, h: ids.h, pfx: ids.pfx }) +
    emitGlyphLutLua(gly) +
    `local ${ids.t}={${rows.join(",")}};` +
    `local function ${ids.n}(_i)` +
    `local _enc=${ids.t}[_i];if not _enc then return "" end;` +
    `local _st=${profile.seed};local _s="";` +
    `for _j=1,#_enc do local _k=${ids.k}(_st,_j)%256;local _c=_enc[_j];_s=_s..${glyphIndex(gly, "(_c-_k+256)%256")};_st=${ids.h}(_st,_c,_j) end;` +
    `return _s end;`
  );
}

export function endSurfacePool(): void {
  if (process.env.EP_DUMP_INTERN === "1") {
    console.error("[intern] " + names.join("\t"));
  }
  pr = null;
  names = [];
  index = new Map();
  setDecimalEscIntern(null);
}

export function surfacePoolActive(): boolean {
  return pr !== null;
}
