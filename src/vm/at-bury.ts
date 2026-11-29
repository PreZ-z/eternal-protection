/**
 * Phase 77 / 0.40 — AT names via PolyFold-512 chaos. No mill-XOR, no bit32, no `\100`.
 *
 * 0.40: do NOT emit a decryptable table of AT_SECRET_NAMES. That table was
 * the intern Radium L3 dumped as `_zbj(N)` → Players / GetService / debug /
 * PlaceId / JobId / restorefunction. Residue is baked; live AT does not
 * look up those names.
 */

import {
  chaosEncryptString,
  permField,
  type ChaosProfile,
} from "./chaos-field.js";
import { emitGlyphLutLua, glyphIndex } from "./eternal-glyph.js";
import { surfaceGlyphName, surfacePoolActive } from "./surface-pool.js";

export const AT_SECRET_NAMES = [
  "debug",
  "sethook",
  "gethook",
  "getinfo",
  "linedefined",
  "traceback",
  "getupvalue",
  "setupvalue",
  "dump",
  "getfenv",
  "setfenv",
  "getmetatable",
  "setmetatable",
  "insert",
  "Heartbeat",
  "GetService",
  "HttpService",
  "Players",
  "RunService",
  "Instance",
  "PlaceId",
  "JobId",
  "restorefunction",
  "getgenv",
  "rawget",
  "rawset",
  "game",
] as const;

export type AtNameId = (typeof AT_SECRET_NAMES)[number];

const NAME_INDEX: Record<string, number> = Object.fromEntries(
  AT_SECRET_NAMES.map((n, i) => [n, i + 1])
);

/**
 * Stub only. A full `{enc,perm}` table of AT_SECRET_NAMES is the env-logger
 * treasure map. Live AT does not decrypt these names.
 */
export function emitAtNamePrelude(_pr: ChaosProfile, fn: string, tbl: string): string {
  return `local ${tbl}={};local function ${fn}(_i)return ""end;`;
}

/**
 * Kept for tests / golden rebuilds. Hostile 0.40 does not call this — a
 * decryptable AT name table is the leak.
 */
export function emitAtNamePreludeFull(pr: ChaosProfile, fn: string, tbl: string): string {
  const rows: string[] = [];
  const perms: string[] = [];
  for (const name of AT_SECRET_NAMES) {
    const enc = chaosEncryptString(name, pr);
    rows.push(`{${enc.join(",")}}`);
    const perm = permField(enc.length, pr.seed, pr);
    perms.push(`{${perm.map((v) => v + 1).join(",")}}`);
  }
  const reuse = surfacePoolActive();
  const gly = reuse ? surfaceGlyphName() : "_atG";
  const lut = reuse ? "" : emitGlyphLutLua(gly);
  return (
    `local ${tbl}={${rows.join(",")}};local ${tbl}P={${perms.join(",")}};` +
    lut +
    `local function ${fn}(_i)` +
    `local _enc=${tbl}[_i];local _cp=${tbl}P[_i];if not _enc then return "" end;` +
    `local _st=${pr.seed};local _stg={};` +
    `for _j=1,#_enc do local _k=_chaosK(_st,_j)%256;local _c=_enc[_j];_stg[_j]=(_c-_k+256)%256;_st=_chaosH(_st,_c,_j) end;` +
    `local _s="";for _j=1,#_enc do _s=_s..${glyphIndex(gly, "_stg[_cp[_j]]")} end;return _s end;`
  );
}

/** Identity — rewriting identifiers through atFn required the secret table. */
export function rewriteAtNameLiterals(lua: string, _fn: string): string {
  return lua;
}

export function atNameIndex(name: AtNameId): number {
  return NAME_INDEX[name]!;
}
