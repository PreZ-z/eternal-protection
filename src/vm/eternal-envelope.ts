/**
 * Eternal Protection — outer runtime envelope
 *
 * Eternal ARX stream + base85 only (NOT AES / ChaCha / zlib-as-protection).
 * Inner VIP path uses Lattice-4 + encodeSoaStreams; this module is the OUTER
 * Hostile runtime-only layer (decrypt → load/loadstring).
 *
 * Formerly misnamed lzma.ts — zlib deflate helpers remain as unused legacy
 * exports via the lzma.ts shim only; Hostile never narrates zlib as crypto.
 */

import { emitFailStmt } from "./fail-emit.js";
import { ENVELOPE_ROUNDS_BASE } from "./eternal-depth.js";
import {
  emitHearthContribLua,
  emitHearthEnvelopeGateLua,
  emitHearthLoaderHookCheckLua,
} from "./eternal-hearth.js";
import {
  createTideKey,
  tideEncryptBytes,
  emitTideStringDecryptLua,
  type TideKey,
} from "./eternal-tide.js";
import {
  createCustomBitops,
  densifyLuaOneLine,
  mapOutsideLuaStrings,
  type CustomBitops,
} from "./custom-bitops.js";
import {
  createCustomStrings,
  type CustomStrings,
  decimalGlobal,
  decimalEscLiteral,
} from "./custom-strings.js";
import { emitMixLit } from "./eternal-cipher.js";


/** Phase 25: crypto-bind blob length into Tide salt (anti-format). */
export function mixSaltWithBlobLen(salt: number, blobLen: number): number {
  const len = blobLen >>> 0;
  const m = Math.imul(len, 0x9e3779b9) >>> 0;
  const r = (len & 31) || 1;
  const rotated = ((m << r) | (m >>> (32 - r))) >>> 0;
  return (salt ^ rotated ^ ((len << 16) >>> 0) ^ len) >>> 0;
}

/** Lua expr mirroring mixSaltWithBlobLen(saltLit, lenExpr). Uses bit32.* (rewritten by custom bitops). */
export function emitMixSaltBlobLenLua(saltLit: string, lenExpr: string): string {
  return (
    `(function(_L)local _m=bit32.band(_L*${emitMixLit(0x9e3779b9)},0xFFFFFFFF);local _r=bit32.band(_L,31);if _r==0 then _r=1 end;` +
    `local _sh=bit32.band(32-_r,31);local _rot;if _sh==0 then _rot=bit32.band(bit32.lshift(_m,_r),0xFFFFFFFF) ` +
    `else _rot=bit32.band(bit32.bor(bit32.lshift(_m,_r),bit32.rshift(_m,_sh)),0xFFFFFFFF) end;` +
    `return bit32.bxor(${saltLit},_rot,bit32.band(bit32.lshift(_L,16),0xFFFFFFFF),_L) end)(${lenExpr})`
  );
}

export function base85Encode(data: Uint8Array): string {
  let padded = data;
  if (data.length % 4 !== 0) {
    const padLen = 4 - (data.length % 4);
    padded = new Uint8Array(data.length + padLen);
    padded.set(data);
  }

  let result = "";
  for (let i = 0; i < padded.length; i += 4) {
    const val =
      (padded[i]! << 24) |
      (padded[i + 1]! << 16) |
      (padded[i + 2]! << 8) |
      padded[i + 3]!;

    const uval = val >>> 0;

    if (uval === 0) {
      result += "z";
      continue;
    }

    let v = uval;
    const c = new Array(5);
    for (let j = 4; j >= 0; j--) {
      c[j] = String.fromCharCode(33 + (v % 85));
      v = Math.floor(v / 85);
    }
    result += c.join("");
  }

  return result;
}

export function base85Decode(str: string): Uint8Array {
  const result: number[] = [];
  let i = 0;
  str = str.replace(/z/g, "!!!!!");
  while (i < str.length) {
    if (i + 5 <= str.length) {
      let val = 0;
      for (let j = 0; j < 5; j++) {
        val = val * 85 + (str.charCodeAt(i + j)! - 33);
      }
      result.push((val >>> 24) & 0xff);
      result.push((val >>> 16) & 0xff);
      result.push((val >>> 8) & 0xff);
      result.push(val & 0xff);
      i += 5;
    } else {
      const remaining = str.length - i;
      let val = 0;
      for (let j = 0; j < remaining; j++) {
        val = val * 85 + (str.charCodeAt(i + j)! - 33);
      }
      for (let j = remaining; j < 5; j++) {
        val = val * 85 + 84;
      }
      for (let j = 0; j < remaining - 1; j++) {
        result.push((val >>> (24 - j * 8)) & 0xff);
      }
      i += remaining;
    }
  }
  return new Uint8Array(result);
}

/** Opaque ARX integrity fold — IV is per-blob, never a fixed FNV offset. */
function envelopeIntegrityFold(data: Uint8Array, iv: number): number {
  let h = (iv >>> 0) || 1;
  for (let i = 0; i < data.length; i++) {
    h = (h + data[i]! + ((h << 5) | (h >>> 27))) >>> 0;
    h = Math.imul(h ^ (h >>> 11), 0x01000193) >>> 0;
  }
  h = (h ^ (h >>> 16)) >>> 0;
  if (h === 0) h = 1;
  return h >>> 0;
}


export type ArxParams = {
  seed: number;
  mul: number;
  invMul: number;
  addKey: number;
  roll: number;
  f0: number;
  f1: number;
  rounds: number;
};

export function drawArxParams(rng: () => number): ArxParams {
  const mul = (1 + Math.floor(rng() * 127)) * 2 + 1;
  return {
    seed: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    mul,
    invMul: modInverseOdd(mul),
    addKey: 1 + Math.floor(rng() * 254),
    roll: 1 + Math.floor(rng() * 254),
    f0: 1 + Math.floor(rng() * 254),
    f1: 1 + Math.floor(rng() * 254),
    rounds: ENVELOPE_ROUNDS_BASE + Math.floor(rng() * 4),
  };
}

/** Eternal ARX outer blob — no S-box, no Feistel, no AES/ChaCha. */
export interface EternalBlob {
  blob: string;
  /** @deprecated decoy */
  xorKey: number[];
  /** @deprecated decoy */
  invSbox: number[];
  checksum: number;
  origLen: number;
  seed: number;
  foldIv: number;
  mul: number;
  invMul: number;
  addKey: number;
  roll: number;
  f0: number;
  f1: number;
  rounds: number;
}

function modInverseOdd(a: number): number {
  a &= 0xff;
  for (let b = 1; b < 256; b += 2) if (((a * b) & 0xff) === 1) return b;
  return 1;
}

function rotl32(x: number, r: number): number {
  r &= 31;
  return ((x << r) | (x >>> (32 - r))) >>> 0;
}

const SURFACE_LEAKS = [
  "_ELC",
  "_i32",
  "_paT1",
  "while true",
  "lattice4=1",
  "soaStream=1",
  "0BADF00D",
  "0badf00d",
  "195948557",
  "hookfunction",
  "Kick(",
  "bit32",
];

export function surfaceLeakIn(s: string): boolean {
  return SURFACE_LEAKS.some((t) => s.includes(t));
}

function arxStreamByte(
  i: number,
  seed: number,
  mul: number,
  addKey: number,
  roll: number,
  f0: number,
  f1: number,
  rounds: number
): number {
  let s = (seed + (i + 1) * (roll + 1)) >>> 0;
  for (let r = 0; r < rounds; r++) {
    s = (s + addKey + f0) >>> 0;
    s = rotl32(s, 5 + (r & 7));
    s = (s * mul) >>> 0;
    s = (s + f1 + i) >>> 0;
    s = rotl32(s, 3);
  }
  return s & 0xff;
}

/** OUTER: Eternal ARX stream + modular add + base85 */
export function encryptAndEncode(input: string, rng: () => number): EternalBlob {
  const encoder = new TextEncoder();
  const raw = Array.from(encoder.encode(input));
  return encryptAndEncodeFromBytes(raw, rng);
}

function sealArxBytes(
  raw: number[],
  seed0: number,
  mul: number,
  invMul: number,
  addKey: number,
  roll: number,
  f0: number,
  f1: number,
  rounds: number
): EternalBlob {
  const origLen = raw.length;
  const foldIv = (seed0 >>> 0) || 1;
  const checksum = envelopeIntegrityFold(new Uint8Array(raw), foldIv);
  let seed = seed0 >>> 0;
  if (seed === 0) seed = 1;
  let f1x = f1;
  const b = new Uint8Array(raw.length);
  let blob = "";
  for (let attempt = 0; attempt < 24; attempt++) {
    if (attempt > 0) {
      seed = (seed + 0x51edc001 + attempt * 19) >>> 0;
      if (seed === 0) seed = 1;
      f1x = 1 + ((f1x + attempt * 3) % 254);
    }
    const n = raw.length;
    for (let i = 0; i < n; i++) b[i] = raw[i]! & 0xff;
    for (let i = 0; i < n; i++) {
      const k = arxStreamByte(i, seed, mul, addKey, roll, f0, f1x, rounds);
      b[i] = (b[i]! + k + ((i * roll + addKey) & 0xff)) & 0xff;
    }
    let acc = (seed + f0) & 0xff;
    for (let i = n - 1; i >= 0; i--) {
      const k = arxStreamByte(i + 17, seed, mul, addKey, roll, f1x, f0, rounds);
      b[i] = (b[i]! + acc + k) & 0xff;
      acc = b[i]!;
    }
    for (let i = 0; i < n; i++) {
      if ((i & 1) === 1) {
        const x = b[i]!;
        b[i] = ((x << 4) | (x >>> 4)) & 0xff;
      }
    }
    blob = base85Encode(b);
    if (!surfaceLeakIn(blob)) break;
  }
  return {
    blob,
    xorKey: [],
    invSbox: [],
    checksum,
    origLen,
    seed,
    foldIv,
    mul,
    invMul,
    addKey,
    roll,
    f0,
    f1: f1x,
    rounds,
  };
}

/** Eternal ARX + base85 over raw bytes (avoids UTF-8 re-encoding of Tide ciphertext). */
export function encryptAndEncodeFromBytes(
  rawIn: number[],
  rng: () => number,
  fixed?: ArxParams
): EternalBlob {
  const raw = rawIn.map((x) => x & 0xff);
  const params = fixed ?? drawArxParams(rng);
  return sealArxBytes(
    raw,
    params.seed,
    params.mul,
    params.invMul,
    params.addKey,
    params.roll,
    params.f0,
    params.f1,
    params.rounds
  );
}

export function compressToBase85(input: string): string {
  const encoder = new TextEncoder();
  return base85Encode(encoder.encode(input));
}

export function compressBytesToBase85(input: Uint8Array): string {
  return base85Encode(input);
}

/** Strip Lua/Luau `--[[...]]` and `--...` comments (best-effort outside strings). */
export function stripLuaComments(src: string): string {
  let out = "";
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i]!;
    // long string
    if (c === "[" && src[i + 1] === "[") {
      let j = i + 2;
      while (j < n && !(src[j] === "]" && src[j + 1] === "]")) j++;
      out += src.slice(i, Math.min(j + 2, n));
      i = Math.min(j + 2, n);
      continue;
    }
    if (c === "[" && src[i + 1] === "=") {
      let eq = 0;
      let k = i + 1;
      while (src[k] === "=") {
        eq++;
        k++;
      }
      if (src[k] === "[") {
        const close = "]" + "=".repeat(eq) + "]";
        const end = src.indexOf(close, k + 1);
        if (end !== -1) {
          out += src.slice(i, end + close.length);
          i = end + close.length;
          continue;
        }
      }
    }
    // short / long string literals — copy through
    if (c === '"' || c === "'") {
      const q = c;
      out += c;
      i++;
      while (i < n) {
        const d = src[i]!;
        out += d;
        if (d === "\\" && i + 1 < n) {
          out += src[i + 1]!;
          i += 2;
          continue;
        }
        i++;
        if (d === q) break;
      }
      continue;
    }
    // long comment --[=[...]=]
    if (c === "-" && src[i + 1] === "-" && src[i + 2] === "[") {
      let eq = 0;
      let k = i + 3;
      while (src[k] === "=") {
        eq++;
        k++;
      }
      if (src[k] === "[") {
        const close = "]" + "=".repeat(eq) + "]";
        const end = src.indexOf(close, k + 1);
        i = end === -1 ? n : end + close.length;
        continue;
      }
    }
    // short comment
    if (c === "-" && src[i + 1] === "-") {
      i += 2;
      while (i < n && src[i] !== "\n" && src[i] !== "\r") i++;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

/**
 * Collapse Lua source to a single dense line (Hostile shipped form).
 * Space-joining turns `end\n_gd=...` into invalid `end_gd`. Always-`;` breaks
 * multi-line tables (`{;` ). Insert `;` only when the previous line ends with a
 * keyword/closer that would glue to the next line's start token; otherwise space.
 * Post-pass safety net: `/\bend([A-Za-z_])/g` → `end;$1` on final string.
 */
export function collapseLuaToOneLine(src: string): string {
  const stripped = stripLuaComments(src);
  const lines = stripped
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (lines.length === 0) return "";
  const startsStmt = /^[A-Za-z_([]/;
  const isFuncHeader = (s: string) => /\bfunction\b[\w.\s]*\([^)]*\)$/.test(s);
  const isBlockOpen = (s: string) => /\b(?:then|else|do|repeat)$/.test(s);
  const parts: string[] = [lines[0]!];
  for (let i = 1; i < lines.length; i++) {
    const prev = lines[i - 1]!;
    const next = lines[i]!;
    const elseifJoin = /\belse$/.test(prev) && /^if\b/.test(next);
    if (elseifJoin || /[;,]$/.test(prev) || isBlockOpen(prev) || isFuncHeader(prev)) {
      parts.push(" ", next);
      continue;
    }
    if (/[({\[.,:]$/.test(prev) || /^[,)]/.test(next)) {
      parts.push(" ", next);
      continue;
    }
    const needSemi = startsStmt.test(next);
    parts.push(needSemi ? ";" : " ", next);
  }
  let out = parts.join("");
  // Safety net — end only, never else/then (else+if must remain elseif).
  // Outside strings only — Hostile base85 may contain the letters "endX".
  out = mapOutsideLuaStrings(out, (chunk) =>
    chunk.replace(/\bend([A-Za-z_])/g, "end;$1")
  );
  // Do NOT globally collapse `;;` — Hostile base85 blobs may contain `;;`
  // and collapseLuaToOneLine also runs on the outer envelope. Avoid creating
  // empty statements upstream instead (block-open / function-header joins).
  return out;
}

function longStringLevel(s: string): number {
  // Also reject boundary overlap: blob "foo]" + closer "]]" => "foo]]]" which
  // Lua closes early (content "]" + closer first "]"). Require the close
  // delimiter to appear only as the suffix we append, never earlier.
  let level = 0;
  for (;;) {
    const close = "]" + "=".repeat(level) + "]";
    if ((s + close).indexOf(close) === s.length) return level;
    level++;
    if (level > 64) return level; // pathological; caller may chunk/escape
  }
}

/**
 * Embed arbitrary base85/ciphertext as a Lua string expression.
 * Never raw `[[blob]]` when blob contains `]]` — uses a safe long-string level,
 * or chunked table.concat so a ciphertext `]]` cannot close the literal early.
 */
function embedBlobExpr(blob: string, rng?: () => number): string {
  const one = (s: string): string => {
    const lvl = longStringLevel(s);
    const open = "[" + "=".repeat(lvl) + "[";
    const close = "]" + "=".repeat(lvl) + "]";
    if (!s.includes(close)) return open + s + close;
    let esc = "";
    for (let j = 0; j < s.length; j++) {
      const ch = s[j]!;
      if (ch === "\\" || ch === '"') esc += "\\" + ch;
      else if (ch === "\n") esc += "\\n";
      else if (ch === "\r") esc += "\\r";
      else if (ch === "\0") esc += "\\0";
      else esc += ch;
    }
    return `"${esc}"`;
  };
  const nParts = rng ? 3 + Math.floor(rng() * 5) : 1;
  if (nParts <= 1 || blob.length < 48) return one(blob);
  const size = Math.max(8, Math.ceil(blob.length / nParts));
  const chunks: string[] = [];
  for (let i = 0; i < blob.length; i += size) chunks.push(blob.slice(i, i + size));
  const n = chunks.length;
  const perm = Array.from({ length: n }, (_, i) => i);
  if (rng) {
    for (let i = n - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1));
      const t = perm[i]!;
      perm[i] = perm[j]!;
      perm[j] = t;
    }
  }
  const names: string[] = [];
  const usedN = new Set<string>();
  const a = "abcdefghjkmnpqrstuvwxyz";
  for (let i = 0; i < n; i++) {
    let nm = "_";
    let h = (i + 1) * 17 + (rng ? Math.floor(rng() * 4096) : i * 31);
    for (let k = 0; k < 3; k++) {
      nm += a[h % a.length]!;
      h = (h * 131 + 7) >>> 0;
    }
    let g = 0;
    while (usedN.has(nm)) {
      g++;
      nm = "_" + a[(h + g) % a.length]! + g.toString(16);
    }
    usedN.add(nm);
    names.push(nm);
  }
  const inv: number[] = new Array(n);
  for (let i = 0; i < n; i++) inv[perm[i]!] = i;
  let lua = `(function()`;
  for (let i = 0; i < n; i++) {
    lua += `local ${names[i]}=${one(chunks[perm[i]!]!)};`;
  }
  lua += `return ${inv.map((ix) => names[ix]!).join("..")} end)()`;
  return lua;
}

function obfU8(n: number, rng: () => number): string {
  n = n & 0xff;
  const a = 1 + Math.floor(rng() * 40);
  return `(${n + a}-${a})`;
}

function obfU32(n: number, rng: () => number, ops?: CustomBitops): string {
  n = n >>> 0;
  const a = (Math.floor(rng() * 0x7fffffff) >>> 0) || 1;
  const c = (n - a) >>> 0;
  if (ops) return ops.call("band", `${a}+${c}`, "0xFFFFFFFF");
  return `bit32.band(${a}+${c},0xFFFFFFFF)`;
}


/** Dense Hostile bootstrap locals — short underscore + rng letters (avoid _ARX/_D85 tells). */
function mangleBootId(rng: () => number, used: Set<string>, n = 2): string {
  const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
  for (let attempt = 0; attempt < 64; attempt++) {
    let s = "_";
    const len = n + (attempt > 16 ? 1 : 0);
    for (let i = 0; i < len; i++) s += alpha[Math.floor(rng() * alpha.length)]!;
    if (!used.has(s)) {
      used.add(s);
      return s;
    }
  }
  const fallback = "_" + Math.floor(rng() * 1e9).toString(36);
  used.add(fallback);
  return fallback;
}



/** Byte list for a latin1 string (Lua string.char args). */
function charBytes(s: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < s.length; i++) out.push(s.charCodeAt(i) & 0xff);
  return out;
}

/**
 * Phase 10: polymorphic load/loadstring fetch — no plaintext `loadstring` / bare `load`
 * identifiers. Build name via string.char / table.concat of build-unique pieces, then
 * index _G. Eternal ARX outer only.
 */
function emitPolyLoader(
  rng: () => number,
  used: Set<string>,
  strs: CustomStrings
): { decls: string; loaderId: string; poolPreamble: string } {
  const loaderId = mangleBootId(rng, used, 2);
  const gId = mangleBootId(rng, used, 2);
  const nLong = mangleBootId(rng, used, 2);
  const nShort = mangleBootId(rng, used, 2);
  const mode = Math.floor(rng() * 3);

  let buildLong: string;
  let buildShort: string;
  let poolPreamble = "";

  if (mode === 0) {
    // Phase 26: encrypted byte-table pool → `_M(i)` (no string.char call sites)
    const pool = strs.emitStrPool(["loadstring", "load"]);
    poolPreamble = pool.preamble;
    buildLong = pool.get(1);
    buildShort = pool.get(2);
  } else if (mode === 1) {
    // Direct façade materialize (opaque `_c(…)` bytes)
    buildLong = strs.emitStr("loadstring");
    buildShort = strs.emitStr("load");
  } else {
    // Split + concat of façade pieces
    const cut = 1 + Math.floor(rng() * 8); // 1..8 within loadstring
    const a = "loadstring".slice(0, cut);
    const b = "loadstring".slice(cut);
    const t1 = mangleBootId(rng, used, 1);
    const t2 = mangleBootId(rng, used, 1);
    buildLong =
      `(function() local ${t1}=${strs.emitStr(a)};local ${t2}=${strs.emitStr(b)};return ${t1}..${t2} end)()`;
    buildShort = strs.emitStr("load");
  }

  // P0e+anti-AI: probe chunk env via decimal-escaped getfenv — no cleartext getfenv id.
  // Same fail-closed path (loader miss → opaque-error); do not soft-skip under logger.
  const gfEsc = decimalEscLiteral("getfenv");
  const decls =
    `local ${gId}=_ENV;` +
    `local ${nLong}=${buildLong};` +
    `local ${nShort}=${buildShort};` +
    `local ${loaderId}=${gId}[${nLong}] or ${gId}[${nShort}];` +
    `if not ${loaderId} then ` +
    `local _gf=(type(_ENV)=="table" and _ENV[${gfEsc}])or(${gId} and ${gId}[${gfEsc}]);` +
    `local _e=(type(_gf)=="function" and (_gf(0) or _gf())) or _ENV;` +
    `if type(_e)=="table" then ${loaderId}=_e[${nLong}] or _e[${nShort}] end;` +
    `end;` +
    `if not ${loaderId} and type(rawget)=="function" then ` +
    `${loaderId}=rawget(${gId},${nLong}) or rawget(${gId},${nShort});` +
    `end;`;
  return { decls, loaderId, poolPreamble };
}

export type EnvelopeOpts = {
  /** @deprecated Phase 22: outer nlProbe removed; ignored. */
  maxNewlines?: number;
  chunkName?: string;
  /** Phase 14: emit decoy ciphertext blobs that must checksum-verify before real decrypt. */
  decoyBlobs?: boolean;
  /** Phase 15: Eternal Tide key for inner plaintext (set by wrapHostileRuntimeEnvelope).
   *  Phase 25: `salt` field is the RAW salt; runtime mixes blob length via saltExpr. */
  tideKey?: TideKey;
  /** Phase 25: when set with tideKey, Tide saltExpr = mix(raw, #blob). */
  tideBlobLenBind?: boolean;
  /** Phase 15: metamorphic bootstrap shape (0..3); random if omitted. */
  morphShape?: number;
};

type BootIds = {
  B: string; D85: string; ARX: string; ks: string; V: string; raw: string; p: string;
  ok: string; fn: string; seed: string; mul: string; ak: string; rl: string;
  f0: string; f1: string; rd: string; v: string; o: string; n: string; acc: string;
  src: string; tide: string; st: string;
};

function emitDecoyBlobBlock(
  rng: () => number,
  used: Set<string>,
  ops: CustomBitops,
  strs?: CustomStrings,
  /** Phase 30: dual morph — decoy structural shape (may differ from live morph) */
  decoyMorph: number = 0
): string {
  const junk =
    "return(function()local _=" +
    String(1 + Math.floor(rng() * 1e6)) +
    ";return _ end)()";
  const dBlob = encryptAndEncode(junk, rng);
  const dId = mangleBootId(rng, used, 3);
  const dRaw = mangleBootId(rng, used, 3);
  const dP = mangleBootId(rng, used, 3);
  // Phase 27: aggressively mangle remaining readable decoy locals (_dd/_da/_dv/ks/…)
  const dd = mangleBootId(rng, used, 3);
  const da = mangleBootId(rng, used, 3);
  const dv = mangleBootId(rng, used, 3);
  const ks = mangleBootId(rng, used, 2);
  const seedL = mangleBootId(rng, used, 2);
  const mulL = mangleBootId(rng, used, 2);
  const akL = mangleBootId(rng, used, 2);
  const rlL = mangleBootId(rng, used, 2);
  const f0L = mangleBootId(rng, used, 2);
  const f1L = mangleBootId(rng, used, 2);
  const rdL = mangleBootId(rng, used, 2);
  const vL = mangleBootId(rng, used, 2);
  const oL = mangleBootId(rng, used, 2);
  const nL = mangleBootId(rng, used, 1);
  const accL = mangleBootId(rng, used, 2);
  const failDecoy = emitFailStmt(rng, { at: true });
  const dSeed = obfU32(dBlob.seed, rng, ops);
  const dMul = obfU8(dBlob.mul, rng);
  const dAk = obfU8(dBlob.addKey, rng);
  const dRl = obfU8(dBlob.roll, rng);
  const dF0 = obfU8(dBlob.f0, rng);
  const dF1 = obfU8(dBlob.f1, rng);
  const dRd = obfU8(dBlob.rounds, rng);
  let body =
    `local ${dId}=${embedBlobExpr(dBlob.blob)};` +
    `do local function ${dd}(s)s=s:gsub("%s","");s=s:gsub("z",string.char(33):rep(5));local o={};` +
      `for i=1,#s,5 do local d,e,f,g,h=string.byte(s,i,i+4);` +
      `local v=(d-33)*52200625+(e-33)*614125+(f-33)*7225+(g-33)*85+(h-33);` +
      `o[#o+1]=string.char(bit32.band(bit32.rshift(v,24),255),bit32.band(bit32.rshift(v,16),255),bit32.band(bit32.rshift(v,8),255),bit32.band(v,255)) end;return string.sub(table.concat(o),1,${dBlob.origLen}) end;` +
      `local function ${da}(data)` +
      `local ${seedL}=${dSeed};local ${mulL}=${dMul};local ${akL}=${dAk};` +
      `local ${rlL}=${dRl};local ${f0L}=${dF0};local ${f1L}=${dF1};local ${rdL}=${dRd};` +
      `local function ${ks}(i,seed,mul,ak,rl,f0,f1,rd)i=i or 0;seed=seed or 0;mul=mul or 1;ak=ak or 0;rl=rl or 1;f0=f0 or 0;f1=f1 or 0;rd=rd or 4;` +
      `local s=bit32.band(seed+((i+1)*(rl+1)),0xFFFFFFFF);` +
      `for r=0,(rd or 4)-1 do s=bit32.band(s+ak+f0,0xFFFFFFFF);local rr=5+bit32.band(r or 0,7);local sh=bit32.band(32-rr,31);` +
      `if sh==0 then s=bit32.band(bit32.lshift(s,rr),0xFFFFFFFF) else s=bit32.band(bit32.bor(bit32.lshift(s,rr),bit32.rshift(s,sh)),0xFFFFFFFF) end;` +
      `s=bit32.band(s*mul,0xFFFFFFFF);s=bit32.band(s+f1+i,0xFFFFFFFF);` +
      `s=bit32.band(bit32.bor(bit32.lshift(s,3),bit32.rshift(s,29)),0xFFFFFFFF) end;return bit32.band(s,0xFF) end;` +
      `local ${vL}={};for i=1,#data do ${vL}[i]=string.byte(data,i) end;local ${nL}=#${vL};` +
      `for j=1,${nL} do if bit32.band(j-1,1)==1 then local x=${vL}[j] or 0;${vL}[j]=bit32.band(bit32.bor(bit32.lshift(x,4),bit32.rshift(x,4)),0xFF) end end;` +
      `do local ${accL}=bit32.band(${seedL}+${f0L},0xFF);for j=${nL},1,-1 do local k=${ks}((j-1)+17,${seedL},${mulL},${akL},${rlL},${f1L},${f0L},${rdL});local cur=${vL}[j] or 0;${vL}[j]=bit32.band(cur-${accL}-k+512,0xFF);${accL}=cur end end;` +
      `for j=1,${nL} do local k=${ks}(j-1,${seedL},${mulL},${akL},${rlL},${f0L},${f1L},${rdL});${vL}[j]=bit32.band((${vL}[j] or 0)-k-bit32.band((j-1)*${rlL}+${akL},0xFF)+512,0xFF) end;` +
      `local ${oL}={};for i=1,${nL} do ${oL}[i]=string.char(${vL}[i]) end;return table.concat(${oL}) end;` +
      `local function ${dv}(data) local h=${obfU32(dBlob.foldIv, rng, ops)};for i=1,#data do local b=string.byte(data,i);h=bit32.band(h+b+bit32.bor(bit32.lshift(h,5),bit32.rshift(h,27)),0xFFFFFFFF);do local x=bit32.bxor(h,bit32.rshift(h,11));local a,c=bit32.band(x,0xFFFF),bit32.rshift(x,16);local lo=a*0x0193;local mid=a*0x0100+c*0x0193;h=bit32.band(lo+bit32.lshift(bit32.band(mid,0xFFFF),16),0xFFFFFFFF) end;end;h=bit32.bxor(h,bit32.rshift(h,16));if h==0 then h=1 end;return h end;` +
      `local ${dRaw}=${dd}(${dId});local ${dP}=${da}(${dRaw});` +
      `if ${dv}(${dP})~=${dBlob.checksum} then ${failDecoy} end;` +
      `${dRaw}=nil;${dP}=nil;${dId}=nil;end;`;
  body = ops.rewrite(body);
  if (strs) body = strs.rewrite(body);
  // Phase 30: wrap decoy in alternate morph skeleton (dual morph vs live path)
  const dm = decoyMorph & 3;
  if (dm === 1) {
    const s0 = 40 + Math.floor(rng() * 80);
    const s1 = s0 + 1 + Math.floor(rng() * 20);
    const s2 = s1 + 1 + Math.floor(rng() * 20);
    const sEnd = s2 + 1 + Math.floor(rng() * 20);
    const st = mangleBootId(rng, used, 2);
    body =
      `local ${st}=${s0};while ${st}~=${sEnd} do ` +
      `if ${st}==${s0} then ${body}${st}=${s1} ` +
      `elseif ${st}==${s1} then ${st}=${s2} ` +
      `elseif ${st}==${s2} then ${st}=${sEnd} else ${st}=${sEnd} end end;`;
  } else if (dm === 2) {
    body = `do ${body} end;`;
  } else if (dm === 3) {
    const fn = mangleBootId(rng, used, 3);
    body = `local function ${fn}() ${body} end;${fn}();`;
  }
  return body;
}

/**
 * Tiny dense Hostile bootstrap: Eternal ARX decrypt → Tide decrypt → poly load.
 * Phase 15: metamorphic structural variants (state machine / op order / layout)
 * so two builds do not share the same decrypt stub skeleton.
 */
export function generateHostileEnvelopeBootstrap(
  blob: EternalBlob,
  rng: () => number,
  opts?: EnvelopeOpts
): string {
  const chunkName = opts?.chunkName ?? "e";
  const tideKey = opts?.tideKey;
  const morph =
    opts?.morphShape !== undefined
      ? opts.morphShape & 3
      : Math.floor(rng() * 4);

  const failNoLoad = emitFailStmt(rng, { at: true, kind: "opaque-error" });
  const failBad = emitFailStmt(rng, { at: true, kind: "opaque-error" });
  const failAb = emitFailStmt(rng, { at: true });
  const failCs = emitFailStmt(rng, { at: true });

  const used = new Set<string>();
  const bitops = createCustomBitops(rng, used);
  const strs = createCustomStrings(rng, used);
  const strPreamble = strs.emitPreamble();
  const bitPreamble = bitops.emitPreamble();

  const seed = obfU32(blob.seed, rng, bitops);
  const mul = obfU8(blob.mul, rng);
  const ak = obfU8(blob.addKey, rng);
  const rl = obfU8(blob.roll, rng);
  const f0 = obfU8(blob.f0, rng);
  const f1 = obfU8(blob.f1, rng);
  const rd = obfU8(blob.rounds, rng);
  const origLen = blob.origLen;
  const checksum = blob.checksum;
  const blobLen = blob.blob.length;

  const id: BootIds = {
    B: mangleBootId(rng, used, 2),
    D85: mangleBootId(rng, used, 3),
    ARX: mangleBootId(rng, used, 3),
    ks: mangleBootId(rng, used, 2),
    V: mangleBootId(rng, used, 2),
    raw: mangleBootId(rng, used, 2),
    p: mangleBootId(rng, used, 2),
    ok: mangleBootId(rng, used, 2),
    fn: mangleBootId(rng, used, 2),
    seed: mangleBootId(rng, used, 2),
    mul: mangleBootId(rng, used, 2),
    ak: mangleBootId(rng, used, 2),
    rl: mangleBootId(rng, used, 2),
    f0: mangleBootId(rng, used, 2),
    f1: mangleBootId(rng, used, 2),
    rd: mangleBootId(rng, used, 2),
    v: mangleBootId(rng, used, 2),
    o: mangleBootId(rng, used, 2),
    n: mangleBootId(rng, used, 1),
    acc: mangleBootId(rng, used, 2),
    src: mangleBootId(rng, used, 2),
    tide: mangleBootId(rng, used, 2),
    st: mangleBootId(rng, used, 2),
  };

  const poly = emitPolyLoader(rng, used, strs);
  const loaderRef = poly.loaderId;

  let decoys = "";
  if (opts?.decoyBlobs !== false) {
    const nDecoy = 1;
    for (let di = 0; di < nDecoy; di++) {
      // Phase 30: dual morph — decoys use shape != live morph
      const decoyMorph = (morph + 1 + di) & 3;
      decoys += emitDecoyBlobBlock(rng, used, bitops, strs, decoyMorph);
    }
  }

  // Assignment form (no `local`) — morph 1/2 hoist decls so Luau if/do scope
  // cannot hide B/raw/p/fn from later stages (Lead H2/H3).
  const blobAssign = `${id.B}=${embedBlobExpr(blob.blob, rng)};`;
  const blobLit = `local ${id.B}=${embedBlobExpr(blob.blob, rng)};`;
  let frameCheck = "";
  // Phase 22: outer nlProbe (debug.getinfo newline budget) removed — reconstructable AT.
  // Integrity = env-fingerprint → Weave/Tide salts inside encrypted VIP. Blob frameCheck stays.

  const d85Fn =
    `local function ${id.D85}(s)s=s:gsub("%s","");s=s:gsub("z",string.char(33):rep(5));local o={};` +
    `for i=1,#s,5 do local d,e,f,g,h=string.byte(s,i,i+4);` +
    `local v=(d-33)*52200625+(e-33)*614125+(f-33)*7225+(g-33)*85+(h-33);` +
    `o[#o+1]=string.char(bit32.band(bit32.rshift(v,24),255),bit32.band(bit32.rshift(v,16),255),bit32.band(bit32.rshift(v,8),255),bit32.band(v,255)) end;return string.sub(table.concat(o),1,${origLen}) end;`;

  const arxFn =
    `local function ${id.ARX}(data)` +
    `local ${id.seed}=bit32.band((${seed})+(_kmx or 0),0xFFFFFFFF);local ${id.mul}=${mul};local ${id.ak}=${ak};local ${id.rl}=${rl};` +
    `local ${id.f0}=${f0};local ${id.f1}=${f1};local ${id.rd}=${rd};` +
    `local function ${id.ks}(i,seed,mul,ak,rl,f0,f1,rd)` +
    `i=i or 0;seed=seed or 0;mul=mul or 1;ak=ak or 0;rl=rl or 1;f0=f0 or 0;f1=f1 or 0;rd=rd or 4;` +
    `local s=bit32.band(seed+((i+1)*(rl+1)),0xFFFFFFFF);` +
    `for r=0,(rd or 4)-1 do s=bit32.band(s+ak+f0,0xFFFFFFFF);` +
    `local rr=5+bit32.band(r or 0,7);local sh=bit32.band(32-rr,31);` +
    `if sh==0 then s=bit32.band(bit32.lshift(s,rr),0xFFFFFFFF) else s=bit32.band(bit32.bor(bit32.lshift(s,rr),bit32.rshift(s,sh)),0xFFFFFFFF) end;` +
    `s=bit32.band(s*mul,0xFFFFFFFF);s=bit32.band(s+f1+i,0xFFFFFFFF);` +
    `s=bit32.band(bit32.bor(bit32.lshift(s,3),bit32.rshift(s,29)),0xFFFFFFFF) end;` +
    `return bit32.band(s,0xFF) end;` +
    `local ${id.v}={};for i=1,#data do ${id.v}[i]=string.byte(data,i) end;local ${id.n}=#${id.v};` +
    `for j=1,${id.n} do if bit32.band(j-1,1)==1 then local x=${id.v}[j] or 0;${id.v}[j]=bit32.band(bit32.bor(bit32.lshift(x,4),bit32.rshift(x,4)),0xFF) end end;` +
    `do local ${id.acc}=bit32.band(${id.seed}+${id.f0},0xFF);for j=${id.n},1,-1 do local k=${id.ks}((j-1)+17,${id.seed},${id.mul},${id.ak},${id.rl},${id.f1},${id.f0},${id.rd});local cur=${id.v}[j] or 0;${id.v}[j]=bit32.band(cur-${id.acc}-k+512,0xFF);${id.acc}=cur end end;` +
    `for j=1,${id.n} do local k=${id.ks}(j-1,${id.seed},${id.mul},${id.ak},${id.rl},${id.f0},${id.f1},${id.rd});${id.v}[j]=bit32.band((${id.v}[j] or 0)-k-bit32.band((j-1)*${id.rl}+${id.ak},0xFF)+512,0xFF) end;` +
    `local ${id.o}={};for i=1,${id.n} do ${id.o}[i]=string.char(${id.v}[i]) end;return table.concat(${id.o}) end;`;

  const verifyFn =
    `local function ${id.V}(data) local h=${obfU32(blob.foldIv ?? blob.seed, rng, bitops)};for i=1,#data do ` +
    `local b=string.byte(data,i);h=bit32.band(h+b+bit32.bor(bit32.lshift(h,5),bit32.rshift(h,27)),0xFFFFFFFF);` +
    `do local x=bit32.bxor(h,bit32.rshift(h,11));local a,c=bit32.band(x,0xFFFF),bit32.rshift(x,16);` +
    `local d,e=0x0193,0x0100;local lo=a*d;local mid=a*e+c*d;h=bit32.band(lo+bit32.lshift(bit32.band(mid,0xFFFF),16),0xFFFFFFFF) end;` +
    `end;h=bit32.bxor(h,bit32.rshift(h,16));if h==0 then h=1 end;return h end;`;

  // Decrypt core: D85 → ARX → checksum → optional Tide → load
  const decryptBody =
    `${id.raw}=${id.D85}(${id.B});${id.p}=${id.ARX}(${id.raw});if ${id.V}(${id.p})~=${checksum} then ${failCs} end;` +
    `do local _L=#(${id.raw} or "");if _L>0 then ${id.raw}=string.char(0):rep(((_L)<4096 and (_L) or 4096)) end;end;` +
    `${id.raw}=nil;${id.B}=nil;`;
  // Morph 0/3: declare+assign in place. Morph 1/2: use decryptBody after outer hoist.
  let decryptAssign = `local ${id.raw},${id.p};` + decryptBody;

  // Phase 25: capture blob length at outer scope (morph locals are block-scoped)
  const lenId = mangleBootId(rng, used, 2);
  const lenInit = opts?.tideBlobLenBind ? `local ${lenId}=0;` : "";
  if (opts?.tideBlobLenBind) {
    // Capture length after frame-check (B may be nil'd before Tide); outer-scope local.
    frameCheck = `${lenId}=#${id.B};`;
  }

  let tideStep = "";
  if (tideKey) {
    const saltExpr = opts?.tideBlobLenBind
      ? emitMixSaltBlobLenLua(String(tideKey.salt >>> 0), lenId)
      : undefined;
    tideStep =
      `local ${id.tide};` +
      emitTideStringDecryptLua(id.p, id.tide, tideKey, 0xa000, saltExpr) +
      `${id.p}=${id.tide};` +
      // Phase 28/29: wipe Tide plaintext buffer (anti-dump / anti-logger)
      `do local _L=#(${id.tide} or "");if _L>0 then ${id.tide}=string.char(0):rep(((_L)<4096 and (_L) or 4096)) end;${id.tide}=nil;end;` +
      `do local _scrub=0;_scrub=nil;end;`;
  }

  // Phase 24: rewrite cleartext bit32.* → custom façade locals (bootstrap + decoys + tide)
  // Phase 26/27: rewrite string.char/byte/sub/gsub/rep + table.concat → opaque binds
  const d85FnR = strs.rewrite(bitops.rewrite(d85Fn));
  const arxFnR = strs.rewrite(bitops.rewrite(arxFn));
  const tideStepR = strs.rewrite(bitops.rewrite(tideStep));
  const decoysR = strs.rewrite(bitops.rewrite(decoys));
  frameCheck = strs.rewrite(bitops.rewrite(frameCheck));
  decryptAssign = strs.rewrite(bitops.rewrite(decryptAssign));
  const verifyFnR = strs.rewrite(bitops.rewrite(verifyFn));

  // Phase 28/29 anti-dump / anti-logger: zero-fill VIP plaintext before nil;
  // drop decrypt helpers + wipe ARX intermediate locals so dumped env /
  // upvalues / tostring hooks retain less of the inner source.
  // P2 Eternal Hearth: probe analysis-shaped env; corrupt plaintext before load if poison
  const hearthName = mangleBootId(rng, used, 2);
  const hearthProbe = emitHearthContribLua(hearthName);
  const hearthGate = emitHearthEnvelopeGateLua(hearthName, id.p, failBad);
  const loadBody =
    hearthProbe +
    emitHearthLoaderHookCheckLua(hearthName, loaderRef) +
    hearthGate +
    `${id.ok},${id.fn}=${decimalGlobal("pcall")}(${loaderRef},${id.p},"${chunkName}");` +
    `do local _L=#(${id.p} or "");if _L>0 then ${id.p}=string.char(0):rep(((_L)<4096 and (_L) or 4096)) end;${id.p}=nil;end;` +
    `${id.raw}=nil;${id.B}=nil;${id.D85}=nil;${id.ARX}=nil;${id.V}=nil;` +
    // Phase 29: scrub poly-loader / seed locals that may hold plaintext residue
    `do local _z=0;_z=nil;end;` +
    `${hearthName}=nil;` +
    `if not ${id.ok} or type(${id.fn})~="function" then ${failBad} end;`;
  let loadStep =
    `local ${id.ok},${id.fn};` + loadBody;
  loadStep = strs.rewrite(bitops.rewrite(loadStep));
  const decryptBodyR = strs.rewrite(bitops.rewrite(decryptBody));
  const loadBodyR = strs.rewrite(bitops.rewrite(loadBody));
  const retStep = `return ${id.fn}(...)`;

  // Phase 27: opaque string-lib + table.concat bind first; rewrite hot string.*/concat
  const head =
    `return(function(_kmx,...)` +
    strPreamble +
    poly.poolPreamble +
    strs.rewrite(poly.decls) +
    strs.rewrite(bitPreamble) +
    lenInit +
    `if not ${loaderRef} then ${strs.rewrite(bitops.rewrite(failNoLoad))} end;`;
  const tail = `end)(0,...)`;


  // Phase 15 metamorphic shapes — different skeleton / op order / nesting
  // Phase 28: shuffle helper decl order (poly dimension — bootstrap local order)
  const helpers = [d85FnR, arxFnR, verifyFnR];
  for (let i = helpers.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const t = helpers[i]!;
    helpers[i] = helpers[j]!;
    helpers[j] = t;
  }
  const [h0, h1, h2] = helpers;

  if (morph === 0) {
    // Phase 30: shuffle more bootstrap statement order (decoys vs helpers)
    const prep: string[] = [decoysR, h0 + h1 + h2];
    if (rng() < 0.5) {
      const t = prep[0]!;
      prep[0] = prep[1]!;
      prep[1] = t;
    }
    // Linear core after prep: blob → checks → decrypt → tide → load
    return (
      head +
      prep[0] +
      prep[1] +
      blobLit +
      frameCheck +
      decryptAssign +
      tideStepR +
      loadStep +
      retStep +
      tail
    );
  }

  if (morph === 1) {
    // State machine: numbered stages, helpers defined up front.
    // H2: Luau scopes `local` to each if/elseif branch — hoist B/raw/p/ok/fn so
    // frameCheck / tide / load / retStep all see the same bindings.
    const s0 = 100 + Math.floor(rng() * 200);
    const s1 = s0 + 1 + Math.floor(rng() * 50);
    const s2 = s1 + 1 + Math.floor(rng() * 50);
    const s3 = s2 + 1 + Math.floor(rng() * 50);
    const s4 = s3 + 1 + Math.floor(rng() * 50);
    const s5 = s4 + 1 + Math.floor(rng() * 50);
    const sEnd = s5 + 1 + Math.floor(rng() * 50);
    const hoist =
      `local ${id.B},${id.raw},${id.p},${id.ok},${id.fn};`;
    return (
      head +
      h0 +
      h1 +
      h2 +
      decoysR +
      hoist +
      `local ${id.st}=${s0};while ${id.st}~=${sEnd} do ` +
      `if ${id.st}==${s0} then ${blobAssign}${id.st}=${s1} ` +
      `elseif ${id.st}==${s1} then ${frameCheck}${id.st}=${s2} ` +
      `elseif ${id.st}==${s2} then ${decryptBodyR}${id.st}=${s3} ` +
      `elseif ${id.st}==${s3} then ${tideStepR || "do end;"}${id.st}=${s4} ` +
      `elseif ${id.st}==${s4} then ${loadBodyR}${id.st}=${s5} ` +
      `elseif ${id.st}==${s5} then ${id.st}=${sEnd} else ${id.st}=${sEnd} end end;` +
      retStep +
      tail
    );
  }

  if (morph === 2) {
    // Phase 30: nested do-blocks + shuffled decoys/helpers relative order.
    // H3: `do local raw/p/fn … end` would drop bindings before tide/load/ret —
    // hoist stage locals; keep do-wrapping for structure only.
    const beforeBlob = rng() < 0.5 ? decoysR + h0 + h1 + h2 : h0 + h1 + h2 + decoysR;
    const hoist =
      `local ${id.B},${id.raw},${id.p},${id.ok},${id.fn};`;
    return (
      head +
      beforeBlob +
      hoist +
      `do ${blobAssign} end;` +
      `do ${frameCheck} end;` +
      `do ${decryptBodyR} end;` +
      (tideStepR ? `do ${tideStepR} end;` : "") +
      `do ${loadBodyR} end;` +
      retStep +
      tail
    );
  }

  // morph === 3: reverse helper layout + load wrapped in nested function
  const bootFn = mangleBootId(rng, used, 3);
  return (
    head +
    h0 +
    h1 +
    h2 +
    decoysR +
    blobLit +
    frameCheck +
    `local function ${bootFn}()` +
    decryptAssign +
    tideStepR +
    loadStep +
    `return ${id.fn} end;` +
    `local ${id.fn}=${bootFn}();` +
    retStep +
    tail
  );
}

export function wrapHostileRuntimeEnvelope(
  vipBodyOneLine: string,
  rng: () => number,
  opts?: EnvelopeOpts
): string {
  const flat = collapseLuaToOneLine(vipBodyOneLine);
  try {
    const fs = require("fs") as typeof import("fs");
    if (process.env.EP_DUMP_VIP) fs.writeFileSync(process.env.EP_DUMP_VIP, flat);
  } catch { /* ignore */ }

  // Phase 15: Eternal Tide on envelope inner plaintext (bytes) before Eternal ARX
  // Phase 25: crypto-bind final base85 blob length into Tide salt (build + runtime)
  const tideKeyRaw = opts?.tideKey ?? createTideKey(rng);
  const saltRaw = tideKeyRaw.salt >>> 0;
  const vipBytes = Array.from(new TextEncoder().encode(flat));
  let arx = drawArxParams(rng);
  let blobLen = 0;
  let blob: EternalBlob = encryptAndEncodeFromBytes(
    tideEncryptBytes(
      vipBytes,
      { ...tideKeyRaw, salt: mixSaltWithBlobLen(saltRaw, 0) },
      0xa000
    ),
    rng,
    arx
  );
  for (let iter = 0; iter < 8; iter++) {
    const mixed = mixSaltWithBlobLen(saltRaw, blobLen);
    const tideBytes = tideEncryptBytes(
      vipBytes,
      { ...tideKeyRaw, salt: mixed },
      0xa000
    );
    blob = encryptAndEncodeFromBytes(tideBytes, rng, arx);
    if (surfaceLeakIn(blob.blob)) {
      arx = drawArxParams(rng);
      blobLen = 0;
      continue;
    }
    if (blob.blob.length === blobLen) break;
    blobLen = blob.blob.length;
  }
  // Final pass: salt must match measured length (handles last z-density flip)
  {
    const mixed = mixSaltWithBlobLen(saltRaw, blob.blob.length);
    const tideBytes = tideEncryptBytes(
      vipBytes,
      { ...tideKeyRaw, salt: mixed },
      0xa000
    );
    const blob2 = encryptAndEncodeFromBytes(tideBytes, rng, arx);
    if (blob2.blob.length === blob.blob.length) {
      blob = blob2;
    } else {
      // Rare second flip — one more settle
      const mixed2 = mixSaltWithBlobLen(saltRaw, blob2.blob.length);
      blob = encryptAndEncodeFromBytes(
        tideEncryptBytes(
          vipBytes,
          { ...tideKeyRaw, salt: mixed2 },
          0xa000
        ),
        rng,
        arx
      );
    }
  }
  const boot = generateHostileEnvelopeBootstrap(blob, rng, {
    ...opts,
    tideKey: { ...tideKeyRaw, salt: saltRaw },
    tideBlobLenBind: true,
    morphShape: opts?.morphShape,
  });
  // Phase 24 anti-format: denser packing (no beautifier-friendly spaces)
  return densifyLuaOneLine(boot);
}

