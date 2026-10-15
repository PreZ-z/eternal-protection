/**
 * Eternal Lattice Cipher (ELC) — ARX + affine + Knot S-box
 *
 * Lattice rounds are no longer a linear ARX chain. Phase 69 Knot inserts a
 * per-build 256-entry substitution after every layer; previous-byte output
 * feeds the next lookup. The S-box is affine-encoded on the wire and
 * decoded once at runtime. Aegis (eternal-aegis.ts) remains a separate
 * algebraic family wrapped *around* Lattice.
 */

import {
  aegisEncBytes,
  aegisParams,
  createAegisKeyFromWords,
  emitAegisRebuildLua,
  emitAegisSlotPeelLua,
} from "./eternal-aegis.js";
import { emitFlattenInPlaceLua } from "./typed-const.js";
import { aesEncryptBytes, emitAes128CtrLua, emitAesSlotPeelLua } from "./aes-ctr.js";
import { joinLuaStmts } from "./custom-bitops.js";
import { luaGlyphLiteral } from "./eternal-glyph.js";
import {
  createKnotKey,
  knotEncRound,
  knotDecRound,
  emitKnotOpenLua,
  emitKnotPeelRoundLua,
  type KnotKey,
} from "./eternal-knot.js";
import { PAIR_ROUNDS_BASE } from "./eternal-depth.js";

export type CRng = () => number;


export function emitOpaqueU32(n: number, rng: CRng): string {
  const v = n >>> 0;
  const a = (Math.floor(rng() * 0x100000000) >>> 0);
  const b = (Math.floor(rng() * 0x100000000) >>> 0);
  const c = (v ^ a ^ b) >>> 0;
  return `bit32.bxor(${a},${b},${c})`;
}

/**
 * Phase 61 — per-build mill mixers.
 * Stock golden-ratio constants (0x9E3779B9 / 0x85EBCA6B / …) stay off the wire.
 * m0..m3 drive salt/helix/braid/rift; braidStep/spinMul replace the old 13/7;
 * clan picks the K-walk (ipairs / reverse / stride-2).
 */
export type Mixers = {
  m0: number;
  m1: number;
  m2: number;
  m3: number;
  braidStep: number;
  spinMul: number;
  clan: number;
};

export const STOCK_MIX: Mixers = {
  m0: 0x9e3779b9,
  m1: 0x85ebca6b,
  m2: 0xc2b2ae3d,
  m3: 0x27d4eb2f,
  braidStep: 13,
  spinMul: 7,
  clan: 0,
};

const BANNED_MIX = new Set<number>([
  0x9e3779b9, 0x85ebca6b, 0xc2b2ae3d, 0x27d4eb2f, 0x9e3779b1, 0xa5a5f00d,
]);

function oddU32(rng: CRng): number {
  let x = (Math.floor(rng() * 0x100000000) | 1) >>> 0;
  let guard = 0;
  while ((BANNED_MIX.has(x) || x < 0x10001) && guard++ < 24) {
    x = (x + 2) >>> 0;
    if (x < 3) x = 0x10001;
  }
  return x;
}

export function createMixers(rng: CRng): Mixers {
  const braidSteps = [3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23];
  const spinMuls = [3, 5, 7, 9, 11, 13];
  return {
    m0: oddU32(rng),
    m1: oddU32(rng),
    m2: oddU32(rng),
    m3: oddU32(rng),
    braidStep: braidSteps[Math.floor(rng() * braidSteps.length)]!,
    spinMul: spinMuls[Math.floor(rng() * spinMuls.length)]!,
    clan: Math.floor(rng() * 3),
  };
}

function hexLit(n: number): string {
  return `(0x${(n >>> 0).toString(16).toUpperCase()})`;
}

/** Split a u32 so the full constant never appears as a literal in the dump. */
export function emitMixLit(n: number): string {
  const v = n >>> 0;
  const a = ((v << 16) | (v >>> 16)) >>> 0;
  const b = (v - a) >>> 0;
  return `(bit32.band(${hexLit(a)}+${hexLit(b)},0xFFFFFFFF))`;
}

export function emitMixMul(expr: string, mixer: number): string {
  return `bit32.band((${expr})*${emitMixLit(mixer)},0xFFFFFFFF)`;
}

export function mixIdent(mix: Mixers, salt: number): string {
  const banned = ["_i32", "_ELC", "_elc", "_paT", "while", "Kick"];
  let s = salt >>> 0;
  for (let g = 0; g < 20; g++) {
    const h =
      (Math.imul(mix.m0 ^ s, mix.m1 | 1) ^
        mix.m2 ^
        ((mix.clan + 1) * 0x10001) ^
        mix.braidStep ^
        mix.spinMul ^
        (g * 0x9e77)) >>>
      0;
    const letter = String.fromCharCode(97 + (h % 26));
    const name = `_${letter}${(h >>> 8).toString(16)}`;
    if (!banned.some((b) => name.toLowerCase().includes(b.toLowerCase()))) return name;
    s = (s + 0x10001 + g) >>> 0;
  }
  return `_q${(s >>> 4).toString(16)}`;
}

/** 6 mill orders of braid=0, rift=1, spin=2. Helix always last before Lattice. */
export const MILL_PERMS: readonly (readonly [number, number, number])[] = [
  [0, 1, 2],
  [0, 2, 1],
  [1, 0, 2],
  [1, 2, 0],
  [2, 0, 1],
  [2, 1, 0],
];

export function millExtra(k0: number, mix: Mixers): number {
  return ((k0 & 7) + (mix.clan & 3) + (mix.spinMul & 3)) >>> 0;
}

export function millPermIndex(idx: number, k0: number, mix: Mixers = STOCK_MIX): number {
  return (idx + millExtra(k0, mix)) % 6;
}

function u32(x: number): number {
  return x >>> 0;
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

function rotr16(x: number, r: number): number {
  r &= 15;
  x &= 0xffff;
  return ((x >>> r) | (x << (16 - r))) & 0xffff;
}

function rotl16(x: number, r: number): number {
  r &= 15;
  x &= 0xffff;
  return ((x << r) | (x >>> (16 - r))) & 0xffff;
}

void rotr16;
void rotl16;

/* ─── Legacy token path (no S-box): ARX word cipher only ─── */

export interface CipherKey {
  k: number[];
  rounds: number;
}

export function createCipherKey(rng: CRng): CipherKey {
  return {
    k: [
      (rng() * 0x100000000) >>> 0,
      (rng() * 0x100000000) >>> 0,
      (rng() * 0x100000000) >>> 0,
      (rng() * 0x100000000) >>> 0,
    ],
    rounds: 8 + Math.floor(rng() * 4),
  };
}

/** Speck-like ARX on 32-bit words — no S-box */
export function eternalEncrypt(data: number[], key: CipherKey): number[] {
  let v = data.map((b) => b & 0xff);
  while (v.length < 8 || v.length % 4 !== 0) v.push(0);
  const n = v.length >>> 2;
  const words = new Array(n);
  for (let i = 0; i < n; i++) {
    words[i] =
      (v[i * 4]! |
        (v[i * 4 + 1]! << 8) |
        (v[i * 4 + 2]! << 16) |
        (v[i * 4 + 3]! << 24)) >>>
      0;
  }
  const DELTA = u32(0x9e3779b9 ^ (key.k[0]! & 0xffff));
  let sum = 0;
  let z = words[n - 1]!;
  const rounds = key.rounds + Math.floor(n / 2);
  for (let r = 0; r < rounds; r++) {
    sum = u32(sum + DELTA);
    const e = (sum >>> 2) & 3;
    for (let p = 0; p < n - 1; p++) {
      const y = words[p + 1]!;
      words[p] = u32(
        words[p]! +
          ((((z >>> 5) ^ (y << 2)) + ((y >>> 3) ^ (z << 4))) ^
            ((sum ^ y) + (key.k[(p & 3) ^ e]! ^ z)))
      );
      z = words[p]!;
    }
    const y0 = words[0]!;
    words[n - 1] = u32(
      words[n - 1]! +
        ((((z >>> 5) ^ (y0 << 2)) + ((y0 >>> 3) ^ (z << 4))) ^
          ((sum ^ y0) + (key.k[((n - 1) & 3) ^ e]! ^ z)))
    );
    z = words[n - 1]!;
  }
  const out: number[] = [];
  for (let i = 0; i < n; i++) {
    const w = words[i]!;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

export function emitByteMap(mapVar: string): string {
  const parts: string[] = [];
  for (let i = 0; i < 256; i++) parts.push(`[${i}]=${luaGlyphLiteral(i)}`);
  return `local ${mapVar}={${parts.join(",")}}`;
}

export function emitDecodeBytes(mapVar: string, concatVar: string): string {
  const fn = concatVar.includes(".") ? "_EDcat" : concatVar;
  return `local function ${fn}(t) local o={} for i=1,#t do o[i]=${mapVar}[t[i]] or "" end return table.concat(o) end`;
}

export function emitEncryptedToken(
  plain: string,
  key: CipherKey,
  mapVar: string = "_BM",
  decodeFn: string = "_ED",
  _rng?: CRng
): string {
  const bytes = Array.from(new TextEncoder().encode(plain));
  const enc = eternalEncrypt(bytes, key);
  return `${decodeFn}({${enc.join(",")}})`;
}

export function emitOpaqueCodeIndustrial(
  code: string,
  key: CipherKey,
  rng: CRng
): string {
  const mapVar = "_BM";
  const decFn = "_ED";
  const enc = eternalEncrypt(Array.from(new TextEncoder().encode(code)), key);
  return (
    emitByteMap(mapVar) +
    ";" +
    emitDecodeBytes(mapVar, decFn) +
    `;local _ec={${enc.join(",")}};` +
    `return load(${decFn}(_ec))()`
  );
}

/* ─── ARX keystream (layer A core) ─── */

export interface ArxKey {
  k0: number;
  k1: number;
  k2: number;
  k3: number;
  cbc: number;
}

export function createArxKey(rng: CRng): ArxKey {
  return {
    k0: (rng() * 0x100000000) >>> 0,
    k1: (rng() * 0x100000000) >>> 0,
    k2: (rng() * 0x100000000) >>> 0,
    k3: (rng() * 0x100000000) >>> 0,
    cbc: (1 + Math.floor(rng() * 254)) | 1,
  };
}

export function arxKs(key: ArxKey, salt: number, i: number): number {
  let x = u32(key.k0 ^ key.k1 ^ ((i + 1) * 0x9e37) ^ ((salt + 1) * 0x85eb));
  x = rotl32(u32(x + (key.k2 & 0xffff) + i * 0x45), 7);
  x = u32(x ^ key.k3 ^ rotl32(u32(salt + i * 3), 3));
  x = rotl32(u32(x + key.k0 + i), 9);
  return x & 0xff;
}

export function arxEncrypt(raw: number[], key: ArxKey, salt: number): number[] {
  const b = raw.map((x) => x & 0xff);
  const n = b.length;
  const s = salt & 0xff;
  for (let j = 0; j < n; j++) b[j] = (b[j]! ^ arxKs(key, s, j)) & 0xff;
  const k3b = key.k3 & 0xff;
  for (let j = 1; j < n; j++) {
    b[j] = (b[j]! + b[j - 1]! * key.cbc + k3b + s) & 0xff;
  }
  for (let j = 0; j < n; j++) b[j] = (b[j]! ^ arxKs(key, s ^ 0xa5, n - 1 - j)) & 0xff;
  return b;
}

export function arxDecrypt(enc: number[], key: ArxKey, salt: number): number[] {
  const b = enc.map((x) => x & 0xff);
  const n = b.length;
  const s = salt & 0xff;
  const k3b = key.k3 & 0xff;
  for (let j = 0; j < n; j++) b[j] = (b[j]! ^ arxKs(key, s ^ 0xa5, n - 1 - j)) & 0xff;
  for (let j = n - 1; j >= 1; j--) {
    b[j] = (b[j]! - b[j - 1]! * key.cbc - k3b - s + 512) & 0xff;
  }
  for (let j = 0; j < n; j++) b[j] = (b[j]! ^ arxKs(key, s, j)) & 0xff;
  return b;
}

export function emitArxDecoderLua(key: ArxKey, fnName: string): string {
  const k0 = key.k0 >>> 0;
  const k1 = key.k1 >>> 0;
  const k2 = key.k2 >>> 0;
  const k3 = key.k3 >>> 0;
  const cbc = (key.cbc & 0xff) | 1;
  const k3b = k3 & 0xff;
  return (
    `local function ${fnName}_ks(s,i) ` +
    `local x=bit32.bxor(${k0},${k1},${emitMixMul("(i+1)", 0x9e37)},${emitMixMul("(s+1)", 0x85eb)});` +
    `x=bit32.lrotate(bit32.band(x+bit32.band(${k2},0xFFFF)+(i*${hexLit(0x45)}),0xFFFFFFFF),7);` +
    `x=bit32.bxor(x,${k3},bit32.lrotate(bit32.band(s+i*3,0xFFFFFFFF),3));` +
    `x=bit32.lrotate(bit32.band(x+${k0}+i,0xFFFFFFFF),9);` +
    `return bit32.band(x,0xFF) end;` +
    `local function ${fnName}(_K) for _i,_v in ipairs(_K) do if type(_v)=="table" then ` +
    `local s=bit32.band(_i-1,0xFF);local n=#_v;` +
    `for j=1,n do _v[j]=bit32.bxor(_v[j],${fnName}_ks(bit32.bxor(s,0xA5),n-j)) end;` +
    `for j=n,2,-1 do _v[j]=bit32.band(_v[j]-(_v[j-1]*${cbc})-${k3b}-s+512,0xFF) end;` +
    `for j=1,n do _v[j]=bit32.bxor(_v[j],${fnName}_ks(s,j-1)) end ` +
    `end end end`
  );
}

/* ─── Multi-layer Lattice (ARX + affine + Knot S-box per layer) ─── */

export interface AffineKey {
  mul: number;
  invMul: number;
  add: number;
  roll: number;
}

export interface PairArxKey {
  a: number;
  b: number;
  rk0: number;
  rk1: number;
  rounds: number;
}

export interface WaveKey {
  fwd: number;
  bwd: number;
  mix: number;
}

export interface MultiLayerKey {
  arx: ArxKey;
  affine: AffineKey;
  pair: PairArxKey;
  wave: WaveKey;
  mix: Mixers;
  knot: KnotKey;
}

export function createMultiLayerKey(rng: CRng, mix?: Mixers): MultiLayerKey {
  const mul = (1 + Math.floor(rng() * 127)) * 2 + 1;
  return {
    arx: createArxKey(rng),
    affine: {
      mul,
      invMul: modInverseOdd(mul),
      add: 1 + Math.floor(rng() * 254),
      roll: 1 + Math.floor(rng() * 254),
    },
    pair: {
      a: 1 + Math.floor(rng() * 7),
      b: 1 + Math.floor(rng() * 7),
      rk0: Math.floor(rng() * 0x10000) & 0xffff,
      rk1: Math.floor(rng() * 0x10000) & 0xffff,
      rounds: PAIR_ROUNDS_BASE + Math.floor(rng() * 4),
    },
    wave: {
      fwd: 1 + Math.floor(rng() * 254),
      bwd: 1 + Math.floor(rng() * 254),
      mix: (1 + Math.floor(rng() * 126)) * 2 + 1,
    },
    mix: mix ?? createMixers(rng),
    knot: createKnotKey(rng, 4),
  };
}

function affineEnc(b: number[], k: AffineKey, salt: number): void {
  for (let i = 0; i < b.length; i++) {
    b[i] = (b[i]! * k.mul + k.add + ((salt + i * k.roll) & 0xff)) & 0xff;
  }
}
function affineDec(b: number[], k: AffineKey, salt: number): void {
  for (let i = 0; i < b.length; i++) {
    const y = (b[i]! - k.add - ((salt + i * k.roll) & 0xff) + 512) & 0xff;
    b[i] = (y * k.invMul) & 0xff;
  }
}

function pairArxEnc(b: number[], k: PairArxKey, salt: number): void {
  const n = b.length;
  for (let i = 0; i + 1 < n; i += 2) {
    let L = b[i]!, R = b[i + 1]!;
    for (let r = 0; r < k.rounds; r++) {
      L = ((L >>> k.a) | (L << (8 - k.a))) & 0xff;
      L = (L + R) & 0xff;
      L = (L ^ ((r & 1) === 0 ? (k.rk0 & 0xff) : (k.rk1 & 0xff)) ^ ((salt + r) & 0xff)) & 0xff;
      R = ((R << k.b) | (R >>> (8 - k.b))) & 0xff;
      R = (R + L) & 0xff;
    }
    b[i] = L;
    b[i + 1] = R;
  }
}
function pairArxDec(b: number[], k: PairArxKey, salt: number): void {
  const n = b.length;
  for (let i = 0; i + 1 < n; i += 2) {
    let L = b[i]!, R = b[i + 1]!;
    for (let r = k.rounds - 1; r >= 0; r--) {
      R = (R - L + 256) & 0xff;
      R = ((R >>> k.b) | (R << (8 - k.b))) & 0xff;
      L = (L ^ ((r & 1) === 0 ? (k.rk0 & 0xff) : (k.rk1 & 0xff)) ^ ((salt + r) & 0xff)) & 0xff;
      L = (L - R + 256) & 0xff;
      L = ((L << k.a) | (L >>> (8 - k.a))) & 0xff;
    }
    b[i] = L;
    b[i + 1] = R;
  }
}

function waveEncPos(b: number[], k: WaveKey, salt: number): void {
  const n = b.length;
  for (let i = 0; i < n; i++) {
    const fwd = (k.fwd + ((i * k.mix + salt) & 0xff)) & 0xff;
    b[i] = (b[i]! + fwd) & 0xff;
  }
  for (let i = n - 1; i >= 0; i--) {
    const bwd = (k.bwd + (((n - 1 - i) * k.mix + salt) & 0xff)) & 0xff;
    b[i] = (b[i]! + bwd) & 0xff;
  }
}
function waveDecPos(b: number[], k: WaveKey, salt: number): void {
  const n = b.length;
  for (let i = 0; i < n; i++) {
    const bwd = (k.bwd + (((n - 1 - i) * k.mix + salt) & 0xff)) & 0xff;
    b[i] = (b[i]! - bwd + 256) & 0xff;
  }
  for (let i = n - 1; i >= 0; i--) {
    const fwd = (k.fwd + ((i * k.mix + salt) & 0xff)) & 0xff;
    b[i] = (b[i]! - fwd + 256) & 0xff;
  }
}

/**
 * Phase 56 — per-slot unique salt + Helix even/odd mill.
 * Phase 57 — Braid-3 lane mill + slot×length tertiary mixer.
 * Phase 61 — per-build Mixers + IAT bind byte. Stock golden mixers never
 * appear on the wire; Hostile bind folds inner-AT into the K salt.
 */
export function uniqueByteSalt(
  k0: number,
  idx: number,
  len: number,
  k1 = 0,
  mix: Mixers = STOCK_MIX,
  bind = 0
): number {
  const slot = (idx + 1) >>> 0;
  const n1 = (len + 1) >>> 0;
  return (
    (k0 ^
      k1 ^
      (bind & 0xff) ^
      Math.imul(slot, mix.m0) ^
      Math.imul(n1, mix.m1) ^
      Math.imul(slot ^ n1, mix.m2) ^
      Math.imul(slot ^ (n1 * 3), mix.m3)) & 0xff
  );
}

function rotl8(x: number, r: number): number {
  r &= 7;
  x &= 0xff;
  if (r === 0) return x;
  return ((x << r) | (x >>> (8 - r))) & 0xff;
}

function rotr8(x: number, r: number): number {
  r &= 7;
  x &= 0xff;
  if (r === 0) return x;
  return ((x >>> r) | (x << (8 - r))) & 0xff;
}

/** Phase 64 — Nexus mill: per-byte rotate + mixer xor. Between mills and Helix. */
export function nexusEncBytes(
  b: number[],
  idx: number,
  k0: number,
  mix: Mixers = STOCK_MIX
): number[] {
  const n = b.length;
  const out = new Array<number>(n);
  const k = mix.m3 >>> 0;
  const sm = mix.spinMul | 0;
  for (let i = 0; i < n; i++) {
    const r = (i * sm + (k0 & 7) + (idx & 7)) & 7;
    const ks = ((k >>> ((i & 3) * 8)) ^ Math.imul(i + 1, mix.m2)) & 0xff;
    out[i] = (rotl8(b[i]! & 0xff, r) ^ ks) & 0xff;
  }
  return out;
}

export function nexusDecBytes(
  b: number[],
  idx: number,
  k0: number,
  mix: Mixers = STOCK_MIX
): number[] {
  const n = b.length;
  const out = new Array<number>(n);
  const k = mix.m3 >>> 0;
  const sm = mix.spinMul | 0;
  for (let i = 0; i < n; i++) {
    const r = (i * sm + (k0 & 7) + (idx & 7)) & 7;
    const ks = ((k >>> ((i & 3) * 8)) ^ Math.imul(i + 1, mix.m2)) & 0xff;
    out[i] = rotr8((b[i]! ^ ks) & 0xff, r);
  }
  return out;
}

export function emitNexusInverseLua(k0: number, mix: Mixers = STOCK_MIX): string {
  const sm = mix.spinMul | 0;
  return (
    `do local _n=#_v;local _sm=${sm};local _k0=${k0 & 7};` +
    `for j=1,_n do local i=j-1;local r=bit32.band(i*_sm+_k0+bit32.band(_i-1,7),7);` +
    `local ks=bit32.band(bit32.bxor(bit32.rshift(${emitMixLit(mix.m3 >>> 0)},bit32.band(i,3)*8),${emitMixMul("j", mix.m2)}),0xFF);` +
    `local x=bit32.bxor(_v[j],ks);` +
    `if r~=0 then x=bit32.band(bit32.bor(bit32.rshift(x,r),bit32.lshift(x,8-r)),0xFF) end;` +
    `_v[j]=x end end`
  );
}

export function helixEncBytes(
  b: number[],
  idx: number,
  k0: number,
  mix: Mixers = STOCK_MIX
): number[] {
  const n = b.length;
  const even: number[] = [];
  const odd: number[] = [];
  for (let i = 0; i < n; i++) {
    if ((i & 1) === 0) even.push(b[i]! & 0xff);
    else odd.push(b[i]! & 0xff);
  }
  const m = even.concat(odd);
  for (let i = 0; i < n; i++) {
    const ks = (k0 ^ Math.imul(idx + 1, mix.m0) ^ Math.imul(i + 1, mix.m1)) & 0xff;
    m[i] = (m[i]! ^ ks) & 0xff;
  }
  return m;
}

export function helixDecBytes(
  b: number[],
  idx: number,
  k0: number,
  mix: Mixers = STOCK_MIX
): number[] {
  const n = b.length;
  const t = b.map((x) => x & 0xff);
  for (let i = 0; i < n; i++) {
    const ks = (k0 ^ Math.imul(idx + 1, mix.m0) ^ Math.imul(i + 1, mix.m1)) & 0xff;
    t[i] = (t[i]! ^ ks) & 0xff;
  }
  const evenLen = (n + 1) >> 1;
  const out = new Array<number>(n);
  for (let i = 0; i < evenLen; i++) out[i * 2] = t[i]!;
  for (let i = 0; i < n - evenLen; i++) out[i * 2 + 1] = t[evenLen + i]!;
  return out;
}

export function braidEncBytes(
  b: number[],
  idx: number,
  k0: number,
  mix: Mixers = STOCK_MIX
): number[] {
  const n = b.length;
  const lanes: number[][] = [[], [], []];
  for (let i = 0; i < n; i++) lanes[i % 3]!.push(b[i]! & 0xff);
  const out: number[] = [];
  const step = mix.braidStep | 0;
  for (let L = 0; L < 3; L++) {
    const lane = lanes[L]!;
    const ks0 =
      (k0 ^ Math.imul(idx + 1, mix.m0) ^ Math.imul(L + 1, mix.m2)) & 0xff;
    for (let j = 0; j < lane.length; j++) {
      lane[j] = (lane[j]! ^ ((ks0 + j * step + L) & 0xff)) & 0xff;
    }
    out.push(...lane);
  }
  return out;
}

export function braidDecBytes(
  b: number[],
  idx: number,
  k0: number,
  mix: Mixers = STOCK_MIX
): number[] {
  const n = b.length;
  const s0 = Math.floor((n + 2) / 3);
  const s1 = Math.floor((n + 1) / 3);
  const s2 = Math.floor(n / 3);
  let p = 0;
  const lanes: number[][] = [];
  const step = mix.braidStep | 0;
  for (const sz of [s0, s1, s2]) {
    const lane = b.slice(p, p + sz).map((x) => x & 0xff);
    p += sz;
    const L = lanes.length;
    const ks0 =
      (k0 ^ Math.imul(idx + 1, mix.m0) ^ Math.imul(L + 1, mix.m2)) & 0xff;
    for (let j = 0; j < lane.length; j++) {
      lane[j] = (lane[j]! ^ ((ks0 + j * step + L) & 0xff)) & 0xff;
    }
    lanes.push(lane);
  }
  const out = new Array<number>(n);
  const cur = [0, 0, 0];
  for (let i = 0; i < n; i++) {
    const L = i % 3;
    out[i] = lanes[L]![cur[L]!]!;
    cur[L]!++;
  }
  return out;
}

export function emitUniqueSaltLua(
  k0: number,
  idxExpr: string,
  nExpr: string,
  k1 = 0,
  mix: Mixers = STOCK_MIX,
  bindExpr?: string
): string {
  const core =
    `bit32.band(bit32.bxor(${emitMixLit(k0 >>> 0)},${emitMixLit(k1 >>> 0)},` +
    `${emitMixMul(idxExpr, mix.m0)},` +
    `${emitMixMul(`((${nExpr})+1)`, mix.m1)},` +
    `${emitMixMul(`bit32.bxor(${idxExpr},(${nExpr})+1)`, mix.m2)},` +
    `${emitMixMul(`bit32.bxor(${idxExpr},((${nExpr})+1)*3)`, mix.m3)}` +
    `${bindExpr ? `,${bindExpr}` : ""}),0xFF)`;
  return core;
}

export function emitHelixInverseLua(k0: number, mix: Mixers = STOCK_MIX): string {
  return (
    `do local _n=#_v;for j=1,_n do local ks=bit32.band(bit32.bxor(${emitMixLit(k0 >>> 0)},${emitMixMul("_i", mix.m0)},${emitMixMul("j", mix.m1)}),0xFF);_v[j]=bit32.bxor(_v[j],ks) end;` +
    `local el=math.floor((_n+1)/2);local _h={};` +
    `for i=0,el-1 do _h[i*2+1]=_v[i+1] end;` +
    `for i=0,_n-el-1 do _h[i*2+2]=_v[el+i+1] end;` +
    `for j=1,_n do _v[j]=_h[j] end;end`
  );
}

export function emitBraidInverseLua(k0: number, mix: Mixers = STOCK_MIX): string {
  const step = mix.braidStep | 0;
  return (
    `do local n=#_v;local s0=math.floor((n+2)/3);local s1=math.floor((n+1)/3);local s2=math.floor(n/3);` +
    `local L1,L2,L3={},{},{};local p=0;` +
    `for j=1,s0 do p=p+1;L1[j]=_v[p] end;for j=1,s1 do p=p+1;L2[j]=_v[p] end;for j=1,s2 do p=p+1;L3[j]=_v[p] end;` +
    `local lanes={L1,L2,L3};` +
    `for L=0,2 do local ks=bit32.band(bit32.bxor(${emitMixLit(k0 >>> 0)},${emitMixMul("_i", mix.m0)},${emitMixMul("(L+1)", mix.m2)}),0xFF);` +
    `local lane=lanes[L+1];for j=1,#lane do lane[j]=bit32.bxor(lane[j],bit32.band(ks+(j-1)*${step}+L,0xFF)) end end;` +
    `local c1,c2,c3=0,0,0;` +
    `for i=1,n do local m=(i-1)%3;if m==0 then c1=c1+1;_v[i]=L1[c1] elseif m==1 then c2=c2+1;_v[i]=L2[c2] else c3=c3+1;_v[i]=L3[c3] end end;end`
  );
}

export function riftEncBytes(
  b: number[],
  idx: number,
  k0: number,
  mix: Mixers = STOCK_MIX
): number[] {
  const n = b.length;
  const t = new Array<number>(n);
  for (let i = 0; i < n; i++) {
    const x = b[i]! & 0xff;
    const sw = ((x << 4) | (x >> 4)) & 0xff;
    const ks =
      (k0 ^ Math.imul(idx + 1, mix.m2) ^ Math.imul(i + 1, mix.m3)) & 0xff;
    t[n - 1 - i] = (sw ^ ks) & 0xff;
  }
  return t;
}

export function riftDecBytes(
  b: number[],
  idx: number,
  k0: number,
  mix: Mixers = STOCK_MIX
): number[] {
  const n = b.length;
  const out = new Array<number>(n);
  for (let j = 0; j < n; j++) {
    const i = n - 1 - j;
    const ks =
      (k0 ^ Math.imul(idx + 1, mix.m2) ^ Math.imul(i + 1, mix.m3)) & 0xff;
    const sw = (b[j]! ^ ks) & 0xff;
    out[i] = ((sw << 4) | (sw >> 4)) & 0xff;
  }
  return out;
}

export function emitRiftInverseLua(k0: number, mix: Mixers = STOCK_MIX): string {
  return (
    `do local n=#_v;local _r={};` +
    `for j=1,n do local i=n-j+1;` +
    `local ks=bit32.band(bit32.bxor(${emitMixLit(k0 >>> 0)},${emitMixMul("_i", mix.m2)},${emitMixMul("i", mix.m3)}),0xFF);` +
    `local sw=bit32.bxor(_v[j],ks);` +
    `_r[i]=bit32.band(bit32.bor(bit32.lshift(sw,4),bit32.rshift(sw,4)),0xFF) end;` +
    `for j=1,n do _v[j]=_r[j] end;end`
  );
}

export function spinShift(
  idx: number,
  k0: number,
  n: number,
  mix: Mixers = STOCK_MIX
): number {
  if (n <= 1) return 0;
  return ((idx + 1) * mix.spinMul + (k0 & 0xff)) % n;
}

export function spinEncBytes(
  b: number[],
  idx: number,
  k0: number,
  mix: Mixers = STOCK_MIX
): number[] {
  const n = b.length;
  if (n <= 1) return b.map((x) => x & 0xff);
  const k = spinShift(idx, k0, n, mix);
  const out = new Array<number>(n);
  for (let i = 0; i < n; i++) out[i] = b[(i + k) % n]! & 0xff;
  return out;
}

export function spinDecBytes(
  b: number[],
  idx: number,
  k0: number,
  mix: Mixers = STOCK_MIX
): number[] {
  const n = b.length;
  if (n <= 1) return b.map((x) => x & 0xff);
  const k = spinShift(idx, k0, n, mix);
  const out = new Array<number>(n);
  for (let i = 0; i < n; i++) out[(i + k) % n] = b[i]! & 0xff;
  return out;
}

export function emitSpinInverseLua(k0: number, mix: Mixers = STOCK_MIX): string {
  const kk = k0 & 0xff;
  const mul = mix.spinMul | 0;
  return (
    `do local n=#_v;if n>1 then local k=(_i*${mul}+${kk})%n;local _s={};` +
    `for i=1,n do _s[(i-1+k)%n+1]=_v[i] end;` +
    `for i=1,n do _v[i]=_s[i] end end end`
  );
}

function applyMillEnc(
  id: number,
  b: number[],
  idx: number,
  k0: number,
  mix: Mixers
): number[] {
  if (id === 0) return braidEncBytes(b, idx, k0, mix);
  if (id === 1) return riftEncBytes(b, idx, k0, mix);
  return spinEncBytes(b, idx, k0, mix);
}

function applyMillDec(
  id: number,
  b: number[],
  idx: number,
  k0: number,
  mix: Mixers
): number[] {
  if (id === 0) return braidDecBytes(b, idx, k0, mix);
  if (id === 1) return riftDecBytes(b, idx, k0, mix);
  return spinDecBytes(b, idx, k0, mix);
}

export function millEncBytes(
  raw: number[],
  idx: number,
  k0: number,
  mix: Mixers = STOCK_MIX
): number[] {
  const perm = MILL_PERMS[millPermIndex(idx, k0, mix)]!;
  let b = raw.map((x) => x & 0xff);
  for (const id of perm) b = applyMillEnc(id, b, idx, k0, mix);
  return b;
}

export function millDecBytes(
  enc: number[],
  idx: number,
  k0: number,
  mix: Mixers = STOCK_MIX
): number[] {
  const perm = MILL_PERMS[millPermIndex(idx, k0, mix)]!;
  let b = enc.map((x) => x & 0xff);
  for (let i = perm.length - 1; i >= 0; i--) {
    b = applyMillDec(perm[i]!, b, idx, k0, mix);
  }
  return b;
}

export function sealStringBytes(
  raw: number[],
  k0: number,
  idx: number,
  lattice: (bytes: number[], salt: number) => number[],
  k1 = 0,
  mix: Mixers = STOCK_MIX,
  bind = 0
): number[] {
  const milled = millEncBytes(raw, idx, k0, mix);
  const nex = nexusEncBytes(milled, idx, k0, mix);
  const h = helixEncBytes(nex, idx, k0, mix);
  const salt = uniqueByteSalt(k0, idx, raw.length, k1, mix, bind);
  const lat = lattice(h, salt);
  const aegis = createAegisKeyFromWords(k0, k1, bind);
  return aesEncryptBytes(aegisEncBytes(lat, aegis, idx), k0, k1, idx);
}


export function multiEncrypt(raw: number[], key: MultiLayerKey, salt: number): number[] {
  const b = raw.map((x) => x & 0xff);
  const a = arxEncrypt(b, key.arx, salt);
  knotEncRound(a, key.knot, salt, 0);
  affineEnc(a, key.affine, salt);
  knotEncRound(a, key.knot, salt, 1);
  pairArxEnc(a, key.pair, salt);
  knotEncRound(a, key.knot, salt, 2);
  waveEncPos(a, key.wave, salt);
  knotEncRound(a, key.knot, salt, 3);
  return a;
}

export function multiDecrypt(enc: number[], key: MultiLayerKey, salt: number): number[] {
  const b = enc.map((x) => x & 0xff);
  knotDecRound(b, key.knot, salt, 3);
  waveDecPos(b, key.wave, salt);
  knotDecRound(b, key.knot, salt, 2);
  pairArxDec(b, key.pair, salt);
  knotDecRound(b, key.knot, salt, 1);
  affineDec(b, key.affine, salt);
  knotDecRound(b, key.knot, salt, 0);
  return arxDecrypt(b, key.arx, salt);
}

/* ─── Lattice-2 (Lite): ARX + Knot + Affine + Knot ─── */

export interface Lattice2Key {
  arx: ArxKey;
  affine: AffineKey;
  mix: Mixers;
  knot: KnotKey;
}

export function createLattice2Key(rng: CRng, mix?: Mixers): Lattice2Key {
  const mul = (1 + Math.floor(rng() * 127)) * 2 + 1;
  return {
    arx: createArxKey(rng),
    affine: {
      mul,
      invMul: modInverseOdd(mul),
      add: 1 + Math.floor(rng() * 254),
      roll: 1 + Math.floor(rng() * 254),
    },
    mix: mix ?? createMixers(rng),
    knot: createKnotKey(rng, 2),
  };
}

export function lattice2Encrypt(raw: number[], key: Lattice2Key, salt: number): number[] {
  const a = arxEncrypt(raw, key.arx, salt);
  knotEncRound(a, key.knot, salt, 0);
  affineEnc(a, key.affine, salt);
  knotEncRound(a, key.knot, salt, 1);
  return a;
}

export function lattice2Decrypt(enc: number[], key: Lattice2Key, salt: number): number[] {
  const b = enc.map((x) => x & 0xff);
  knotDecRound(b, key.knot, salt, 1);
  affineDec(b, key.affine, salt);
  knotDecRound(b, key.knot, salt, 0);
  return arxDecrypt(b, key.arx, salt);
}

function emitClanWalkLua(mix: Mixers, body: string): string {
  if (mix.clan === 1) {
    return `for _i=#_K,1,-1 do local _v=_K[_i];if type(_v)=="table" then ${body} end end`;
  }
  if (mix.clan === 2) {
    return `for _p=0,1 do for _i=_p+1,#_K,2 do local _v=_K[_i];if type(_v)=="table" then ${body} end end end`;
  }
  return `for _i,_v in ipairs(_K) do if type(_v)=="table" then ${body} end end`;
}

function emitDecoderMillPrelude(fnName: string, k0: number, mix: Mixers): string {
  const h = `${fnName}_h`;
  const s = `${fnName}_s`;
  const r = `${fnName}_r`;
  const b = `${fnName}_b`;
  return (
    `local function ${h}(_v,_i) ${emitHelixInverseLua(k0, mix)} end;` +
    `local function ${fnName}_n(_v,_i) ${emitNexusInverseLua(k0, mix)} end;` +
    `local function ${s}(_v,_i) ${emitSpinInverseLua(k0, mix)} end;` +
    `local function ${r}(_v,_i) ${emitRiftInverseLua(k0, mix)} end;` +
    `local function ${b}(_v,_i) ${emitBraidInverseLua(k0, mix)} end;`
  );
}

function emitMillPeelLua(k0: number, mix: Mixers, fnName: string): string {
  const extra = millExtra(k0, mix);
  const h = `${fnName}_h`;
  const s = `${fnName}_s`;
  const r = `${fnName}_r`;
  const b = `${fnName}_b`;
  return (
    `${h}(_v,_i);${fnName}_n(_v,_i);` +
    `local _mp=(_i-1+${extra})%6;` +
    `if _mp==0 then ${s}(_v,_i);${r}(_v,_i);${b}(_v,_i)` +
    `elseif _mp==1 then ${r}(_v,_i);${s}(_v,_i);${b}(_v,_i)` +
    `elseif _mp==2 then ${s}(_v,_i);${b}(_v,_i);${r}(_v,_i)` +
    `elseif _mp==3 then ${b}(_v,_i);${s}(_v,_i);${r}(_v,_i)` +
    `elseif _mp==4 then ${r}(_v,_i);${b}(_v,_i);${s}(_v,_i)` +
    `else ${b}(_v,_i);${r}(_v,_i);${s}(_v,_i) end`
  );
}

function emitDecoyDecoderLua(fnName: string, k0: number, mix: Mixers): string {
  const z = `${fnName}_z`;
  const extra = millExtra(k0, mix) + 3;
  const h = `${fnName}_h`;
  const s = `${fnName}_s`;
  const r = `${fnName}_r`;
  const b = `${fnName}_b`;
  return (
    `local function ${z}(_K)for _i,_v in ipairs(_K)do if type(_v)=="table"then ` +
    `${h}(_v,_i);local _mp=(_i+${extra})%6;` +
    `if _mp==0 then ${s}(_v,_i);${b}(_v,_i);${r}(_v,_i)` +
    `elseif _mp==1 then ${b}(_v,_i);${r}(_v,_i);${s}(_v,_i)` +
    `else ${r}(_v,_i);${s}(_v,_i);${b}(_v,_i) end end end end;`
  );
}

function emitKsLua(fnName: string, arx: ArxKey): string {
  const k0 = arx.k0 >>> 0,
    k1 = arx.k1 >>> 0,
    k2 = arx.k2 >>> 0,
    k3 = arx.k3 >>> 0;
  return (
    `local function ${fnName}_ks(s,i)` +
    `local x=bit32.bxor(${k0},${k1},${emitMixMul("(i+1)", 0x9e37)},${emitMixMul("(s+1)", 0x85eb)});` +
    `x=bit32.lrotate(bit32.band(x+bit32.band(${k2},0xFFFF)+(i*${hexLit(0x45)}),0xFFFFFFFF),7);` +
    `x=bit32.bxor(x,${k3},bit32.lrotate(bit32.band(s+i*3,0xFFFFFFFF),3));` +
    `x=bit32.lrotate(bit32.band(x+${k0}+i,0xFFFFFFFF),9);` +
    `return bit32.band(x,0xFF) end`
  );
}

export type AegisEmitOpts = {
  sName?: string;
  invName?: string;
  peelName?: string;
  skipRebuild?: boolean;
  bindExpr?: string;
};

function aegisDecoderBits(
  k0: number,
  k1: number,
  fnName: string,
  opts?: AegisEmitOpts
): { prelude: string; peelCall: string } {
  const sName = opts?.sName ?? `${fnName}_S`;
  const invName = opts?.invName ?? `${fnName}_I`;
  const peelName = opts?.peelName ?? `${fnName}_ag`;
  const bind = opts?.bindExpr ?? "0";
  const p = aegisParams(k0, k1, 0);
  const rebuild = opts?.skipRebuild
    ? ""
    : emitAegisRebuildLua(k0, k1, bind, sName, invName);
  return {
    prelude: rebuild + emitAegisSlotPeelLua(p, peelName, sName, invName) + ";",
    peelCall: `${peelName}(_v,_i);`,
  };
}

export function emitLattice2DecoderLua(
  key: Lattice2Key,
  fnName: string,
  bindExpr?: string,
  aegis?: AegisEmitOpts
): string {
  const arx = key.arx;
  const af = key.affine;
  const mix = key.mix ?? STOCK_MIX;
  const k0 = arx.k0 >>> 0;
  const cbc = (arx.cbc & 0xff) | 1;
  const k3b = arx.k3 & 0xff;
  const ag = aegisDecoderBits(k0, arx.k1 >>> 0, fnName, {
    ...aegis,
    bindExpr: aegis?.bindExpr ?? bindExpr ?? "0",
  });
  const kS = `${fnName}_kS`;
  const kI = `${fnName}_kI`;
  const knotOpen = emitKnotOpenLua(key.knot, kS, kI);
  const peel: string[] = [];
  peel.push(`local n=#_v;local s=${emitUniqueSaltLua(k0, "_i", "n", arx.k1, mix, bindExpr)}`);
  peel.push(emitKnotPeelRoundLua(kI, "s", 1, key.knot.roll));
  peel.push(
    `for j=1,n do local y=bit32.band(_v[j]-${af.add}-bit32.band(s+(j-1)*${af.roll},0xFF)+512,0xFF);_v[j]=bit32.band(y*${af.invMul},0xFF) end`
  );
  peel.push(emitKnotPeelRoundLua(kI, "s", 0, key.knot.roll));
  peel.push(`for j=1,n do _v[j]=bit32.bxor(_v[j],${fnName}_ks(bit32.bxor(s,0xA5),n-j)) end`);
  peel.push(`for j=n,2,-1 do _v[j]=bit32.band(_v[j]-(_v[j-1]*${cbc})-${k3b}-s+512,0xFF) end`);
  peel.push(`for j=1,n do _v[j]=bit32.bxor(_v[j],${fnName}_ks(s,j-1)) end`);
  peel.push(emitMillPeelLua(k0, mix, fnName));
  const body = emitAesSlotPeelLua(`${fnName}_aes`, k0, arx.k1 >>> 0) + ag.peelCall + joinLuaStmts(peel);
  return (
    emitAes128CtrLua(`${fnName}_aes`) +
    emitKsLua(fnName, arx) +
    ";" +
    emitDecoderMillPrelude(fnName, k0, mix) +
    emitDecoyDecoderLua(fnName, k0, mix) +
    ag.prelude +
    knotOpen +
    `local function ${fnName}_slot(_v,_i) ${emitFlattenInPlaceLua("_v")}; ${body} end;` +
    `local function ${fnName}(_K)` +
    emitClanWalkLua(mix, `${fnName}_slot(_v,_i)`) +
    ` end`
  );
}

export function emitMultiLayerDecoderLua(
  key: MultiLayerKey,
  fnName: string,
  bindExpr?: string,
  aegis?: AegisEmitOpts
): string {
  const arx = key.arx;
  const af = key.affine;
  const pr = key.pair;
  const wv = key.wave;
  const mix = key.mix ?? STOCK_MIX;
  const k0 = arx.k0 >>> 0;
  const cbc = (arx.cbc & 0xff) | 1;
  const k3b = arx.k3 & 0xff;
  const ag = aegisDecoderBits(k0, arx.k1 >>> 0, fnName, {
    ...aegis,
    bindExpr: aegis?.bindExpr ?? bindExpr ?? "0",
  });
  const kS = `${fnName}_kS`;
  const kI = `${fnName}_kI`;
  const knotOpen = emitKnotOpenLua(key.knot, kS, kI);
  const peel: string[] = [];
  peel.push(`local n=#_v;local s=${emitUniqueSaltLua(k0, "_i", "n", arx.k1, mix, bindExpr)}`);
  peel.push(emitKnotPeelRoundLua(kI, "s", 3, key.knot.roll));
  peel.push(
    `for j=1,n do local bwd=bit32.band(${wv.bwd}+bit32.band((n-j)*${wv.mix}+s,0xFF),0xFF);_v[j]=bit32.band(_v[j]-bwd+256,0xFF) end`
  );
  peel.push(
    `for j=n,1,-1 do local fwd=bit32.band(${wv.fwd}+bit32.band((j-1)*${wv.mix}+s,0xFF),0xFF);_v[j]=bit32.band(_v[j]-fwd+256,0xFF) end`
  );
  peel.push(emitKnotPeelRoundLua(kI, "s", 2, key.knot.roll));
  peel.push(`for j=1,n-1,2 do local L=_v[j] or 0;local R=_v[j+1] or 0`);
  peel.push(`for r=${pr.rounds}-1,0,-1 do`);
  peel.push(`R=bit32.band(R-L+256,0xFF)`);
  peel.push(
    `R=bit32.band(bit32.bor(bit32.rshift(R,${pr.b}),bit32.lshift(R,8-${pr.b})),0xFF)`
  );
  peel.push(`local rk=(r%2==0) and ${pr.rk0 % 256} or ${pr.rk1 % 256}`);
  peel.push(`L=bit32.band(bit32.bxor(L,rk,bit32.band(s+r,0xFF)),0xFF)`);
  peel.push(`L=bit32.band(L-R+256,0xFF)`);
  peel.push(
    `L=bit32.band(bit32.bor(bit32.lshift(L,${pr.a}),bit32.rshift(L,8-${pr.a})),0xFF)`
  );
  peel.push(`end;_v[j]=L;_v[j+1]=R end`);
  peel.push(emitKnotPeelRoundLua(kI, "s", 1, key.knot.roll));
  peel.push(
    `for j=1,n do local y=bit32.band(_v[j]-${af.add}-bit32.band(s+(j-1)*${af.roll},0xFF)+512,0xFF);_v[j]=bit32.band(y*${af.invMul},0xFF) end`
  );
  peel.push(emitKnotPeelRoundLua(kI, "s", 0, key.knot.roll));
  peel.push(`for j=1,n do _v[j]=bit32.bxor(_v[j],${fnName}_ks(bit32.bxor(s,0xA5),n-j)) end`);
  peel.push(`for j=n,2,-1 do _v[j]=bit32.band(_v[j]-(_v[j-1]*${cbc})-${k3b}-s+512,0xFF) end`);
  peel.push(`for j=1,n do _v[j]=bit32.bxor(_v[j],${fnName}_ks(s,j-1)) end`);
  peel.push(emitMillPeelLua(k0, mix, fnName));
  const body = emitAesSlotPeelLua(`${fnName}_aes`, k0, arx.k1 >>> 0) + ag.peelCall + joinLuaStmts(peel);
  return (
    emitAes128CtrLua(`${fnName}_aes`) +
    emitKsLua(fnName, arx) +
    ";" +
    emitDecoderMillPrelude(fnName, k0, mix) +
    emitDecoyDecoderLua(fnName, k0, mix) +
    ag.prelude +
    knotOpen +
    `local function ${fnName}_slot(_v,_i) ${emitFlattenInPlaceLua("_v")}; ${body} end;` +
    `local function ${fnName}(_K)` +
    emitClanWalkLua(mix, `${fnName}_slot(_v,_i)`) +
    ` end`
  );
}

export function deriveConstSalt(multi: MultiLayerKey, idx: number): number {
  return (
    (multi.arx.k0 ^
      multi.arx.k1 ^
      Math.imul(idx + 1, multi.mix.m0) ^
      (multi.affine.mul << 8) ^
      multi.wave.fwd) & 0xff
  );
}

export function emitLazyConstResolver(
  multi: MultiLayerKey,
  resolveFn: string,
  kVar: string
): string {
  return (
    `local function ${resolveFn}(idx) local v=${kVar}[idx]; if type(v)~="table" then return v end; ` +
    `local t={}; for i=1,#v do t[i]=v[i] end; ` +
    `local s=bit32.band(idx-1,0xFF); local _K={t}; ` +
    `return t end`
  );
}

/* ─── Compatibility stubs (old CustomCipher removed — pure ARX only) ─── */

export interface CustomCipherKey {
  mul: number;
  invMul: number;
  addKey: number;
  roll: number;
  f0: number;
  f1: number;
  rounds: number;
}

export function createCustomCipherKey(rng: CRng): CustomCipherKey {
  const mul = (1 + Math.floor(rng() * 127)) * 2 + 1;
  return {
    mul,
    invMul: modInverseOdd(mul),
    addKey: 1 + Math.floor(rng() * 254),
    roll: 1 + Math.floor(rng() * 254),
    f0: 1 + Math.floor(rng() * 254),
    f1: 1 + Math.floor(rng() * 254),
    rounds: 5 + Math.floor(rng() * 3),
  };
}

export function customEncrypt(raw: number[], key: CustomCipherKey, salt: number): number[] {
  const b = raw.map((x) => x & 0xff);
  const n = b.length;
  for (let i = 0; i < n; i++) {
    b[i] = (b[i]! * key.mul + key.addKey + ((salt + i * key.roll) & 0xff)) & 0xff;
  }
  let prev = (salt * key.roll + key.f0) & 0xff;
  for (let i = 0; i < n; i++) {
    b[i] = (b[i]! + prev + key.roll) & 0xff;
    prev = b[i]!;
  }
  for (let i = 0; i + 1 < n; i += 2) {
    let L = b[i]!, R = b[i + 1]!;
    for (let r = 0; r < key.rounds; r++) {
      const kk = (r & 1) === 0 ? key.f0 : key.f1;
      L = ((L >>> 3) | (L << 5)) & 0xff;
      L = (L + R + kk + salt) & 0xff;
      R = ((R << 2) | (R >>> 6)) & 0xff;
      R = (R + L) & 0xff;
    }
    b[i] = L;
    b[i + 1] = R;
  }
  for (let i = 0; i < n; i++) {
    if (((salt + i) & 1) === 0) {
      const x = b[i]!;
      b[i] = ((x << 4) | (x >>> 4)) & 0xff;
    }
  }
  return b;
}

export function customDecrypt(enc: number[], key: CustomCipherKey, salt: number): number[] {
  const b = enc.map((x) => x & 0xff);
  const n = b.length;
  for (let i = 0; i < n; i++) {
    if (((salt + i) & 1) === 0) {
      const x = b[i]!;
      b[i] = ((x << 4) | (x >>> 4)) & 0xff;
    }
  }
  for (let i = 0; i + 1 < n; i += 2) {
    let L = b[i]!, R = b[i + 1]!;
    for (let r = key.rounds - 1; r >= 0; r--) {
      const kk = (r & 1) === 0 ? key.f0 : key.f1;
      R = (R - L + 256) & 0xff;
      R = ((R >>> 2) | (R << 6)) & 0xff;
      L = (L - R - kk - salt + 512) & 0xff;
      L = ((L << 3) | (L >>> 5)) & 0xff;
    }
    b[i] = L;
    b[i + 1] = R;
  }
  let prev = (salt * key.roll + key.f0) & 0xff;
  for (let i = 0; i < n; i++) {
    const cur = b[i]!;
    b[i] = (cur - prev - key.roll + 512) & 0xff;
    prev = cur;
  }
  for (let i = 0; i < n; i++) {
    const y = (b[i]! - key.addKey - ((salt + i * key.roll) & 0xff) + 512) & 0xff;
    b[i] = (y * key.invMul) & 0xff;
  }
  return b;
}

export function emitCustomDecoderLua(key: CustomCipherKey, fnName: string): string {
  const lines: string[] = [];
  lines.push(`local function ${fnName}(_K)`);
  lines.push(`for _i,_v in ipairs(_K) do if type(_v)=="table" then`);
  lines.push(`local s=bit32.band(_i-1,0xFF);local n=#_v`);
  lines.push(
    `for j=1,n do if bit32.band(s+j-1,1)==0 then local x=_v[j];_v[j]=bit32.band(bit32.bor(bit32.lshift(x,4),bit32.rshift(x,4)),0xFF) end end`
  );
  lines.push(`for j=1,n-1,2 do local L=_v[j] or 0;local R=_v[j+1] or 0`);
  lines.push(`for r=${key.rounds}-1,0,-1 do local kk=(r%2==0) and ${key.f0} or ${key.f1}`);
  lines.push(
    `R=bit32.band(R-L+256,0xFF);R=bit32.band(bit32.bor(bit32.rshift(R,2),bit32.lshift(R,6)),0xFF)`
  );
  lines.push(
    `L=bit32.band(L-R-kk-s+512,0xFF);L=bit32.band(bit32.bor(bit32.lshift(L,3),bit32.rshift(L,5)),0xFF) end`
  );
  lines.push(`_v[j]=L;_v[j+1]=R end`);
  lines.push(`do local prev=bit32.band(s*${key.roll}+${key.f0},0xFF)`);
  lines.push(
    `for j=1,n do local cur=_v[j];_v[j]=bit32.band(cur-prev-${key.roll}+512,0xFF);prev=cur end end`
  );
  lines.push(
    `for j=1,n do local y=bit32.band(_v[j]-${key.addKey}-bit32.band(s+(j-1)*${key.roll},0xFF)+512,0xFF);_v[j]=bit32.band(y*${key.invMul},0xFF) end`
  );
  lines.push(`end end end`);
  return lines.join("\n");
}
