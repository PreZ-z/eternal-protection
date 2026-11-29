/**
 * Phase 76 — white-box ASASA core (not a new ARX mill)
 *
 * A = MDS MixColumns on 4 bytes over GF(2^8)/0x11b (AES field).
 * S = per-build permutation that passes NL / DU / avalanche gates.
 * ASASA = A ∘ S ∘ A ∘ S ∘ A. Knot/Aegis/Feistel are untouched.
 *
 * Extra encodings (compile-time):
 *  - external affine bijection on each byte (odd-mul + add)
 *  - Boolean-masked LUT: Sm[x] = S[x ⊕ inMask] ⊕ outMask
 *  - space-hard: LUT index XORs the K3 chain accumulator (outer VM state)
 */

import { depthWord } from "./eternal-depth.js";

export type AsasaRng = () => number;

export type AsasaProfile = {
  sbox: number[];
  masked: number[];
  inMask: number;
  outMask: number;
  extMul: number[];
  extAdd: number[];
  invMul: number[];
  kA: [number, number, number];
  lane: [number, number, number, number];
  iv: number;
  kSel: number;
};

const GF = 0x1b;

export function gfMul(a: number, b: number): number {
  let p = 0;
  a &= 255;
  b &= 255;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= GF;
    b >>= 1;
  }
  return p;
}

function xtime(x: number): number {
  return gfMul(x, 2);
}

/** AES MixColumns — MDS on 4 bytes. */
export function mixColumns4(s: number[]): number[] {
  const a0 = s[0]! & 255;
  const a1 = s[1]! & 255;
  const a2 = s[2]! & 255;
  const a3 = s[3]! & 255;
  return [
    xtime(a0) ^ gfMul(a1, 3) ^ a2 ^ a3,
    a0 ^ xtime(a1) ^ gfMul(a2, 3) ^ a3,
    a0 ^ a1 ^ xtime(a2) ^ gfMul(a3, 3),
    gfMul(a0, 3) ^ a1 ^ a2 ^ xtime(a3),
  ];
}

export function invMixColumns4(s: number[]): number[] {
  const a0 = s[0]! & 255;
  const a1 = s[1]! & 255;
  const a2 = s[2]! & 255;
  const a3 = s[3]! & 255;
  return [
    gfMul(a0, 14) ^ gfMul(a1, 11) ^ gfMul(a2, 13) ^ gfMul(a3, 9),
    gfMul(a0, 9) ^ gfMul(a1, 14) ^ gfMul(a2, 11) ^ gfMul(a3, 13),
    gfMul(a0, 13) ^ gfMul(a1, 9) ^ gfMul(a2, 14) ^ gfMul(a3, 11),
    gfMul(a0, 11) ^ gfMul(a1, 13) ^ gfMul(a2, 9) ^ gfMul(a3, 14),
  ];
}

function oddByte(rng: AsasaRng): number {
  let x = 1 + (Math.floor(rng() * 127) | 0) * 2;
  if ((x & 1) === 0) x = 3;
  return x & 0xff;
}

function invOdd(a: number): number {
  a &= 0xff;
  for (let b = 1; b < 256; b += 2) if (((a * b) & 0xff) === 1) return b;
  return 1;
}

function fisherYates(rng: AsasaRng): number[] {
  const S = new Array<number>(256);
  for (let i = 0; i < 256; i++) S[i] = i;
  for (let i = 255; i >= 1; i--) {
    const j = Math.floor(rng() * (i + 1));
    const t = S[i]!;
    S[i] = S[j]!;
    S[j] = t;
  }
  return S;
}

function popcnt8(x: number): number {
  x &= 255;
  x = (x & 0x55) + ((x >> 1) & 0x55);
  x = (x & 0x33) + ((x >> 2) & 0x33);
  return (x & 0x0f) + ((x >> 4) & 0x0f);
}

/** Component nonlinearity (Walsh). AES is 112; we accept ≥ 96. */
export function sboxNonlinearity(S: number[]): number {
  let worst = 128;
  for (let bit = 0; bit < 8; bit++) {
    let maxW = 0;
    for (let a = 0; a < 256; a++) {
      let w = 0;
      for (let x = 0; x < 256; x++) {
        const fx = (S[x]! >> bit) & 1;
        const ax = popcnt8(a & x) & 1;
        w += fx ^ ax ? -1 : 1;
      }
      const aw = w < 0 ? -w : w;
      if (aw > maxW) maxW = aw;
    }
    const nl = 128 - (maxW >> 1);
    if (nl < worst) worst = nl;
  }
  return worst;
}

/** Max DDT entry. AES = 4; random perms land ~8–12. Reject > 12. */
export function sboxDiffUniformity(S: number[]): number {
  let max = 0;
  const ddt = new Uint8Array(256);
  for (let din = 1; din < 256; din++) {
    ddt.fill(0);
    for (let x = 0; x < 256; x++) {
      const dout = S[x]! ^ S[x ^ din]!;
      const n = ddt[dout]! + 1;
      ddt[dout] = n;
      if (n > max) max = n;
    }
  }
  return max;
}

/** Mean Hamming distance of output when one input bit flips. Want ~4. */
export function sboxAvalanche(S: number[]): number {
  let acc = 0;
  for (let b = 0; b < 8; b++) {
    const m = 1 << b;
    for (let x = 0; x < 256; x++) acc += popcnt8(S[x]! ^ S[x ^ m]!);
  }
  return acc / (256 * 8);
}

export function sboxQuality(S: number[]): { nl: number; du: number; av: number; ok: boolean } {
  const du = sboxDiffUniformity(S);
  if (du > 12) return { nl: 0, du, av: 0, ok: false };
  const av = sboxAvalanche(S);
  if (av < 3.5 || av > 4.5) return { nl: 0, du, av, ok: false };
  const nl = sboxNonlinearity(S);
  return { nl, du, av, ok: nl >= 96 };
}

function applyLane(bytes: number[], lane: number[]): number[] {
  return [bytes[lane[0]!]!, bytes[lane[1]!]!, bytes[lane[2]!]!, bytes[lane[3]!]!];
}

function splitU32(x: number): number[] {
  x >>>= 0;
  return [x & 255, (x >>> 8) & 255, (x >>> 16) & 255, (x >>> 24) & 255];
}

function packU32(b: number[]): number {
  return (b[0]! | (b[1]! << 8) | (b[2]! << 16) | (b[3]! << 24)) >>> 0;
}

function affineBytes(b: number[], mul: number[], add: number[]): number[] {
  return b.map((v, i) => (((v * mul[i]!) & 255) + add[i]!) & 255);
}

function layerA(x: number, k: number, lane: number[]): number {
  const b = applyLane(splitU32((x ^ k) >>> 0), lane);
  return packU32(mixColumns4(b));
}

function layerSMasked(x: number, p: AsasaProfile, hist: number): number {
  const hb = hist & 255;
  const b = splitU32(x);
  const e = affineBytes(b, p.extMul, p.extAdd);
  const o = e.map((v) => p.masked[(v ^ hb) & 255]!);
  return (packU32(o) ^ p.outMask) >>> 0;
}

export function asasaEncrypt(x: number, p: AsasaProfile, hist = 0): number {
  let v = (x ^ hist) >>> 0;
  v = layerA(v, p.kA[0]!, p.lane);
  v = layerSMasked(v, p, hist);
  v = layerA(v, p.kA[1]!, p.lane);
  v = layerSMasked(v, p, hist);
  v = layerA(v, p.kA[2]!, p.lane);
  return v >>> 0;
}

/** Hash mixer: matches Lua `_asasa(x,h)`. */
export function asasaMix(x: number, hist: number, p: AsasaProfile): number {
  return asasaEncrypt(x, p, hist);
}

export function createAsasaProfile(rng: AsasaRng): AsasaProfile {
  let sbox = fisherYates(rng);
  let q = sboxQuality(sbox);
  for (let i = 0; i < 8 && !q.ok; i++) {
    sbox = fisherYates(rng);
    q = sboxQuality(sbox);
  }
  const inMask = 1 + Math.floor(rng() * 254);
  const outMask = 1 + Math.floor(rng() * 254);
  const masked = new Array<number>(256);
  for (let i = 0; i < 256; i++) masked[i] = sbox[i ^ inMask]! ^ outMask;
  const extMul = [oddByte(rng), oddByte(rng), oddByte(rng), oddByte(rng)];
  const extAdd = [
    Math.floor(rng() * 256) & 255,
    Math.floor(rng() * 256) & 255,
    Math.floor(rng() * 256) & 255,
    Math.floor(rng() * 256) & 255,
  ];
  const invMul = extMul.map(invOdd);
  const lane: [number, number, number, number] = [0, 1, 2, 3];
  for (let i = 3; i >= 1; i--) {
    const j = Math.floor(rng() * (i + 1));
    const t = lane[i]!;
    lane[i] = lane[j]!;
    lane[j] = t;
  }
  const kA: [number, number, number] = [
    (Math.floor(rng() * 0xffffffff) >>> 0) || 1,
    (Math.floor(rng() * 0xffffffff) >>> 0) || 3,
    (Math.floor(rng() * 0xffffffff) >>> 0) || 5,
  ];
  return {
    sbox,
    masked,
    inMask,
    outMask,
    extMul,
    extAdd,
    invMul,
    kA,
    lane,
    iv: ((Math.floor(rng() * 0xffffffff) ^ depthWord(29)) >>> 0) || 0x9e3779b9,
    kSel: ((Math.floor(rng() * 0xffffffff) ^ depthWord(35)) >>> 0) || 0x85ebca6b,
  };
}

function emitU32Lit(n: number): string {
  return String(n >>> 0);
}

/**
 * Lua: `_xtime`, `_mds`, `_asasa(x,h)` using masked S + space-hard hist byte.
 * VIP custom-bitops rewrites bit32.* — emit bit32 here.
 */
export function emitAsasaLua(p: AsasaProfile, fn = "_asasa"): { prelude: string; fn: string } {
  const tab = p.masked.map((v) => String(v & 255)).join(",");
  const L = p.lane;
  const xt =
    `local function _xtime(_z)_z=bit32.band(_z,255);local _h=bit32.band(_z,128);_z=bit32.band(_z+_z,255);if _h~=0 then _z=bit32.bxor(_z,${GF}) end;return _z end;`;
  const mds =
    `local function _mds(_w)` +
    `local _b0=bit32.band(_w,255);local _b1=bit32.band(bit32.rshift(_w,8),255);` +
    `local _b2=bit32.band(bit32.rshift(_w,16),255);local _b3=bit32.band(bit32.rshift(_w,24),255);` +
    `local _c={_b0,_b1,_b2,_b3};` +
    `local _d0=_c[${L[0]! + 1}];local _d1=_c[${L[1]! + 1}];local _d2=_c[${L[2]! + 1}];local _d3=_c[${L[3]! + 1}];` +
    `local _e0=bit32.bxor(_xtime(_d0),bit32.bxor(bit32.bxor(_xtime(_d1),_d1),_d2),_d3);` +
    `local _e1=bit32.bxor(_d0,bit32.bxor(_xtime(_d1),bit32.bxor(bit32.bxor(_xtime(_d2),_d2),_d3)));` +
    `local _e2=bit32.bxor(_d0,bit32.bxor(_d1,bit32.bxor(_xtime(_d2),bit32.bxor(_xtime(_d3),_d3))));` +
    `local _e3=bit32.bxor(bit32.bxor(_xtime(_d0),_d0),bit32.bxor(_d1,bit32.bxor(_d2,_xtime(_d3))));` +
    `return _e0+bit32.lshift(_e1,8)+bit32.lshift(_e2,16)+bit32.lshift(_e3,24) end;`;
  const sLit = `local _Sm={${tab}};`;
  const sub =
    `local function _asub(_w,_h)` +
    `local _hb=bit32.band(_h,255);` +
    `local _e0=bit32.band(bit32.band(_w,255)*${p.extMul[0]}+${p.extAdd[0]},255);` +
    `local _e1=bit32.band(bit32.band(bit32.rshift(_w,8),255)*${p.extMul[1]}+${p.extAdd[1]},255);` +
    `local _e2=bit32.band(bit32.band(bit32.rshift(_w,16),255)*${p.extMul[2]}+${p.extAdd[2]},255);` +
    `local _e3=bit32.band(bit32.band(bit32.rshift(_w,24),255)*${p.extMul[3]}+${p.extAdd[3]},255);` +
    `local _o0=_Sm[bit32.band(bit32.bxor(_e0,_hb),255)+1];` +
    `local _o1=_Sm[bit32.band(bit32.bxor(_e1,_hb),255)+1];` +
    `local _o2=_Sm[bit32.band(bit32.bxor(_e2,_hb),255)+1];` +
    `local _o3=_Sm[bit32.band(bit32.bxor(_e3,_hb),255)+1];` +
    `return bit32.bxor(_o0+bit32.lshift(_o1,8)+bit32.lshift(_o2,16)+bit32.lshift(_o3,24),${p.outMask}) end;`;
  const A = (expr: string, k: number) => `_mds(bit32.bxor(${expr},${emitU32Lit(k)}))`;
  const body =
    `local function ${fn}(_x,_h)` +
    `_x=bit32.bxor(_x or 0,_h or 0);` +
    `_x=${A("_x", p.kA[0]!)};` +
    `_x=_asub(_x,_h or 0);` +
    `_x=${A("_x", p.kA[1]!)};` +
    `_x=_asub(_x,_h or 0);` +
    `_x=${A("_x", p.kA[2]!)};` +
    `return bit32.band(_x,0xFFFFFFFF) end;`;
  return { prelude: xt + mds + sLit + sub + body, fn };
}
