/**
 * Phase 72 — parametric ARX mill
 *
 * One mixer, six per-build shapes (BitKernelStyle pattern). Domains
 * (soa / K / frags / mac / cfk / salt / uv / pool) keep distinct
 * KSA subkeys. Knot / Aegis / hard-mba / Feistel are not this file.
 *
 * Style 0 RXA (Weave)  1 SRX+triangle (Tide)  2 3-lane (Prism)
 *       3 shatter (Shard)  4 helical-16  5 pane-glaze
 */

import { ksaExpand, type KsaDomain, type KsaSeed } from "./eternal-ksa.js";
import { MILL_ROUNDS_BASE, depthWord } from "./eternal-depth.js";

export type MillStyle = 0 | 1 | 2 | 3 | 4 | 5;
export type MillRng = () => number;

export type MillKey = {
  style: MillStyle;
  k0: number;
  k1: number;
  k2: number;
  k3: number;
  oddMul: number;
  salt: number;
  rA: number;
  rB: number;
  rounds: number;
};

export const MILL_FN = "_mill";

let liveMillFn = MILL_FN;

export function getMillFnName(): string {
  return liveMillFn;
}

export function setMillFnName(n: string): void {
  liveMillFn = n && n.length > 0 ? n : MILL_FN;
}

/** Per-build mill ident — never the literal `_mill`. */
export function pickMillFnName(rng: MillRng): string {
  const a = "abcdefghjkmnpqrstuvwxyz";
  let s = "_";
  const n = 2 + Math.floor(rng() * 3);
  for (let i = 0; i < n; i++) s += a[Math.floor(rng() * a.length)]!;
  liveMillFn = s;
  return s;
}

function u32(x: number): number {
  return x >>> 0;
}

function rotl32(x: number, r: number): number {
  r &= 31;
  if (r === 0) return u32(x);
  return u32((x << r) | (x >>> (32 - r)));
}

function rotr32(x: number, r: number): number {
  r &= 31;
  if (r === 0) return u32(x);
  return u32((x >>> r) | (x << (32 - r)));
}

function rotl16(x: number, r: number): number {
  r &= 15;
  x &= 0xffff;
  if (r === 0) return x;
  return ((x << r) | (x >>> (16 - r))) & 0xffff;
}

function paneReflect(x: number): number {
  x = u32(x);
  return (
    (((x & 0x000000ff) << 24) |
      ((x & 0x0000ff00) << 8) |
      ((x & 0x00ff0000) >>> 8) |
      ((x & 0xff000000) >>> 24)) >>>
    0
  );
}

function oddU32(rng: MillRng): number {
  return (1 + Math.floor(rng() * 0x7ffffffe) * 2) >>> 0;
}

function rotPair(rng: MillRng): { rA: number; rB: number } {
  const rA = 1 + Math.floor(rng() * 31);
  let rB = 1 + Math.floor(rng() * 31);
  if (rB === rA) rB = (rB % 31) + 1;
  return { rA, rB };
}

export function pickMillStyle(seed: number): MillStyle {
  return ((seed >>> 0) % 6) as MillStyle;
}

export function createMillKey(rng: MillRng, style: MillStyle): MillKey {
  const { rA, rB } = rotPair(rng);
  return {
    style,
    k0: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    k1: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    k2: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    k3: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    oddMul: (oddU32(rng) ^ (depthWord(6) & 0xfffffffe)) | 1,
    salt: ((1 + Math.floor(rng() * 0xfffffffe)) ^ depthWord(7) || 1) >>> 0,
    rA,
    rB,
    rounds: MILL_ROUNDS_BASE + Math.floor(rng() * 3),
  };
}

/** Domain-separated mill key from KSA (8 words). `tag` splits two mixers on one domain. */
export function millKeyFromKsa(
  style: MillStyle,
  seed: KsaSeed,
  domain: KsaDomain,
  tag = 0
): MillKey {
  const w = ksaExpand(seed, domain, 8);
  const t = tag >>> 0;
  const rA = 1 + (w[5]! % 31);
  let rB = 1 + (w[6]! % 31);
  if (rB === rA) rB = (rB % 31) + 1;
  return {
    style,
    k0: ((w[0]! ^ t ^ depthWord(1)) || 1) >>> 0,
    k1: ((w[1]! ^ ((t << 7) | (t >>> 25)) ^ depthWord(2)) || 1) >>> 0,
    k2: ((w[2]! ^ ((t << 13) | (t >>> 19)) ^ depthWord(3)) || 1) >>> 0,
    k3: ((w[3]! ^ t ^ depthWord(4)) || 1) >>> 0,
    oddMul: (((w[4]! | 1) ^ (depthWord(6) & 0xfffffffe)) || 1) >>> 0,
    salt: ((w[7]! ^ t ^ depthWord(5)) || 1) >>> 0,
    rA,
    rB,
    rounds: MILL_ROUNDS_BASE + (w[5]! % 3),
  };
}

function triangle(idx: number, amp: number): number {
  const a = Math.max(1, amp | 0);
  const p = idx % (2 * a);
  return p <= a ? p : 2 * a - p;
}

/** Dual-word ARX keystream. Inverse of XOR is not this mixer.
 * Styles 1/4/5 have no round loop; salt is still xored with rounds*FNV so
 * SEAL_MILL_ROUNDS and MILL_ROUNDS_BASE bind every style.
 * millEncryptU32 APPLY is rotl(p+kx,r)⊕ky — not p+kx+ky (Luraph-class
 * linear stream). millEncryptBytes is rotl + add(kx,prev) + xor(ky) + CBC. */
export function millKeystream(idx: number, keyIn: MillKey): { kx: number; ky: number } {
  const key: MillKey = {
    ...keyIn,
    salt: u32(keyIn.salt ^ Math.imul(keyIn.rounds >>> 0, 0x01000193)),
  };
  const st = key.style;
  if (st === 1) {
    let x = u32(key.k0 ^ Math.imul(idx, key.k1));
    let y = u32(key.k2 + idx + key.salt);
    const rawAmp = key.k3 >>> 0;
    const amp = rawAmp <= 128 ? Math.max(8, rawAmp | 0) : 8 + (rawAmp & 63);
    const ph = triangle(idx + 1, amp);
    x = u32(x - y);
    x = rotr32(x, key.rA);
    x = u32(x ^ Math.imul(ph, key.oddMul));
    y = u32(y + x);
    y = rotl32(y, key.rB);
    y = u32(y ^ key.salt ^ x);
    return { kx: x, ky: y };
  }
  if (st === 2) {
    let p = u32(key.k0 ^ Math.imul(idx, key.k1));
    let q = u32(key.k1 + idx + key.salt);
    let r = u32(key.k2 ^ Math.imul(idx, key.oddMul));
    for (let n = 0; n < key.rounds; n++) {
      p = u32(p + q);
      p = rotl32(p, key.rA);
      p = u32(p ^ r ^ key.salt);
      q = u32(q ^ p);
      q = rotl32(q, key.rB);
      q = u32(q + key.oddMul + n);
      r = u32(r + q);
      r = rotl32(r, (key.rA ^ key.rB) || 1);
      r = u32(r ^ p);
      const t = p;
      p = q;
      q = r;
      r = t;
    }
    return { kx: p, ky: q };
  }
  if (st === 3) {
    let x = u32(key.k0 ^ Math.imul(idx, key.k1));
    let y = u32(key.k2 + idx + key.salt);
    for (let n = 0; n < key.rounds; n++) {
      x = u32(x + y + key.oddMul);
      x = rotl32(x, key.rA);
      x = u32(x ^ key.salt ^ (n + idx));
      y = u32(y ^ x);
      y = rotl32(y, key.rB);
      y = u32(y + Math.imul(idx + n + 1, key.k0));
      const t = x;
      x = u32(y ^ key.k2 ^ key.oddMul);
      y = u32(t + key.oddMul + n);
    }
    return { kx: x, ky: y };
  }
  if (st === 4) {
    let lo = (key.k0 ^ Math.imul(idx, key.k1)) & 0xffff;
    let hi = (key.k1 ^ Math.imul(idx, key.salt)) & 0xffff;
    lo = (lo + (key.salt & 0xffff) + idx) & 0xffff;
    lo = rotl16(lo, key.rA & 15 || 1);
    hi = (hi + lo + (key.oddMul & 0xffff)) & 0xffff;
    hi = rotl16(hi, key.rB & 15 || 1);
    const s = u32((hi << 16) | lo);
    return { kx: rotl32(s, key.rA), ky: u32(s ^ key.k2 ^ key.oddMul) };
  }
  if (st === 5) {
    let s = u32(key.k0 ^ Math.imul(idx, key.k1));
    s = u32(s + key.salt + idx);
    s = paneReflect(s);
    s = rotl32(s, key.rA);
    s = u32(s ^ Math.imul(idx, key.oddMul));
    s = paneReflect(s);
    s = u32(s + key.k2);
    return { kx: s, ky: u32(rotl32(s, key.rB) ^ key.salt) };
  }
  let u = u32(key.k0 ^ Math.imul(idx, key.k1));
  let v = u32(key.k2 + Math.imul(idx, key.k3));
  for (let r = 0; r < key.rounds; r++) {
    u = u32(u + v);
    u = rotl32(u, key.rA);
    u = u32(u ^ key.salt);
    v = u32(v ^ u);
    v = rotl32(v, key.rB);
    v = u32(v + key.oddMul + r);
  }
  return { kx: u, ky: v };
}

export function millEncryptU32(plain: number, key: MillKey, idx: number): number {
  const { kx, ky } = millKeystream(idx, key);
  const r = (kx & 31) || 1;
  const t = rotl32(u32(plain) + u32(kx), r);
  return u32(t ^ ky);
}

export function millDecryptU32(cipher: number, key: MillKey, idx: number): number {
  const { kx, ky } = millKeystream(idx, key);
  const r = (kx & 31) || 1;
  const t = u32(cipher) ^ u32(ky);
  return u32(rotr32(t, r) - u32(kx));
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

export function millEncryptBytes(data: number[], key: MillKey, idxBase = 1): number[] {
  const out: number[] = [];
  let prev = key.salt & 0xff;
  for (let i = 0; i < data.length; i++) {
    const { kx, ky } = millKeystream(idxBase + i + 1, key);
    const rot = (kx & 7) || 1;
    let b = rotl8(data[i]! & 0xff, rot);
    b = (b + (kx & 0xff) + prev) & 0xff;
    b = (b ^ (ky & 0xff)) & 0xff;
    out.push(b);
    prev = b;
  }
  return out;
}

export function millDecryptBytes(enc: number[], key: MillKey, idxBase = 1): number[] {
  const out: number[] = [];
  let prev = key.salt & 0xff;
  for (let i = 0; i < enc.length; i++) {
    const { kx, ky } = millKeystream(idxBase + i + 1, key);
    const rot = (kx & 7) || 1;
    const e = enc[i]! & 0xff;
    let b = (e ^ (ky & 0xff)) & 0xff;
    b = (b - (kx & 0xff) - prev + 512) & 0xff;
    b = rotr8(b, rot);
    out.push(b);
    prev = e;
  }
  return out;
}

function rotlLua(v: string, rExpr: string): string {
  return `${v}=_mrotl(${v},${rExpr})`;
}

function rotrLua(v: string, rExpr: string): string {
  return `${v}=_mrotr(${v},${rExpr})`;
}

function emitMillSupportLua(): string {
  return (
    `local function _mimul(_a,_b)` +
    `local _al=bit32.band(_a,0xFFFF);local _ah=bit32.rshift(_a,16);` +
    `local _bl=bit32.band(_b,0xFFFF);local _bh=bit32.rshift(_b,16);` +
    `local _lo=_al*_bl;local _mid=_al*_bh+_ah*_bl;` +
    `return bit32.band(_lo+bit32.lshift(bit32.band(_mid,0xFFFF),16),0xFFFFFFFF) end;` +
    `local function _mrotl(_v,_r)` +
    `_r=bit32.band(_r,31);if _r==0 then return bit32.band(_v,0xFFFFFFFF) end;` +
    `local _s=bit32.band(32-_r,31);` +
    `return bit32.band(bit32.bor(bit32.lshift(_v,_r),bit32.rshift(_v,_s)),0xFFFFFFFF) end;` +
    `local function _mrotr(_v,_r)` +
    `_r=bit32.band(_r,31);if _r==0 then return bit32.band(_v,0xFFFFFFFF) end;` +
    `local _s=bit32.band(32-_r,31);` +
    `return bit32.band(bit32.bor(bit32.rshift(_v,_r),bit32.lshift(_v,_s)),0xFFFFFFFF) end;`
  );
}

/** One baked-style mill. Call `_mill(idx,k0,k1,k2,k3,odd,salt,rA,rB,rnd)`. */
export function emitMillFnLua(style: MillStyle, fn = liveMillFn): string {
  const mul = (a: string, b: string) => `_mimul(${a},${b})`;
  const head = `local function ${fn}(_idx,_k0,_k1,_k2,_k3,_odd,_salt,_rA,_rB,_rnd)_salt=bit32.bxor(_salt,_mimul(_rnd,0x01000193));`;
  let body: string;
  if (style === 1) {
    body =
      head +
      `local _x=bit32.band(bit32.bxor(_k0,${mul("_idx", "_k1")}),0xFFFFFFFF);` +
      `local _y=bit32.band(_k2+_idx+_salt,0xFFFFFFFF);` +
      `local _amp=(_k3<=128) and math.max(8,_k3) or (8+bit32.band(_k3,63));local _p=(_idx+1)%(2*_amp);local _ph=(_p<=_amp) and _p or (2*_amp-_p);` +
      `_x=bit32.band(_x-_y,0xFFFFFFFF);` +
      `${rotrLua("_x", "_rA")};` +
      `_x=bit32.bxor(_x,${mul("_ph", "_odd")});` +
      `_y=bit32.band(_y+_x,0xFFFFFFFF);` +
      `${rotlLua("_y", "_rB")};` +
      `_y=bit32.bxor(_y,_salt,_x);` +
      `return _x,_y end`;
  } else if (style === 2) {
    body =
      head +
      `local _p=bit32.band(bit32.bxor(_k0,${mul("_idx", "_k1")}),0xFFFFFFFF);` +
      `local _q=bit32.band(_k1+_idx+_salt,0xFFFFFFFF);` +
      `local _r=bit32.band(bit32.bxor(_k2,${mul("_idx", "_odd")}),0xFFFFFFFF);` +
      `for _n=0,_rnd-1 do ` +
      `_p=bit32.band(_p+_q,0xFFFFFFFF);${rotlLua("_p", "_rA")};_p=bit32.bxor(_p,_r,_salt);` +
      `_q=bit32.bxor(_q,_p);${rotlLua("_q", "_rB")};_q=bit32.band(_q+_odd+_n,0xFFFFFFFF);` +
      `_r=bit32.band(_r+_q,0xFFFFFFFF);do local _rc=bit32.bxor(_rA,_rB);if _rc==0 then _rc=1 end;${rotlLua("_r", "_rc")} end;` +
      `_r=bit32.bxor(_r,_p);local _t=_p;_p=_q;_q=_r;_r=_t;end;return _p,_q end`;
  } else if (style === 3) {
    body =
      head +
      `local _x=bit32.band(bit32.bxor(_k0,${mul("_idx", "_k1")}),0xFFFFFFFF);` +
      `local _y=bit32.band(_k2+_idx+_salt,0xFFFFFFFF);` +
      `for _n=0,_rnd-1 do ` +
      `_x=bit32.band(_x+_y+_odd,0xFFFFFFFF);${rotlLua("_x", "_rA")};_x=bit32.bxor(_x,_salt,_n+_idx);` +
      `_y=bit32.bxor(_y,_x);${rotlLua("_y", "_rB")};_y=bit32.band(_y+${mul("_idx+_n+1", "_k0")},0xFFFFFFFF);` +
      `local _t=_x;_x=bit32.bxor(_y,_k2,_odd);_y=bit32.band(_t+_odd+_n,0xFFFFFFFF);end;return _x,_y end`;
  } else if (style === 4) {
    body =
      head +
      `local _lo=bit32.band(bit32.bxor(_k0,${mul("_idx", "_k1")}),0xFFFF);` +
      `local _hi=bit32.band(bit32.bxor(_k1,${mul("_idx", "_salt")}),0xFFFF);` +
      `_lo=bit32.band(_lo+bit32.band(_salt,0xFFFF)+_idx,0xFFFF);` +
      `do local _rr=bit32.band(_rA,15);if _rr==0 then _rr=1 end;` +
      `_lo=bit32.band(bit32.bor(bit32.lshift(_lo,_rr),bit32.rshift(_lo,bit32.band(16-_rr,15))),0xFFFF) end;` +
      `_hi=bit32.band(_hi+_lo+bit32.band(_odd,0xFFFF),0xFFFF);` +
      `do local _rr=bit32.band(_rB,15);if _rr==0 then _rr=1 end;` +
      `_hi=bit32.band(bit32.bor(bit32.lshift(_hi,_rr),bit32.rshift(_hi,bit32.band(16-_rr,15))),0xFFFF) end;` +
      `local _s=bit32.bor(bit32.lshift(_hi,16),_lo);local _kx=_s;${rotlLua("_kx", "_rA")};` +
      `return _kx,bit32.bxor(_s,_k2,_odd) end`;
  } else if (style === 5) {
    const reflect = (v: string) =>
      `do local _b=bit32.band(${v},255);local _c=bit32.band(bit32.rshift(${v},8),255);` +
      `local _d=bit32.band(bit32.rshift(${v},16),255);local _e=bit32.band(bit32.rshift(${v},24),255);` +
      `${v}=bit32.bor(bit32.lshift(_b,24),bit32.lshift(_c,16),bit32.lshift(_d,8),_e) end`;
    body =
      head +
      `local _s=bit32.band(bit32.bxor(_k0,${mul("_idx", "_k1")}),0xFFFFFFFF);` +
      `_s=bit32.band(_s+_salt+_idx,0xFFFFFFFF);` +
      `${reflect("_s")};${rotlLua("_s", "_rA")};_s=bit32.bxor(_s,${mul("_idx", "_odd")});` +
      `${reflect("_s")};_s=bit32.band(_s+_k2,0xFFFFFFFF);local _ky=_s;${rotlLua("_ky", "_rB")};` +
      `return _s,bit32.bxor(_ky,_salt) end`;
  } else {
    body =
      head +
      `local _u=bit32.band(bit32.bxor(_k0,${mul("_idx", "_k1")}),0xFFFFFFFF);` +
      `local _v=bit32.band(_k2+${mul("_idx", "_k3")},0xFFFFFFFF);` +
      `for _r=0,_rnd-1 do ` +
      `_u=bit32.band(_u+_v,0xFFFFFFFF);${rotlLua("_u", "_rA")};_u=bit32.bxor(_u,_salt);` +
      `_v=bit32.bxor(_v,_u);${rotlLua("_v", "_rB")};_v=bit32.band(_v+_odd+_r,0xFFFFFFFF);end;` +
      `return _u,_v end`;
  }
  return emitMillSupportLua() + body;
}

export function millArgs(key: MillKey, saltExpr?: string): string {
  const salt = saltExpr ?? String(key.salt >>> 0);
  return `${key.k0 >>> 0},${key.k1 >>> 0},${key.k2 >>> 0},${key.k3 >>> 0},${key.oddMul >>> 0},${salt},${key.rA},${key.rB},${key.rounds}`;
}

export function emitMillCall(idxExpr: string, key: MillKey, saltExpr?: string, fn = liveMillFn): string {
  return `${fn}(${idxExpr},${millArgs(key, saltExpr)})`;
}

export function emitMillOpenU32Lua(
  enc: number,
  idx: number,
  out: string,
  key: MillKey,
  fn = liveMillFn
): string {
  return (
    `do local _kx,_ky=${emitMillCall(String(idx), key, undefined, fn)};` +
    `local _r=bit32.band(_kx,31);if _r==0 then _r=1 end;` +
    `local _t=bit32.bxor(${enc >>> 0},_ky);` +
    `do local _s=bit32.band(32-_r,31);_t=bit32.band(bit32.bor(bit32.rshift(_t,_r),bit32.lshift(_t,_s)),0xFFFFFFFF) end;` +
    `${out}=(_t-_kx)%4294967296 end`
  );
}

/** Open a runtime local holding mill-ARX ciphertext. Inverse of XOR is wrong. */
export function emitMillOpenU32FromVarLua(
  encVar: string,
  idx: number,
  out: string,
  key: MillKey,
  fn = liveMillFn
): string {
  return (
    `do local _kx,_ky=${emitMillCall(String(idx), key, undefined, fn)};` +
    `local _r=bit32.band(_kx,31);if _r==0 then _r=1 end;` +
    `local _t=bit32.bxor(${encVar},_ky);` +
    `do local _s=bit32.band(32-_r,31);_t=bit32.band(bit32.bor(bit32.rshift(_t,_r),bit32.lshift(_t,_s)),0xFFFFFFFF) end;` +
    `${out}=(_t-_kx)%4294967296 end`
  );
}

function idxBaseLua(idxBase: number | string): string {
  return typeof idxBase === "number" ? String(idxBase) : idxBase;
}

/** In-place byte-table decrypt matching millDecryptBytes. */
export function emitMillBytesDecryptLua(
  encExpr: string,
  outName: string,
  key: MillKey,
  idxBase: number | string,
  saltExpr?: string,
  fn = liveMillFn
): string {
  const prevInit = saltExpr
    ? `bit32.band(${saltExpr},0xFF)`
    : String(key.salt & 0xff);
  const ib = idxBaseLua(idxBase);
  return (
    `do local _e=${encExpr};local _prev=${prevInit};local _o={};` +
    `for _j=1,#_e do local _kx,_ky=${emitMillCall(`${ib}+_j`, key, saltExpr, fn)};` +
    `local _rot=bit32.band(_kx,7);if _rot==0 then _rot=1 end;` +
    `local _ee=_e[_j];local _b=bit32.band(bit32.bxor(_ee,bit32.band(_ky,0xFF)),0xFF);` +
    `_b=bit32.band(_b-bit32.band(_kx,0xFF)-_prev+512,0xFF);` +
    `_b=bit32.band(bit32.bor(bit32.rshift(_b,_rot),bit32.lshift(_b,bit32.band(8-_rot,7))),0xFF);` +
    `_o[_j]=_b;_prev=_ee;end;${outName}=_o;end`
  );
}

/** Runtime mill-encrypt a Lua string → byte table (Pulse pool). */
export function emitMillBytesEncryptFromStringLua(
  strExpr: string,
  outName: string,
  key: MillKey,
  idxBase: number | string,
  fn = liveMillFn
): string {
  const ib = idxBaseLua(idxBase);
  return (
    `do local _s=${strExpr};local _prev=${key.salt & 0xff};local _o={};` +
    `for _j=1,#_s do local _kx,_ky=${emitMillCall(`${ib}+_j`, key, undefined, fn)};` +
    `local _rot=bit32.band(_kx,7);if _rot==0 then _rot=1 end;` +
    `local _b=string.byte(_s,_j);` +
    `_b=bit32.band(bit32.bor(bit32.lshift(_b,_rot),bit32.rshift(_b,bit32.band(8-_rot,7))),0xFF);` +
    `_b=bit32.band(_b+bit32.band(_kx,0xFF)+_prev,0xFF);` +
    `_b=bit32.band(bit32.bxor(_b,bit32.band(_ky,0xFF)),0xFF);` +
    `_o[_j]=_b;_prev=_b;end;${outName}=_o;end`
  );
}

/** Runtime mill-decrypt a byte table → concatenated string (Pulse pool). */
export function emitMillBytesDecryptToStringLua(
  encExpr: string,
  outName: string,
  key: MillKey,
  idxBase: number | string,
  fn = liveMillFn
): string {
  const ib = idxBaseLua(idxBase);
  return (
    `do local _e=${encExpr};local _prev=${key.salt & 0xff};local _o={};` +
    `for _j=1,#_e do local _kx,_ky=${emitMillCall(`${ib}+_j`, key, undefined, fn)};` +
    `local _rot=bit32.band(_kx,7);if _rot==0 then _rot=1 end;` +
    `local _ee=_e[_j];local _b=bit32.band(bit32.bxor(_ee,bit32.band(_ky,0xFF)),0xFF);` +
    `_b=bit32.band(_b-bit32.band(_kx,0xFF)-_prev+512,0xFF);` +
    `_b=bit32.band(bit32.bor(bit32.rshift(_b,_rot),bit32.lshift(_b,bit32.band(8-_rot,7))),0xFF);` +
    `_o[_j]=string.char(_b);_prev=_ee;end;${outName}=table.concat(_o);end`
  );
}

export function millRoundtripU32(plain: number, key: MillKey, idx: number): boolean {
  return millDecryptU32(millEncryptU32(plain, key, idx), key, idx) === (plain >>> 0);
}

export function millRoundtripBytes(data: number[], key: MillKey, idxBase = 1): boolean {
  const enc = millEncryptBytes(data, key, idxBase);
  const dec = millDecryptBytes(enc, key, idxBase);
  if (dec.length !== data.length) return false;
  for (let i = 0; i < data.length; i++) if ((dec[i]! & 0xff) !== (data[i]! & 0xff)) return false;
  return true;
}
