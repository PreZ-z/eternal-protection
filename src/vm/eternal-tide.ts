/**
 * Eternal Tide (ET) — Phase 15 K/outer mixer (mill style 1)
 *
 * Domain: K / outer. Mixer algebra lives in eternal-mill.ts.
 */

import { emitFlattenInPlaceLua } from "./typed-const.js";
import { millKeystream, emitMillCall, millEncryptBytes, millDecryptBytes, type MillStyle, type MillKey } from "./eternal-mill.js";

export type TideRng = () => number;

export interface TideKey {
  s0: number;
  s1: number;
  s2: number;
  oddMul: number;
  rUp: number;
  rDn: number;
  salt: number;
  amp: number;
  style: MillStyle;
}

function u32(x: number): number {
  return x >>> 0;
}

function rotl32(x: number, r: number): number {
  r &= 31;
  if (r === 0) return u32(x);
  return u32((x << r) | (x >>> (32 - r)));
}

function oddU32(rng: TideRng): number {
  return (1 + Math.floor(rng() * 0x7ffffffe) * 2) >>> 0;
}

export function tideToMill(key: TideKey): MillKey {
  return {
    style: key.style ?? 1,
    k0: key.s0,
    k1: key.s1,
    k2: key.s2,
    k3: key.amp,
    oddMul: key.oddMul,
    salt: key.salt,
    rA: key.rDn,
    rB: key.rUp,
    rounds: 2,
  };
}

export function millToTide(m: MillKey): TideKey {
  const amp = m.k3 <= 128 ? Math.max(8, m.k3 | 0) : 8 + (m.k3 & 63);
  return {
    s0: m.k0,
    s1: m.k1,
    s2: m.k2,
    oddMul: m.oddMul,
    rUp: m.rB,
    rDn: m.rA,
    salt: m.salt,
    amp,
    style: m.style,
  };
}

export function createTideKey(rng: TideRng, style: MillStyle = 1): TideKey {
  const rUp = 1 + Math.floor(rng() * 31);
  let rDn = 1 + Math.floor(rng() * 31);
  if (rDn === rUp) rDn = (rDn % 31) + 1;
  return {
    s0: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    s1: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    s2: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    oddMul: oddU32(rng),
    rUp,
    rDn,
    salt: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    amp: 8 + Math.floor(rng() * 57),
    style,
  };
}

export function tidePhase(idx: number, amp: number): number {
  const a = Math.max(1, amp | 0);
  const p = idx % (2 * a);
  return p <= a ? p : 2 * a - p;
}

export function tideKeystream(idx: number, key: TideKey): { kx: number; ky: number } {
  return millKeystream(idx, tideToMill(key));
}

export function tideEncryptBytes(data: number[], key: TideKey, idxBase = 0x7100): number[] {
  return millEncryptBytes(data, tideToMill(key), idxBase);
}

export function tideDecryptBytes(enc: number[], key: TideKey, idxBase = 0x7100): number[] {
  return millDecryptBytes(enc, tideToMill(key), idxBase);
}

export function tideEncryptString(s: string, key: TideKey, idxBase = 0xa000): string {
  const bytes = Array.from(new TextEncoder().encode(s));
  const enc = tideEncryptBytes(bytes, key, idxBase);
  const CHUNK = 0x4000;
  let out = "";
  for (let i = 0; i < enc.length; i += CHUNK) {
    const slice = enc.slice(i, i + CHUNK);
    out += String.fromCharCode.apply(null, slice);
  }
  return out;
}

export function tideDecryptStringToBytes(enc: string, key: TideKey, idxBase = 0xa000): number[] {
  const bytes: number[] = [];
  for (let i = 0; i < enc.length; i++) bytes.push(enc.charCodeAt(i) & 0xff);
  return tideDecryptBytes(bytes, key, idxBase);
}

export function tideRoundtripBytes(data: number[], key: TideKey, idxBase = 0x7100): boolean {
  const enc = tideEncryptBytes(data, key, idxBase);
  const dec = tideDecryptBytes(enc, key, idxBase);
  if (dec.length !== data.length) return false;
  for (let i = 0; i < data.length; i++) {
    if ((dec[i]! & 0xff) !== (data[i]! & 0xff)) return false;
  }
  return true;
}

export function emitTideKDecryptLua(
  kName: string,
  key: TideKey,
  idxBase = 0x7100,
  saltExpr?: string
): string {
  const prevInit = saltExpr
    ? `bit32.band(${saltExpr},0xFF)`
    : String(key.salt & 0xff);
  return (
    `do ` +
    `for _i=1,#${kName} do local _v=${kName}[_i];` +
    `if type(_v)=="table" then ${emitFlattenInPlaceLua("_v")}; local _prev=${prevInit};` +
    `for _j=1,#_v do local _kx,_ky=${emitMillCall(`${idxBase}+_j`, tideToMill(key), saltExpr)};` +
    `local _rot=bit32.band(_kx,7);if _rot==0 then _rot=1 end;` +
    `local _e=_v[_j];local _b=bit32.band(bit32.bxor(_e,bit32.band(_ky,0xFF)),0xFF);` +
    `_b=bit32.band(_b-bit32.band(_kx,0xFF)-_prev+512,0xFF);` +
    `_b=bit32.band(bit32.bor(bit32.rshift(_b,_rot),bit32.lshift(_b,bit32.band(8-_rot,7))),0xFF);` +
    `_v[_j]=_b;_prev=_e;end;end;end;end`
  );
}

export function emitTideKProtoDecryptLua(
  protosName: string,
  key: TideKey,
  idxBase = 0x7100,
  saltExpr?: string
): string {
  const prevInit = saltExpr
    ? `bit32.band(${saltExpr},0xFF)`
    : String(key.salt & 0xff);
  return (
    `do ` +
    `local function _dtk(_p) if not _p then return end local _K=_p[1];` +
    `if _K then for _i=1,#_K do local _v=_K[_i];` +
    `if type(_v)=="table" then ${emitFlattenInPlaceLua("_v")}; local _prev=${prevInit};` +
    `for _j=1,#_v do local _kx,_ky=${emitMillCall(`${idxBase}+_j`, tideToMill(key), saltExpr)};` +
    `local _rot=bit32.band(_kx,7);if _rot==0 then _rot=1 end;` +
    `local _e=_v[_j];local _b=bit32.band(bit32.bxor(_e,bit32.band(_ky,0xFF)),0xFF);` +
    `_b=bit32.band(_b-bit32.band(_kx,0xFF)-_prev+512,0xFF);` +
    `_b=bit32.band(bit32.bor(bit32.rshift(_b,_rot),bit32.lshift(_b,bit32.band(8-_rot,7))),0xFF);` +
    `_v[_j]=_b;_prev=_e;end;end;end;end;` +
    `local _P=_p[6];if _P then for _j=1,#_P do _dtk(_P[_j]) end end end;` +
    `for _j=1,#${protosName} do _dtk(${protosName}[_j]) end end`
  );
}

export function emitTideStringDecryptLua(
  srcExpr: string,
  outName: string,
  key: TideKey,
  idxBase = 0xa000,
  saltExpr?: string
): string {
  const prevInit = saltExpr
    ? `bit32.band(${saltExpr},0xFF)`
    : String(key.salt & 0xff);
  return (
    `do ` +
    `local _src=${srcExpr};local _prev=${prevInit};local _o={};` +
    `for _j=1,#_src do local _kx,_ky=${emitMillCall(`${idxBase}+_j`, tideToMill(key), saltExpr)};` +
    `local _rot=bit32.band(_kx,7);if _rot==0 then _rot=1 end;` +
    `local _e=string.byte(_src,_j);local _b=bit32.band(bit32.bxor(_e,bit32.band(_ky,0xFF)),0xFF);` +
    `_b=bit32.band(_b-bit32.band(_kx,0xFF)-_prev+512,0xFF);` +
    `_b=bit32.band(bit32.bor(bit32.rshift(_b,_rot),bit32.lshift(_b,bit32.band(8-_rot,7))),0xFF);` +
    `_o[_j]=string.char(_b);_prev=_e;end;` +
    `${outName}=table.concat(_o);end;`
  );
}

export function stringPoolHash(index1based: number, salt: number, str: string): number {
  let h = u32(salt ^ Math.imul(index1based, 0x9e3779b9));
  for (let i = 0; i < str.length; i++) {
    h = u32(h + (str.charCodeAt(i) & 0xff));
    h = rotl32(h, 7);
    h = u32(h ^ (h >>> 11));
  }
  h = u32(h ^ str.length);
  if (h === 0) h = 1;
  return h >>> 0;
}

export function emitStringPoolIndirectionLua(
  kName: string,
  salt: number,
  protosName?: string
): string {
  const s = salt >>> 0;
  const main =
    `do local _raw=${kName};local _SP={};local _salt=${s};` +
    `for _i=1,#_raw do local _v=_raw[_i];` +
    `if type(_v)=="string" then local _h=bit32.bxor(_salt,bit32.band(_i*0x9E3779B9,0xFFFFFFFF));` +
    `for _j=1,#_v do _h=bit32.band(_h+string.byte(_v,_j),0xFFFFFFFF);` +
    `do local _rr=7;local _sh=25;_h=bit32.band(bit32.bor(bit32.lshift(_h,_rr),bit32.rshift(_h,_sh)),0xFFFFFFFF) end;` +
    `_h=bit32.bxor(_h,bit32.rshift(_h,11));end;` +
    `_h=bit32.bxor(_h,#_v);if _h==0 then _h=1 end;` +
    `_SP[_h]=_v;_raw[_i]=_h;end;end;` +
    `local _proxy=setmetatable({},{` +
    `__index=function(_,i) local k=_raw[i];local s=_SP[k];if s~=nil then return s end;return k end,` +
    `__newindex=function(_,i,v) _raw[i]=v end,` +
    `__len=function() return #_raw end,` +
    `});` +
    `${kName}=_proxy;end`;
  if (!protosName) return main;
  const nested =
    `do local function _pool(_p) if not _p then return end local _K=_p[1];if not _K then return end;` +
    `local _raw=_K;local _SP={};local _salt=${s};` +
    `for _i=1,#_raw do local _v=_raw[_i];` +
    `if type(_v)=="string" then local _h=bit32.bxor(_salt,bit32.band(_i*0x9E3779B9,0xFFFFFFFF));` +
    `for _j=1,#_v do _h=bit32.band(_h+string.byte(_v,_j),0xFFFFFFFF);` +
    `do local _rr=7;local _sh=25;_h=bit32.band(bit32.bor(bit32.lshift(_h,_rr),bit32.rshift(_h,_sh)),0xFFFFFFFF) end;` +
    `_h=bit32.bxor(_h,bit32.rshift(_h,11));end;` +
    `_h=bit32.bxor(_h,#_v);if _h==0 then _h=1 end;` +
    `_SP[_h]=_v;_raw[_i]=_h;end;end;` +
    `_p[1]=setmetatable({},{` +
    `__index=function(_,i) local k=_raw[i];local s=_SP[k];if s~=nil then return s end;return k end,` +
    `__newindex=function(_,i,v) _raw[i]=v end,` +
    `__len=function() return #_raw end,` +
    `});` +
    `local _P=_p[6];if _P then for _j=1,#_P do _pool(_P[_j]) end end end;` +
    `for _j=1,#${protosName} do _pool(${protosName}[_j]) end end`;
  return main + "\n" + nested;
}
