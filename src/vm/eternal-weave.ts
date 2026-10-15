/**
 * Eternal Weave (EW) — Phase 14 SoA column mixer (mill style 0)
 *
 * Domain: soa. Mixer algebra lives in eternal-mill.ts. This file keeps
 * invertible cross-column mixing + K fingerprint / opcode remap.
 */

import { millKeystream, emitMillCall, type MillStyle, type MillKey } from "./eternal-mill.js";
import { emitLuaImulU32 } from "./lua-imul.js";
import { MILL_ROUNDS_BASE, depthWord } from "./eternal-depth.js";

export type WeaveRng = () => number;

export interface WeaveKey {
  w0: number;
  w1: number;
  w2: number;
  w3: number;
  rA: number;
  rB: number;
  oddMul: number;
  salt: number;
  rounds: number;
  style: MillStyle;
}

function u32(x: number): number {
  return x >>> 0;
}

function i32(x: number): number {
  return x | 0;
}

function rotl32(x: number, r: number): number {
  r &= 31;
  if (r === 0) return u32(x);
  return u32((x << r) | (x >>> (32 - r)));
}

function oddU32(rng: WeaveRng): number {
  return (1 + Math.floor(rng() * 0x7ffffffe) * 2) >>> 0;
}

export function weaveToMill(key: WeaveKey): MillKey {
  return {
    style: key.style ?? 0,
    k0: key.w0,
    k1: key.w1,
    k2: key.w2,
    k3: key.w3,
    oddMul: key.oddMul,
    salt: key.salt,
    rA: key.rA,
    rB: key.rB,
    rounds: key.rounds,
  };
}

export function millToWeave(m: MillKey): WeaveKey {
  return {
    w0: m.k0,
    w1: m.k1,
    w2: m.k2,
    w3: m.k3,
    rA: m.rA,
    rB: m.rB,
    oddMul: m.oddMul,
    salt: m.salt,
    rounds: m.rounds,
    style: m.style,
  };
}

export function createWeaveKey(rng: WeaveRng, style: MillStyle = 0): WeaveKey {
  const rA = 1 + Math.floor(rng() * 31);
  let rB = 1 + Math.floor(rng() * 31);
  if (rB === rA) rB = (rB % 31) + 1;
  return {
    w0: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    w1: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    w2: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    w3: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    rA,
    rB,
    oddMul: (oddU32(rng) ^ (depthWord(36) & 0xfffffffe)) | 1,
    salt: ((1 + Math.floor(rng() * 0xfffffffe)) ^ depthWord(36) || 1) >>> 0,
    rounds: MILL_ROUNDS_BASE + Math.floor(rng() * 3),
    style,
  };
}

export function weaveKeystream(idx: number, key: WeaveKey): { kx: number; ky: number } {
  return millKeystream(idx, weaveToMill(key));
}

export function encodeWeaveSoa(
  soa: { O: number[]; A: number[]; B: number[]; C: number[] },
  key: WeaveKey
): void {
  let prev = key.salt & 0xff;
  const n = soa.O.length;
  for (let i = 0; i < n; i++) {
    const idx = i + 1;
    const { kx, ky } = weaveKeystream(idx, key);

    let o = (soa.O[i]! + (kx & 0xff)) & 0xff;
    let a = i32(soa.A[i]! + kx);
    let b = i32(soa.B[i]! ^ ky);
    let c = i32(soa.C[i]! + ky + prev);

    const o2 = (o ^ (a & 0xff)) & 0xff;
    const a2 = i32(a + b);
    const b2 = i32(b ^ c);
    const c2 = i32(c + o2 + (kx >>> 16));

    soa.O[i] = o2;
    soa.A[i] = a2;
    soa.B[i] = b2;
    soa.C[i] = c2;
    prev = o2;
  }
}

export function decodeWeaveSoa(
  soa: { O: number[]; A: number[]; B: number[]; C: number[] },
  key: WeaveKey
): void {
  let prev = key.salt & 0xff;
  const n = soa.O.length;
  for (let i = 0; i < n; i++) {
    const idx = i + 1;
    const { kx, ky } = weaveKeystream(idx, key);

    const o2 = soa.O[i]! & 0xff;
    const a2 = i32(soa.A[i]!);
    const b2 = i32(soa.B[i]!);
    const c2 = i32(soa.C[i]!);

    const c = i32(c2 - o2 - (kx >>> 16));
    const b = i32(b2 ^ c);
    const a = i32(a2 - b);
    const o = (o2 ^ (a & 0xff)) & 0xff;

    soa.O[i] = (o - (kx & 0xff)) & 0xff;
    soa.A[i] = i32(a - kx);
    soa.B[i] = i32(b ^ ky);
    soa.C[i] = i32(c - ky - prev);
    prev = o2;
  }
}

function emitI32Helper(): string {
  return (
    `local function _i32(x) ` +
    `x=bit32.band(x,0xFFFFFFFF);` +
    `if x>=0x80000000 then return x-0x100000000 end;` +
    `return x end`
  );
}

export function emitWeaveSoaDecryptLua(
  names: { O: string; A: string; B: string; C: string },
  key: WeaveKey,
  saltExpr?: string
): string {
  const { O, A, B, C } = names;
  const salt = saltExpr ?? String(key.salt >>> 0);
  const prevInit = saltExpr
    ? `bit32.band(${salt},0xFF)`
    : String(key.salt & 0xff);
  return (
    `do ${emitI32Helper()};` +
    `local _prev=${prevInit};local _i=1;while _i<=#${O} do ` +
    `local _kx,_ky=${emitMillCall("_i", weaveToMill(key), saltExpr)};` +
    `local _o2=bit32.band(${O}[_i],0xFF);local _a2=_i32(${A}[_i]);local _b2=_i32(${B}[_i]);local _c2=_i32(${C}[_i]);` +
    `local _dvC=_i32(_c2-_o2-bit32.rshift(_kx,16));` +
    `local _dvB=_i32(bit32.bxor(_b2,_dvC));` +
    `local _dvA=_i32(_a2-_dvB);` +
    `local _dvO=bit32.band(bit32.bxor(_o2,bit32.band(_dvA,0xFF)),0xFF);` +
    `${O}[_i]=bit32.band(_dvO-bit32.band(_kx,0xFF)+256,0xFF);` +
    `${A}[_i]=_i32(_dvA-_kx);` +
    `${B}[_i]=_i32(bit32.bxor(_dvB,_ky));` +
    `${C}[_i]=_i32(_dvC-_ky-_prev);` +
    `_prev=_o2;_i=_i+1;end;end`
  );
}

export function emitWeaveSoaProtoDecryptLua(
  protosName: string,
  key: WeaveKey,
  saltExpr?: string
): string {
  const prevInit = saltExpr
    ? `bit32.band(${saltExpr},0xFF)`
    : String(key.salt & 0xff);
  return (
    `do ${emitI32Helper()};` +
    `local function _dew(_p) if not _p then return end ` +
    `local _O,_A,_B,_C=_p[2],_p[3],_p[4],_p[5];` +
    `local _prev=${prevInit};local _i=1;while _i<=#_O do ` +
    `local _kx,_ky=${emitMillCall("_i", weaveToMill(key), saltExpr)};` +
    `local _o2=bit32.band(_O[_i],0xFF);local _a2=_i32(_A[_i]);local _b2=_i32(_B[_i]);local _c2=_i32(_C[_i]);` +
    `local _dvC=_i32(_c2-_o2-bit32.rshift(_kx,16));` +
    `local _dvB=_i32(bit32.bxor(_b2,_dvC));` +
    `local _dvA=_i32(_a2-_dvB);` +
    `local _dvO=bit32.band(bit32.bxor(_o2,bit32.band(_dvA,0xFF)),0xFF);` +
    `_O[_i]=bit32.band(_dvO-bit32.band(_kx,0xFF)+256,0xFF);` +
    `_A[_i]=_i32(_dvA-_kx);` +
    `_B[_i]=_i32(bit32.bxor(_dvB,_ky));` +
    `_C[_i]=_i32(_dvC-_ky-_prev);` +
    `_prev=_o2;_i=_i+1;end;` +
    `local _P=_p[6];if _P then for _j=1,#_P do _dew(_P[_j]) end end end;` +
    `for _j=1,#${protosName} do _dew(${protosName}[_j]) end end`
  );
}

export function kFingerprint(K: unknown[]): number {
  let h = 0xa5a5f00d >>> 0;
  for (const v of K) {
    if (typeof v === "string") {
      for (let j = 0; j < v.length; j++) {
        const c = v.charCodeAt(j) & 0xff;
        h = u32(h + c);
        h = rotl32(h, 5);
        h = u32(h ^ (h >>> 7) ^ ((c * 0x9e37) & 0xffff));
      }
      h = u32(h + v.length * 0x85eb);
    } else if (typeof v === "number" && Number.isFinite(v)) {
      h = u32(h ^ (v | 0));
      h = rotl32(h, 11);
      h = u32(h + 0x7f4a7c15);
    } else if (typeof v === "boolean") {
      h = u32(h + (v ? 0x71 : 0x17));
      h = rotl32(h, 3);
    }
  }
  return h >>> 0;
}

export function buildOpcodeRemap(
  fp: number,
  wireSalt = 0
): { forward: number[]; inverse: number[] } {
  const forward: number[] = [];
  for (let i = 0; i < 256; i++) forward[i] = i;
  let s = (fp ^ 0x9e3779b9 ^ (wireSalt >>> 0)) >>> 0;
  for (let i = 255; i > 0; i--) {
    s = u32(Math.imul(s, 1664525) + 1013904223);
    const j = s % (i + 1);
    const t = forward[i]!;
    forward[i] = forward[j]!;
    forward[j] = t;
  }
  const inverse: number[] = new Array(256);
  for (let i = 0; i < 256; i++) inverse[forward[i]!] = i;
  return { forward, inverse };
}

export function applyOpcodeRemap(
  soa: { O: number[] },
  forward: number[]
): void {
  for (let i = 0; i < soa.O.length; i++) {
    soa.O[i] = forward[soa.O[i]! & 0xff]!;
  }
}

export function emitKFingerprintLua(kName: string, outName: string): string {
  return (
    `local ${outName};do local _kfpH=0xA5A5F00D;` +
    `for _i=1,#${kName} do local _v=${kName}[_i];` +
    `if type(_v)=="string" then for _j=1,#_v do local _c=string.byte(_v,_j);` +
    `_kfpH=bit32.band(_kfpH+_c,0xFFFFFFFF);` +
    `do local _rr=5;local _sh=27;_kfpH=bit32.band(bit32.bor(bit32.lshift(_kfpH,_rr),bit32.rshift(_kfpH,_sh)),0xFFFFFFFF) end;` +
    `_kfpH=bit32.bxor(_kfpH,bit32.rshift(_kfpH,7),bit32.band(_c*0x9E37,0xFFFF));end;` +
    `_kfpH=bit32.band(_kfpH+#_v*0x85EB,0xFFFFFFFF);` +
    `elseif type(_v)=="number" then _kfpH=bit32.bxor(_kfpH,bit32.band(_v,0xFFFFFFFF));` +
    `do local _rr=11;local _sh=21;_kfpH=bit32.band(bit32.bor(bit32.lshift(_kfpH,_rr),bit32.rshift(_kfpH,_sh)),0xFFFFFFFF) end;` +
    `_kfpH=bit32.band(_kfpH+0x7F4A7C15,0xFFFFFFFF);` +
    `elseif type(_v)=="boolean" then _kfpH=bit32.band(_kfpH+(_v and 0x71 or 0x17),0xFFFFFFFF);` +
    `do local _rr=3;local _sh=29;_kfpH=bit32.band(bit32.bor(bit32.lshift(_kfpH,_rr),bit32.rshift(_kfpH,_sh)),0xFFFFFFFF) end;end;end;` +
    `${outName}=_kfpH;end`
  );
}

export function emitOpcodeUnmapLua(
  oName: string,
  fpExpr: string,
  wireSalt = 0
): string {
  const saltLit = (wireSalt >>> 0) !== 0 ? `,${wireSalt >>> 0}` : "";
  return (
    `do local _fp=${fpExpr};local _fwd={};for _i=0,255 do _fwd[_i+1]=_i end;` +
    `local _wRNG=bit32.bxor(_fp,0x9E3779B9${saltLit});` +
    `for _i=255,1,-1 do _wRNG=bit32.band(${emitLuaImulU32("_wRNG", "1664525")}+1013904223,0xFFFFFFFF);` +
    `local _j=_wRNG%(_i+1);local _t=_fwd[_i+1];_fwd[_i+1]=_fwd[_j+1];_fwd[_j+1]=_t;end;` +
    `local _inv={};for _i=0,255 do _inv[_fwd[_i+1]+1]=_i end;` +
    `for _i=1,#${oName} do ${oName}[_i]=_inv[bit32.band(${oName}[_i],0xFF)+1] end;` +
    `_fwd=nil;_inv=nil;_wRNG=nil;end`
  );
}

export function emitOpcodeUnmapProtoLua(
  protosName: string,
  fpExpr: string,
  wireSalt = 0
): string {
  const saltLit = (wireSalt >>> 0) !== 0 ? `,${wireSalt >>> 0}` : "";
  return (
    `do local _fp=${fpExpr};local _fwd={};for _i=0,255 do _fwd[_i+1]=_i end;` +
    `local _wRNG=bit32.bxor(_fp,0x9E3779B9${saltLit});` +
    `for _i=255,1,-1 do _wRNG=bit32.band(${emitLuaImulU32("_wRNG", "1664525")}+1013904223,0xFFFFFFFF);` +
    `local _j=_wRNG%(_i+1);local _t=_fwd[_i+1];_fwd[_i+1]=_fwd[_j+1];_fwd[_j+1]=_t;end;` +
    `local _inv={};for _i=0,255 do _inv[_fwd[_i+1]+1]=_i end;` +
    `local function _uo(_p) if not _p then return end local _O=_p[2];` +
    `for _i=1,#_O do _O[_i]=_inv[bit32.band(_O[_i],0xFF)+1] end;` +
    `local _P=_p[6];if _P then for _j=1,#_P do _uo(_P[_j]) end end end;` +
    `for _j=1,#${protosName} do _uo(${protosName}[_j]) end;` +
    `_fwd=nil;_inv=nil;_wRNG=nil;end`
  );
}

export function weaveSoaRoundtrip(
  soa: { O: number[]; A: number[]; B: number[]; C: number[] },
  key: WeaveKey
): boolean {
  const snap = {
    O: [...soa.O],
    A: [...soa.A],
    B: [...soa.B],
    C: [...soa.C],
  };
  encodeWeaveSoa(soa, key);
  decodeWeaveSoa(soa, key);
  for (let i = 0; i < snap.O.length; i++) {
    if ((soa.O[i]! & 0xff) !== (snap.O[i]! & 0xff)) return false;
    if ((soa.A[i]! | 0) !== (snap.A[i]! | 0)) return false;
    if ((soa.B[i]! | 0) !== (snap.B[i]! | 0)) return false;
    if ((soa.C[i]! | 0) !== (snap.C[i]! | 0)) return false;
  }
  return true;
}

export function weaveEncryptBytes(data: number[], key: WeaveKey, idxBase = 0x4000): number[] {
  const out: number[] = [];
  let prev = key.salt & 0xff;
  for (let i = 0; i < data.length; i++) {
    const { kx, ky } = weaveKeystream(idxBase + i + 1, key);
    let b = (data[i]! + (kx & 0xff)) & 0xff;
    b = (b ^ (ky & 0xff) ^ prev) & 0xff;
    out.push(b);
    prev = b;
  }
  return out;
}

export function weaveDecryptBytes(enc: number[], key: WeaveKey, idxBase = 0x4000): number[] {
  const out: number[] = [];
  let prev = key.salt & 0xff;
  for (let i = 0; i < enc.length; i++) {
    const { kx, ky } = weaveKeystream(idxBase + i + 1, key);
    const e = enc[i]! & 0xff;
    let b = (e ^ (ky & 0xff) ^ prev) & 0xff;
    b = (b - (kx & 0xff)) & 0xff;
    out.push(b);
    prev = e;
  }
  return out;
}

export function weaveByteChecksum(data: number[]): number {
  let h = 0xa5f15eed >>> 0;
  for (let i = 0; i < data.length; i++) {
    const b = data[i]! & 0xff;
    h = (h + b + ((h << 5) | (h >>> 27))) >>> 0;
    h = Math.imul(h ^ (h >>> 11), 0x01000193) >>> 0;
  }
  h = (h ^ (h >>> 16)) >>> 0;
  if (h === 0) h = 1;
  return h >>> 0;
}
