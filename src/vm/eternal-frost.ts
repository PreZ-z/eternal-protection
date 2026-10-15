/**
 * Eternal Frost (EF) — Phase 19 UV descriptor mixer (mill domain "uv")
 *
 * Mixer algebra lives in eternal-mill.ts. UV pair wrapping stays here.
 */

import { millKeystream, emitMillCall, type MillStyle, type MillKey } from "./eternal-mill.js";

export type FrostRng = () => number;

export interface FrostKey {
  f0: number;
  f1: number;
  f2: number;
  oddMul: number;
  rLo: number;
  rHi: number;
  salt: number;
  rounds: number;
  style?: MillStyle;
}

function u32(x: number): number {
  return x >>> 0;
}

function oddU32(rng: FrostRng): number {
  return (1 + Math.floor(rng() * 0x7ffffffe) * 2) >>> 0;
}

export function frostToMill(key: FrostKey): MillKey {
  return {
    style: key.style ?? 0,
    k0: key.f0,
    k1: key.f1,
    k2: key.f2,
    k3: key.rHi,
    oddMul: key.oddMul,
    salt: key.salt,
    rA: (key.rLo & 31) || 1,
    rB: (key.rHi & 31) || 1,
    rounds: key.rounds,
  };
}

export function millToFrost(m: MillKey): FrostKey {
  return {
    f0: m.k0,
    f1: m.k1,
    f2: m.k2,
    oddMul: m.oddMul,
    rLo: (m.rA & 7) || 1,
    rHi: (m.rB & 7) || 1,
    salt: m.salt,
    rounds: m.rounds,
    style: m.style,
  };
}

export function createFrostKey(rng: FrostRng, style: MillStyle = 0): FrostKey {
  const rLo = 1 + Math.floor(rng() * 7);
  let rHi = 1 + Math.floor(rng() * 7);
  if (rHi === rLo) rHi = (rHi % 7) + 1;
  return {
    f0: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    f1: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    f2: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    oddMul: oddU32(rng),
    rLo,
    rHi,
    salt: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    rounds: 2 + Math.floor(rng() * 3),
    style,
  };
}

export function frostTopBase(protoIdx1: number): number {
  return (0xa1 + protoIdx1 * 7) >>> 0;
}

export function frostNestedBase(parentBase: number, childIdx1: number): number {
  return (parentBase + 17 + childIdx1 * 3) >>> 0;
}

export function frostUvLane(base: number, uvIdx1: number): number {
  return (base + uvIdx1) >>> 0;
}

export function frostKeystream(
  idx: number,
  key: FrostKey
): { gx: number; gy: number } {
  const { kx, ky } = millKeystream(idx, frostToMill(key));
  return { gx: kx, gy: ky };
}

export function frostEncryptUv(
  isLocal: number,
  index: number,
  key: FrostKey,
  lane: number
): [number, number] {
  const { gx, gy } = frostKeystream(lane, key);
  const p0 = (isLocal | 0) & 0xff;
  const p1 = (index | 0) >>> 0;
  let e0 = u32(p0 + (gx & 0xff) + (gy & 0xff));
  e0 = u32(e0 ^ gx ^ Math.imul(lane, key.f0));
  let e1 = u32(p1 + gy);
  e1 = u32(e1 ^ e0 ^ key.salt ^ ((gx >>> 8) & 0xffff));
  e0 = u32(e0 + (e1 & 0xff) + key.oddMul);
  return [e0, e1];
}

export function frostDecryptUv(
  e0: number,
  e1: number,
  key: FrostKey,
  lane: number
): [number, number] {
  const { gx, gy } = frostKeystream(lane, key);
  let c0 = e0 >>> 0;
  const c1 = e1 >>> 0;
  c0 = u32(c0 - (c1 & 0xff) - key.oddMul);
  const p1 = u32(c1 ^ c0 ^ key.salt ^ ((gx >>> 8) & 0xffff));
  const p1plain = u32(p1 - gy);
  let p0 = u32(c0 ^ gx ^ Math.imul(lane, key.f0));
  p0 = u32(p0 - (gx & 0xff) - (gy & 0xff));
  return [p0 & 0xff, p1plain >>> 0];
}

export function emitFrostUvProtoDecryptLua(protosName: string, key: FrostKey): string {
  const mill = frostToMill(key);
  return (
    `do ` +
    `local function _dfu(_p,_base) if not _p then return end ` +
    `local _U=_p[7];` +
    `if type(_U)=="table" then for _i=1,#_U do local _ud=_U[_i];` +
    `if type(_ud)=="table" and #_ud>=2 then ` +
    `local _lane=_base+_i;local _gx,_gy=${emitMillCall("_lane", mill)};` +
    `local _c0=_ud[1];local _c1=_ud[2];` +
    `_c0=bit32.band(_c0-bit32.band(_c1,0xFF)-${key.oddMul >>> 0},0xFFFFFFFF);` +
    `local _p1=bit32.bxor(_c1,_c0,${key.salt >>> 0},bit32.band(bit32.rshift(_gx,8),0xFFFF));` +
    `local _idx=bit32.band(_p1-_gy,0xFFFFFFFF);` +
    `local _p0=bit32.bxor(_c0,_gx,bit32.band(_lane*${key.f0 >>> 0},0xFFFFFFFF));` +
    `_p0=bit32.band(_p0-bit32.band(_gx,0xFF)-bit32.band(_gy,0xFF),0xFFFFFFFF);` +
    `_ud[1]=bit32.band(_p0,0xFF);_ud[2]=_idx;end;end;end;` +
    `local _P=_p[6];if _P then for _j=1,#_P do _dfu(_P[_j],_base+17+_j*3) end end end;` +
    `for _j=1,#${protosName} do _dfu(${protosName}[_j],${0xa1}+_j*7) end end`
  );
}

export function frostRoundtripUv(
  isLocal: number,
  index: number,
  key: FrostKey,
  lane: number
): boolean {
  const [e0, e1] = frostEncryptUv(isLocal, index, key, lane);
  const [d0, d1] = frostDecryptUv(e0, e1, key, lane);
  return (d0 & 0xff) === (isLocal & 0xff) && (d1 >>> 0) === (index >>> 0);
}
