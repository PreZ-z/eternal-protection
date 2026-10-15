/**
 * Eternal Shard (ES) — Phase 17 nested-proto SoA mixer (mill style 3)
 *
 * Domain: payload. Mixer algebra lives in eternal-mill.ts. Shatter-fold
 * column mixing stays here.
 */

import { emitMillCall, millKeystream, type MillStyle, type MillKey } from "./eternal-mill.js";

export type ShardRng = () => number;

export interface ShardKey {
  s0: number;
  s1: number;
  s2: number;
  oddMul: number;
  rX: number;
  rY: number;
  salt: number;
  rounds: number;
  style?: MillStyle;
}

export function shardToMill(key: ShardKey): MillKey {
  return {
    style: key.style ?? 3,
    k0: key.s0,
    k1: key.s1,
    k2: key.s2,
    k3: key.rY,
    oddMul: key.oddMul,
    salt: key.salt,
    rA: key.rX,
    rB: key.rY,
    rounds: key.rounds,
  };
}

export function millToShard(m: MillKey): ShardKey {
  return {
    s0: m.k0,
    s1: m.k1,
    s2: m.k2,
    oddMul: m.oddMul,
    rX: m.rA,
    rY: m.rB,
    salt: m.salt,
    rounds: m.rounds,
    style: m.style,
  };
}

function oddU32(rng: ShardRng): number {
  return (1 + Math.floor(rng() * 0x7ffffffe) * 2) >>> 0;
}

export function createShardKey(rng: ShardRng, style: MillStyle = 3): ShardKey {
  const rX = 1 + Math.floor(rng() * 31);
  let rY = 1 + Math.floor(rng() * 31);
  if (rY === rX) rY = (rY % 31) + 1;
  return {
    s0: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    s1: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    s2: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    oddMul: oddU32(rng),
    rX,
    rY,
    salt: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    rounds: 2 + Math.floor(rng() * 3),
    style,
  };
}

export function shardKeystream(idx: number, key: ShardKey): { sx: number; sy: number } {
  const { kx, ky } = millKeystream(idx, shardToMill(key));
  return { sx: kx, sy: ky };
}

export function encodeShardSoa(
  soa: { O: number[]; A: number[]; B: number[]; C: number[] },
  key: ShardKey
): void {
  const n = soa.O.length;
  let prev = key.salt & 0xff;
  for (let i = 0; i < n; i++) {
    const { sx, sy } = shardKeystream(i + 1, key);
    let o = soa.O[i]! & 0xff;
    let a = soa.A[i]! | 0;
    let b = soa.B[i]! | 0;
    let c = soa.C[i]! | 0;
    o = (o + (sx & 0xff) + prev) & 0xff;
    o = (o ^ (a & 0xff)) & 0xff;
    a = (a + sx) | 0;
    a = (a ^ o) | 0;
    b = (b ^ sy) | 0;
    b = (b + a) | 0;
    c = (c + sy + prev) | 0;
    c = (c ^ (b & 0xffff)) | 0;
    c = (c + ((sx >>> 16) & 0xffff)) | 0;
    soa.O[i] = o;
    soa.A[i] = a;
    soa.B[i] = b;
    soa.C[i] = c;
    prev = o;
  }
}

export function decodeShardSoa(
  soa: { O: number[]; A: number[]; B: number[]; C: number[] },
  key: ShardKey
): void {
  const n = soa.O.length;
  let prev = key.salt & 0xff;
  for (let i = 0; i < n; i++) {
    const { sx, sy } = shardKeystream(i + 1, key);
    const o2 = soa.O[i]! & 0xff;
    let a2 = soa.A[i]! | 0;
    let b2 = soa.B[i]! | 0;
    let c2 = soa.C[i]! | 0;
    c2 = (c2 - ((sx >>> 16) & 0xffff)) | 0;
    c2 = (c2 ^ (b2 & 0xffff)) | 0;
    c2 = (c2 - sy - prev) | 0;
    b2 = (b2 - a2) | 0;
    b2 = (b2 ^ sy) | 0;
    a2 = (a2 ^ o2) | 0;
    a2 = (a2 - sx) | 0;
    let o = (o2 ^ (a2 & 0xff)) & 0xff;
    o = (o - (sx & 0xff) - prev) & 0xff;
    soa.O[i] = o & 0xff;
    soa.A[i] = a2;
    soa.B[i] = b2;
    soa.C[i] = c2;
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

export function emitShardSoaProtoDecryptLua(protosName: string, key: ShardKey): string {
  const prevInit = String(key.salt & 0xff);
  return (
    `do ${emitI32Helper()};` +
    `local function _des(_p) if not _p then return end ` +
    `local _O,_A,_B,_C=_p[2],_p[3],_p[4],_p[5];` +
    `local _prev=${prevInit};local _i=1;while _i<=#_O do ` +
    `local _sx,_sy=${emitMillCall("_i", shardToMill(key))};` +
    `local _o2=bit32.band(_O[_i],0xFF);local _a2=_i32(_A[_i]);local _b2=_i32(_B[_i]);local _c2=_i32(_C[_i]);` +
    `_c2=_i32(_c2-bit32.band(bit32.rshift(_sx,16),0xFFFF));` +
    `_c2=_i32(bit32.bxor(_c2,bit32.band(_b2,0xFFFF)));` +
    `_c2=_i32(_c2-_sy-_prev);` +
    `_b2=_i32(_b2-_a2);` +
    `_b2=_i32(bit32.bxor(_b2,_sy));` +
    `_a2=_i32(bit32.bxor(_a2,_o2));` +
    `_a2=_i32(_a2-_sx);` +
    `local _o=bit32.band(bit32.bxor(_o2,bit32.band(_a2,0xFF)),0xFF);` +
    `_o=bit32.band(_o-bit32.band(_sx,0xFF)-_prev+512,0xFF);` +
    `_O[_i]=_o;_A[_i]=_a2;_B[_i]=_b2;_C[_i]=_c2;` +
    `_prev=_o2;_i=_i+1;end;` +
    `local _P=_p[6];if _P then for _j=1,#_P do _des(_P[_j]) end end end;` +
    `for _j=1,#${protosName} do _des(${protosName}[_j]) end end`
  );
}

export function shardRoundtripSoa(
  soa: { O: number[]; A: number[]; B: number[]; C: number[] },
  key: ShardKey
): boolean {
  const snap = {
    O: [...soa.O],
    A: [...soa.A],
    B: [...soa.B],
    C: [...soa.C],
  };
  encodeShardSoa(soa, key);
  decodeShardSoa(soa, key);
  for (let i = 0; i < snap.O.length; i++) {
    if ((soa.O[i]! & 0xff) !== (snap.O[i]! & 0xff)) return false;
    if ((soa.A[i]! | 0) !== (snap.A[i]! | 0)) return false;
    if ((soa.B[i]! | 0) !== (snap.B[i]! | 0)) return false;
    if ((soa.C[i]! | 0) !== (snap.C[i]! | 0)) return false;
  }
  return true;
}
