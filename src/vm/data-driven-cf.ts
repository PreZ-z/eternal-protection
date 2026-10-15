/**
 * Data-driven control flow (Hostile)
 *
 * JMP / FOR* targets stored as B xor fold(vip, A, K-fingerprint).
 * A static CFG walk that treats B as an offset is wrong; recovering
 * the successor requires the same data fold the handler uses.
 * Applied on the plaintext B column BEFORE execution-chain.
 */

import { emitLuaImulU32 } from "./lua-imul.js";
import { emitMixLit } from "./eternal-cipher.js";

export type DataCfProfile = {
  kFp: number;
  oddMul: number;
  extraXor: number;
  extraAdd: number;
};

export function createDataCfProfile(kFingerprint: number, rng: () => number): DataCfProfile {
  return {
    kFp: kFingerprint >>> 0,
    oddMul: (1 + Math.floor(rng() * 0xfffe)) | 1,
    extraXor: Math.floor(rng() * 0xffff) | 1,
    extraAdd: (1 + Math.floor(rng() * 0xff)) | 1,
  };
}

export function dataCfMask(p: DataCfProfile, vip: number, a: number): number {
  let x = (p.kFp ^ Math.imul(vip, p.oddMul) ^ p.extraXor) >>> 0;
  x = (x + (a | 0) + (p.extraAdd | 0)) >>> 0;
  return (x ^ (x >>> 16)) & 0xffff;
}

/**
 * XOR semantic-B of JMP-like rows. `argPerm[sem]` is 1-based column order
 * for (A,B,C); semantic B lives at p[1], semantic A at p[0].
 */
export function applyDataDrivenCf(
  soa: { O: number[]; A: number[]; B: number[]; C: number[] },
  decode: (wire: number) => number,
  jmpSems: Set<number>,
  p: DataCfProfile,
  argPerm?: number[][]
): void {
  const cols = [soa.A, soa.B, soa.C];
  for (let i = 0; i < soa.O.length; i++) {
    const sem = decode(soa.O[i]! & 0xff);
    if (!jmpSems.has(sem)) continue;
    const perm = argPerm?.[sem] ?? [1, 2, 3];
    const aCol = (perm[0]! - 1) as 0 | 1 | 2;
    const bCol = (perm[1]! - 1) as 0 | 1 | 2;
    const vip = i + 1;
    const mask = dataCfMask(p, vip, cols[aCol]![i]! | 0);
    cols[bCol]![i] = (cols[bCol]![i]! | 0) ^ mask;
  }
}

/** Handler-side: semantic B already loaded as `b`. Undo the mask using vip + a. */
export function emitDataCfUnmaskLua(
  bName: string,
  vip: string,
  aName: string,
  p: DataCfProfile
): string {
  return (
    `do local _x=bit32.bxor(${emitMixLit(p.kFp >>> 0)},${emitLuaImulU32(vip, String(p.oddMul >>> 0))},${emitMixLit(p.extraXor >>> 0)});` +
    `_x=bit32.band(_x+(${aName})+${emitMixLit(p.extraAdd >>> 0)},0xFFFFFFFF);` +
    `_x=bit32.band(bit32.bxor(_x,bit32.rshift(_x,16)),0xFFFF);` +
    `${bName}=bit32.bxor(${bName},_x);` +
    `if ${bName}>=0x80000000 then ${bName}=${bName}-0x100000000 end;end;`
  );
}
