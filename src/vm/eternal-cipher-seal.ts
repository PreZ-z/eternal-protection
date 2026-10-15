/**
 * Cipher seal — Luraph v15 LPH_PRECHECK analogue, 0.43 expanded.
 *
 * Integrity is not a peelable `valid=true` init block (Prometheus). It is not
 * a separate AT program (IronBrew has none). The mill's return value (idx
 * 1+2+3, 7 ARX rounds) plus millEncryptU32 of a depth canary (idx 4) plus
 * a fold of live C15 tables plus mixer identity lits (Velum/Twelve/Iridium/
 * ASASA/live-at) are mixed into iat, which already keys Weave/Tide salts,
 * live-at opcode masks, and K2. Patch mill / C15 / velum / twelve → iat
 * diverges → decrypt is garbage. That is the protection that protects every
 * other protection.
 *
 * Luraph v15 remaining break: XOR-stream in readu8 (inverse of XOR is XOR)
 * and setmetatable wrap of the handler table. This mill APPLY is ARX
 * (rotl+xor, not p+kx+ky); dual-bank no longer stores live functions in a
 * table. The seal is not optional. The encrypt canary binds the APPLY
 * algebra, not just the keystream function.
 *
 * ZERO error(), ZERO while-true, ZERO sethook, ZERO debug.getinfo.
 */

import {
  millKeystream,
  millEncryptU32,
  emitMillCall,
  type MillKey,
  type MillStyle,
} from "./eternal-mill.js";
import type { Ciphers15Profile } from "./eternal-ciphers15.js";
import { velumMix, type VelumProfile } from "./eternal-velum.js";
import { twelveMix, type TwelveProfile } from "./eternal-twelve.js";
import type { IridiumProfile } from "./eternal-iridium.js";
import type { AsasaProfile } from "./whitebox-asasa.js";
import type { LiveAtProfile } from "./eternal-live-at.js";
import { SEAL_MILL_ROUNDS, SEAL_MILL_IDX, SEAL_CANARY_IDX, depthWord } from "./eternal-depth.js";

export type CipherSealMixers = {
  velum: VelumProfile;
  twelve: TwelveProfile;
  iridium: IridiumProfile;
  asasa: AsasaProfile;
  liveAt: LiveAtProfile;
};

/** Per-style mill key used only as a PRECHECK input — not a KSA domain key. */
export function sealMillKey(style: MillStyle): MillKey {
  const s = (style + 1) >>> 0;
  const rA = 1 + ((s * 7) % 31);
  let rB = 1 + ((s * 13) % 31);
  if (rB === rA) rB = (rB % 31) + 1;
  return {
    style,
    k0: (0x9e3779b9 ^ Math.imul(s, 0x01000193) ^ depthWord(20)) >>> 0,
    k1: (0x85ebca6b ^ Math.imul(s, 0x01000193) ^ depthWord(21)) >>> 0,
    k2: (0xc2b2ae35 ^ Math.imul(s, 0x27d4eb2f) ^ depthWord(22)) >>> 0,
    k3: (0x165667b1 + Math.imul(s, 0x9e3779b9) + depthWord(23)) >>> 0,
    oddMul: (0x165667b1 ^ (depthWord(6) & 0xfffffffe)) | 1,
    salt: (0x9e3779b9 ^ (s << 16) ^ depthWord(24)) >>> 0,
    rA,
    rB,
    rounds: SEAL_MILL_ROUNDS,
  };
}

/** Fold of live C15 tape / S-box / P-array cells (JS = Lua 1-based). */
export function foldC15Identity(pr: Ciphers15Profile): number {
  let h = 0;
  h = (h + (pr.tape[0]![0]! >>> 0)) >>> 0; // T0[1]
  h = (h ^ (pr.tape[7]![0]! >>> 0)) >>> 0; // T7[1]
  h = (h + (pr.tape[14]![0]! >>> 0)) >>> 0; // T14[1]
  h = (h ^ (pr.tape[0]![1]! >>> 0)) >>> 0; // T0[2]
  h = (h + (pr.nibbleS[0]![0]![0]! >>> 0)) >>> 0; // N0[1][1]
  h = (h ^ (pr.s256[0]![0]! >>> 0)) >>> 0; // S0[1]
  h = (h + (pr.blowP[0]! >>> 0)) >>> 0; // P[1]
  h = (h ^ (pr.tape[3]![0]! >>> 0)) >>> 0; // T3[1]
  h = (h + (pr.tape[11]![0]! >>> 0)) >>> 0; // T11[1]
  h = (h ^ (pr.tape[5]![2]! >>> 0)) >>> 0; // T5[3]
  h = (h + (pr.nibbleS[1]![0]![0]! >>> 0)) >>> 0; // N1[1][1]
  h = (h ^ (pr.s256[1]![0]! >>> 0)) >>> 0; // S1[1]
  h = (h + (pr.blowP[1]! >>> 0)) >>> 0; // P[2]
  h = (h ^ (pr.tape[2]![3]! >>> 0)) >>> 0; // T2[4]
  h = (h + (pr.s256[2]![5]! >>> 0)) >>> 0; // S2[6]
  h = (h ^ (pr.nibbleS[2]![0]![1]! >>> 0)) >>> 0; // N2[1][2]
  h = (h + (pr.tape[9]![4]! >>> 0)) >>> 0; // T9[5]
  return h >>> 0;
}

function foldMixerLits(mix: CipherSealMixers): number {
  let h = 0;
  h = (h + (mix.velum.n >>> 0) + (mix.velum.p >>> 0)) >>> 0;
  h = (h ^ (mix.twelve.p >>> 0) ^ (mix.twelve.redeiN >>> 0)) >>> 0;
  h = (h + (mix.iridium.mqC[0]! >>> 0)) >>> 0;
  h = (h ^ (mix.asasa.iv >>> 0)) >>> 0;
  h = (h + (mix.asasa.kSel >>> 0)) >>> 0;
  h = (h ^ (mix.liveAt.k >>> 0)) >>> 0;
  h = (h + velumMix(depthWord(10), mix.liveAt.k, mix.velum)) >>> 0;
  h = (h + twelveMix(depthWord(11), mix.velum.n, mix.twelve)) >>> 0;
  h = (h ^ depthWord(25)) >>> 0;
  return h >>> 0;
}

function foldMillIdx(key: MillKey): number {
  let h = 0;
  for (let i = 1; i <= SEAL_MILL_IDX; i++) {
    const { kx, ky } = millKeystream(i, key);
    h = (h + (kx >>> 0) + (ky >>> 0)) >>> 0;
  }
  return h >>> 0;
}

/** Compile-time PRECHECK return: mill(1+2+3) + millEncrypt canary + C15 + mixers. Never 0. */
export function compileCipherSeal(
  style: MillStyle,
  c15: Ciphers15Profile,
  mix: CipherSealMixers
): number {
  const key = sealMillKey(style);
  let h = foldC15Identity(c15);
  h = (h + foldMillIdx(key)) >>> 0;
  h = (h + millEncryptU32(depthWord(31), key, SEAL_CANARY_IDX)) >>> 0;
  h = (h + foldMixerLits(mix)) >>> 0;
  if (h === 0) h = 1;
  return h >>> 0;
}

/**
 * Runtime recompute from live mill fn + C15 tables + live Velum/Twelve,
 * ADD into iat. Looks like mill housekeeping, not an AT checklist.
 */
export function emitCipherSealLua(o: {
  millFn: string;
  c15n: string;
  millStyle: MillStyle;
  iatName: string;
  velumFn: string;
  twelveFn: string;
  mix: CipherSealMixers;
}): string {
  const key = sealMillKey(o.millStyle);
  const fn = o.c15n;
  const millCalls: string[] = [];
  for (let i = 1; i <= SEAL_MILL_IDX; i++) {
    millCalls.push(`do local _kx,_ky=${emitMillCall(String(i), key, undefined, o.millFn)};_h=(_h+_kx+_ky)%4294967296;end`);
  }
  const lits = o.mix;
  return (
    `do local _h=0;` +
    `_h=(_h+(${fn}T0[1] or 0))%4294967296;` +
    `_h=bit32.bxor(_h,(${fn}T7[1] or 0));` +
    `_h=(_h+(${fn}T14[1] or 0))%4294967296;` +
    `_h=bit32.bxor(_h,(${fn}T0[2] or 0));` +
    `_h=(_h+((${fn}N0[1] and ${fn}N0[1][1]) or 0))%4294967296;` +
    `_h=bit32.bxor(_h,(${fn}S0[1] or 0));` +
    `_h=(_h+(${fn}P[1] or 0))%4294967296;` +
    `_h=bit32.bxor(_h,(${fn}T3[1] or 0));` +
    `_h=(_h+(${fn}T11[1] or 0))%4294967296;` +
    `_h=bit32.bxor(_h,(${fn}T5[3] or 0));` +
    `_h=(_h+((${fn}N1[1] and ${fn}N1[1][1]) or 0))%4294967296;` +
    `_h=bit32.bxor(_h,(${fn}S1[1] or 0));` +
    `_h=(_h+(${fn}P[2] or 0))%4294967296;` +
    `_h=bit32.bxor(_h,(${fn}T2[4] or 0));` +
    `_h=(_h+(${fn}S2[6] or 0))%4294967296;` +
    `_h=bit32.bxor(_h,((${fn}N2[1] and ${fn}N2[1][2]) or 0));` +
    `_h=(_h+(${fn}T9[5] or 0))%4294967296;` +
    millCalls.join("") +
    `do local _kx,_ky=${emitMillCall(String(SEAL_CANARY_IDX), key, undefined, o.millFn)};` +
    `local _r=bit32.band(_kx,31);if _r==0 then _r=1 end;` +
    `local _t=bit32.band(${depthWord(31)}+_kx,0xFFFFFFFF);` +
    `do local _s=bit32.band(32-_r,31);_t=bit32.band(bit32.bor(bit32.lshift(_t,_r),bit32.rshift(_t,_s)),0xFFFFFFFF) end;` +
    `_h=(_h+bit32.bxor(_t,_ky))%4294967296;end;` +
    `_h=(_h+${lits.velum.n >>> 0}+${lits.velum.p >>> 0})%4294967296;` +
    `_h=bit32.bxor(_h,${lits.twelve.p >>> 0},${lits.twelve.redeiN >>> 0});` +
    `_h=(_h+${lits.iridium.mqC[0]! >>> 0})%4294967296;` +
    `_h=bit32.bxor(_h,${lits.asasa.iv >>> 0});` +
    `_h=(_h+${lits.asasa.kSel >>> 0})%4294967296;` +
    `_h=bit32.bxor(_h,${lits.liveAt.k >>> 0});` +
    `_h=(_h+${o.velumFn}(${depthWord(10)},${lits.liveAt.k >>> 0}))%4294967296;` +
    `_h=(_h+${o.twelveFn}(${depthWord(11)},${lits.velum.n >>> 0}))%4294967296;` +
    `_h=bit32.bxor(_h,${depthWord(25)});` +
    `if _h==0 then _h=1 end;` +
    `${o.iatName}=(${o.iatName}+_h)%4294967296;end;`
  );
}
