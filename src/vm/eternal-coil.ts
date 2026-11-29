/**
 * Eternal Coil (EC) — Phase 18 mac/CFK hide (mill domain "mac")
 *
 * Mixer algebra lives in eternal-mill.ts. This file keeps the five-word
 * mac-tag + CFK blob API.
 */

import {
  millEncryptU32,
  millDecryptU32,
  emitMillOpenU32Lua,
  type MillStyle,
  type MillKey,
} from "./eternal-mill.js";

export type CoilRng = () => number;

export interface CoilKey {
  c0: number;
  c1: number;
  c2: number;
  oddMul: number;
  rA: number;
  rB: number;
  salt: number;
  rounds: number;
  style?: MillStyle;
}

function oddU32(rng: CoilRng): number {
  return (1 + Math.floor(rng() * 0x7ffffffe) * 2) >>> 0;
}

export function coilToMill(key: CoilKey): MillKey {
  return {
    style: key.style ?? 4,
    k0: key.c0,
    k1: key.c1,
    k2: key.c2,
    k3: key.rB,
    oddMul: key.oddMul,
    salt: key.salt,
    rA: key.rA,
    rB: key.rB,
    rounds: key.rounds,
  };
}

export function millToCoil(m: MillKey): CoilKey {
  return {
    c0: m.k0,
    c1: m.k1,
    c2: m.k2,
    oddMul: m.oddMul,
    rA: m.rA,
    rB: m.rB,
    salt: m.salt,
    rounds: m.rounds,
    style: m.style,
  };
}

export function createCoilKey(rng: CoilRng, style: MillStyle = 4): CoilKey {
  const rA = 1 + Math.floor(rng() * 15);
  let rB = 1 + Math.floor(rng() * 15);
  if (rB === rA) rB = (rB % 15) + 1;
  return {
    c0: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    c1: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    c2: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    oddMul: oddU32(rng),
    rA,
    rB,
    salt: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    rounds: 2 + Math.floor(rng() * 3),
    style,
  };
}

export function coilEncryptU32(plain: number, key: CoilKey, idx: number): number {
  return millEncryptU32(plain, coilToMill(key), idx);
}

export function coilDecryptU32(cipher: number, key: CoilKey, idx: number): number {
  return millDecryptU32(cipher, coilToMill(key), idx);
}

export function coilEncryptBlob(words: number[], key: CoilKey): number[] {
  return words.map((w, i) => coilEncryptU32(w >>> 0, key, i + 1));
}

export function coilDecryptBlob(words: number[], key: CoilKey): number[] {
  return words.map((w, i) => coilDecryptU32(w >>> 0, key, i + 1));
}

export interface CoilMacTagBlob {
  expectEnc: number;
  seedEnc: number;
  oddMulEnc: number;
  saltEnc: number;
  cfKeyEnc: number;
  key: CoilKey;
  cfkKey?: MillKey;
}

export function coilHideMacAndCfk(
  mac: { expect: number; seed: number; oddMul: number; salt: number },
  cfKey: number,
  key: CoilKey,
  cfkKey?: MillKey
): CoilMacTagBlob {
  const [expectEnc, seedEnc, oddMulEnc, saltEnc] = coilEncryptBlob(
    [mac.expect >>> 0, mac.seed >>> 0, mac.oddMul >>> 0, mac.salt >>> 0],
    key
  );
  const cfEnc = millEncryptU32(cfKey >>> 0, cfkKey ?? coilToMill(key), 1);
  return {
    expectEnc: expectEnc!,
    seedEnc: seedEnc!,
    oddMulEnc: oddMulEnc!,
    saltEnc: saltEnc!,
    cfKeyEnc: cfEnc,
    key,
    cfkKey: cfkKey ?? coilToMill(key),
  };
}

export function emitCoilOpenCfkLua(
  cfKeyName: string,
  blob: CoilMacTagBlob,
  _sparkCfEnc?: number,
  _sparkOpenLua?: string
): string {
  const mill = blob.cfkKey ?? coilToMill(blob.key);
  return emitMillOpenU32Lua(blob.cfKeyEnc, 1, cfKeyName, mill);
}

export function emitCoilMacTagPreludeLua(
  blob: CoilMacTagBlob,
  rot: number,
  period: number,
  _sparkExpectOpenLua?: string,
  _ashSeedOpenLua?: string
): string {
  const mill = coilToMill(blob.key);
  return (
    `local _pmSeed,_pmEx,_pmMul,_pmSalt;` +
    `${emitMillOpenU32Lua(blob.seedEnc, 2, "_pmSeed", mill)}` +
    `${emitMillOpenU32Lua(blob.oddMulEnc, 3, "_pmMul", mill)}` +
    `${emitMillOpenU32Lua(blob.saltEnc, 4, "_pmSalt", mill)}` +
    `${emitMillOpenU32Lua(blob.expectEnc, 1, "_pmEx", mill)}` +
    `local _pm=_pmSeed;local _pc=0;` +
    `local _pmRot=${rot};local _pmPer=${period};`
  );
}

export function coilRoundtripU32(plain: number, key: CoilKey, idx: number): boolean {
  return coilDecryptU32(coilEncryptU32(plain, key, idx), key, idx) === (plain >>> 0);
}
