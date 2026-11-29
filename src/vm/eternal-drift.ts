/**
 * Eternal Drift (ED) — Phase 30 SoA salt hide (mill domain "salt")
 */

import {
  millEncryptU32,
  millDecryptU32,
  millKeystream,
  emitMillOpenU32Lua,
  type MillStyle,
  type MillKey,
} from "./eternal-mill.js";

export type DriftRng = () => number;

export interface DriftKey {
  d0: number;
  d1: number;
  oddMul: number;
  rPlate: number;
  rRidge: number;
  salt: number;
  rounds: number;
  style?: MillStyle;
}

function oddU32(rng: DriftRng): number {
  return (1 + Math.floor(rng() * 0x7ffffffe) * 2) >>> 0;
}

export function driftToMill(key: DriftKey): MillKey {
  return {
    style: key.style ?? 0,
    k0: key.d0,
    k1: key.d1,
    k2: key.rPlate,
    k3: key.rRidge,
    oddMul: key.oddMul,
    salt: key.salt,
    rA: key.rPlate,
    rB: (key.rRidge & 31) || 1,
    rounds: key.rounds,
  };
}

export function millToDrift(m: MillKey): DriftKey {
  return {
    d0: m.k0,
    d1: m.k1,
    oddMul: m.oddMul,
    rPlate: m.rA,
    rRidge: (m.rB & 15) || 1,
    salt: m.salt,
    rounds: m.rounds,
    style: m.style,
  };
}

export function createDriftKey(rng: DriftRng, style: MillStyle = 0): DriftKey {
  const rPlate = 1 + Math.floor(rng() * 31);
  let rRidge = 1 + Math.floor(rng() * 15);
  if (rRidge === (rPlate & 15)) rRidge = (rRidge % 15) + 1;
  return {
    d0: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    d1: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    oddMul: oddU32(rng),
    rPlate,
    rRidge,
    salt: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    rounds: 2 + Math.floor(rng() * 3),
    style,
  };
}

export function driftKeystream(idx: number, key: DriftKey, _round = 0): number {
  const { kx, ky } = millKeystream(idx, driftToMill(key));
  return (kx ^ ky) >>> 0;
}

export function driftEncryptU32(plain: number, key: DriftKey, idx: number): number {
  return millEncryptU32(plain, driftToMill(key), idx);
}

export function driftDecryptU32(cipher: number, key: DriftKey, idx: number): number {
  return millDecryptU32(cipher, driftToMill(key), idx);
}

export function driftRoundtripU32(plain: number, key: DriftKey, idx: number): boolean {
  return driftDecryptU32(driftEncryptU32(plain, key, idx), key, idx) === (plain >>> 0);
}

export interface DriftSoaSaltSeal {
  saltEnc: number;
  saltAEnc: number;
  saltBEnc: number;
  saltCEnc: number;
  key: DriftKey;
  laneSalt: number;
  laneA: number;
  laneB: number;
  laneC: number;
}

export function driftSealSoaSalts(
  salts: { salt: number; saltA: number; saltB: number; saltC: number },
  key: DriftKey
): DriftSoaSaltSeal {
  const laneSalt = 1;
  const laneA = 3;
  const laneB = 5;
  const laneC = 7;
  return {
    saltEnc: driftEncryptU32(salts.salt >>> 0, key, laneSalt),
    saltAEnc: driftEncryptU32(salts.saltA >>> 0, key, laneA),
    saltBEnc: driftEncryptU32(salts.saltB >>> 0, key, laneB),
    saltCEnc: driftEncryptU32(salts.saltC >>> 0, key, laneC),
    key,
    laneSalt,
    laneA,
    laneB,
    laneC,
  };
}

export function emitDriftOpenSoaSaltsLua(
  outs: { salt: string; saltA: string; saltB: string; saltC: string },
  seal: DriftSoaSaltSeal
): string {
  const mill = driftToMill(seal.key);
  return (
    `do local ${outs.salt},${outs.saltA},${outs.saltB},${outs.saltC};` +
    emitMillOpenU32Lua(seal.saltEnc, seal.laneSalt, outs.salt, mill) +
    emitMillOpenU32Lua(seal.saltAEnc, seal.laneA, outs.saltA, mill) +
    emitMillOpenU32Lua(seal.saltBEnc, seal.laneB, outs.saltB, mill) +
    emitMillOpenU32Lua(seal.saltCEnc, seal.laneC, outs.saltC, mill) +
    `${outs.salt}=${outs.salt};${outs.saltA}=${outs.saltA};${outs.saltB}=${outs.saltB};${outs.saltC}=${outs.saltC};end`
  );
}

export function emitDriftOpenThenStreamLua(
  outs: { salt: string; saltA: string; saltB: string; saltC: string },
  seal: DriftSoaSaltSeal,
  streamDecryptBody: string
): string {
  const mill = driftToMill(seal.key);
  return (
    `do local ${outs.salt},${outs.saltA},${outs.saltB},${outs.saltC};` +
    emitMillOpenU32Lua(seal.saltEnc, seal.laneSalt, outs.salt, mill) +
    emitMillOpenU32Lua(seal.saltAEnc, seal.laneA, outs.saltA, mill) +
    emitMillOpenU32Lua(seal.saltBEnc, seal.laneB, outs.saltB, mill) +
    emitMillOpenU32Lua(seal.saltCEnc, seal.laneC, outs.saltC, mill) +
    `${streamDecryptBody}` +
    `${outs.salt}=nil;${outs.saltA}=nil;${outs.saltB}=nil;${outs.saltC}=nil;end`
  );
}
