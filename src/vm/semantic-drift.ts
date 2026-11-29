/**
 * Semantic drift (Hostile)
 *
 * The same wire opcode runs a different *shape* of the same operation
 * depending on a micro-mode. Mode is (vip + A + last-numeric-fold) % 4.
 * LLMs that lock "opcode 5 = R[a]=R[b]+R[c]" silently mis-lift when
 * the live mode uses a cancelled polynomial or swapped operands.
 *
 * Drift never changes meaning — only the expression tree.
 */

import { emitHardMbaAdd, pickMbaFamily, randomMbaK, createMbaLut, type MbaFamily, type MbaLut } from "./hard-mba.js";

export type DriftRng = () => number;

export type DriftProfile = {
  family: MbaFamily;
  k: [number, number, number, number];
  modeSalt: number;
  lut: MbaLut;
};

export function createDriftProfile(rng: DriftRng): DriftProfile {
  return {
    family: pickMbaFamily(Math.floor(rng() * 0xffffffff)),
    k: randomMbaK(rng),
    modeSalt: 1 + Math.floor(rng() * 0xffff),
    lut: createMbaLut(rng),
  };
}

/** Lua expr: mode in 0..3 from vip, decoded A, running numeric fold `_drN`. */
export function emitDriftModeLua(vip: string, aExpr: string, salt: number): string {
  return `bit32.band(${vip}+(${aExpr})+(_drN or 0)+${salt},3)`;
}

export function emitDriftAddLua(
  dst: string,
  x: string,
  y: string,
  d: DriftProfile
): string {
  const m0 = emitHardMbaAdd(dst, x, y, 0, d.k);
  const m1 = emitHardMbaAdd(dst, y, x, 1, d.k); // swapped operands
  const m2 = emitHardMbaAdd(dst, x, y, 2, d.k);
  const m3 = emitHardMbaAdd(dst, x, y, 3, d.k);
  return (
    `do local _dm=_drM or 0;` +
    `if _dm==0 then ${m0} elseif _dm==1 then ${m1} elseif _dm==2 then ${m2} else ${m3} end;` +
    `if type(${dst})=="number" then _drN=bit32.band(${dst},0xFFFFFFFF) end;end`
  );
}

export function emitDriftModeUpdate(vip: string, aExpr: string, salt: number): string {
  return `_drM=${emitDriftModeLua(vip, aExpr, salt)};`;
}
