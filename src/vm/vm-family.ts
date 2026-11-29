/**
 * Phase 77 — real ONYX VM (not modular-add)
 *
 * OPAL  = Lite/Standard register VM.
 * ONYX  = Hostile 7-round nibble Feistel on the opcode byte, keyed by
 *         vip / salt / iat / ETERNAL_DEPTH, driven by a micro-VM at peel time.
 * Inverse of XOR/add is the wrong algebra. Skip-AT (wrong bind) garbles
 * every handler index.
 */

import { ONYX_ROUNDS, ETERNAL_DEPTH, depthWord } from "./eternal-depth.js";

export type VmFamily = "opal" | "onyx";

export type OnyxProfile = {
  mul: number;
  salt: number;
  s: number[];
};

export type OnyxRng = () => number;

function oddByte(rng: OnyxRng): number {
  let x = 1 + (Math.floor(rng() * 127) | 0) * 2;
  if (x === 1) x = 3;
  return x & 0xff;
}

function nibbleS(rng: OnyxRng): number[] {
  const s = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
  for (let i = 15; i >= 1; i--) {
    const j = Math.floor(rng() * (i + 1));
    const t = s[i]!;
    s[i] = s[j]!;
    s[j] = t;
  }
  if (s.every((v, i) => v === i)) {
    const t = s[0]!;
    s[0] = s[15]!;
    s[15] = t;
  }
  return s;
}

export function pickVmFamily(tier: "lite" | "standard" | "hostile"): VmFamily {
  return tier === "hostile" ? "onyx" : "opal";
}

export function createOnyxProfile(rng: OnyxRng): OnyxProfile {
  return {
    mul: oddByte(rng),
    salt: ((1 + Math.floor(rng() * 254)) ^ (depthWord(12) & 255)) || 1,
    s: nibbleS(rng),
  };
}

function onyxF(r: number, vip: number, round: number, p: OnyxProfile, bind: number): number {
  const idx = (r + p.mul * (vip & 255) + p.salt + round * 3 + (bind & 255) + ETERNAL_DEPTH) & 15;
  return p.s[idx]!;
}

export function onyxEncodeByte(op: number, vip: number, p: OnyxProfile, bind: number): number {
  let L = (op >> 4) & 15;
  let R = op & 15;
  for (let round = 0; round < ONYX_ROUNDS; round++) {
    const nL = R;
    const nR = (L + onyxF(R, vip, round, p, bind)) & 15;
    L = nL;
    R = nR;
  }
  return ((L << 4) | R) & 255;
}

export function peelOnyxByte(enc: number, vip: number, p: OnyxProfile, bindByte: number): number {
  let L = (enc >> 4) & 15;
  let R = enc & 15;
  const bind = bindByte & 255;
  for (let round = ONYX_ROUNDS - 1; round >= 0; round--) {
    const nR = L;
    const nL = (R - onyxF(L, vip, round, p, bind) + 16) & 15;
    L = nL;
    R = nR;
  }
  return ((L << 4) | R) & 255;
}

/** @deprecated q() was the old add-mask; kept as a mix byte for tests. */
export function onyxQ(vip: number, p: OnyxProfile, bindByte: number): number {
  return (vip * p.mul + p.salt + (bindByte & 0xff) + ETERNAL_DEPTH) & 255;
}

export function applyOnyxMask(O: number[], p: OnyxProfile, bindByte: number): void {
  for (let i = 0; i < O.length; i++) {
    O[i] = onyxEncodeByte(O[i]! & 0xff, i + 1, p, bindByte);
  }
}

/** 16-entry S-box + peel micro-VM helpers. Emit once in run(). */
export function emitOnyxPrelude(p: OnyxProfile, sName = "_OS"): string {
  return `local ${sName}={${p.s.map((v) => String(v & 15)).join(",")}};`;
}

/**
 * ONYX micro-VM: split → F(round=6..0) → pack. Not `(op - q) % 256`.
 */
export function emitOnyxPeelLua(
  opVar: string,
  vipVar: string,
  p: OnyxProfile,
  bindExpr: string,
  sName = "_OS"
): string {
  const mul = p.mul | 0;
  const salt = p.salt | 0;
  return (
    `do local _st=0;` +
    `local _L=bit32.band(bit32.rshift(${opVar},4),15);` +
    `local _R=bit32.band(${opVar},15);` +
    `local _bd=bit32.band((${bindExpr})%256,255);` +
    `while _st<${ONYX_ROUNDS} do ` +
    `local _rnd=${ONYX_ROUNDS - 1}-_st;` +
    `local _ix=bit32.band(_L+(${vipVar})*${mul}+${salt}+_rnd*3+_bd+${ETERNAL_DEPTH},15);` +
    `local _F=${sName}[_ix+1];` +
    `local _nR=_L;` +
    `local _nL=(_R-_F+16)%16;` +
    `_L=_nL;_R=_nR;_st=_st+1;` +
    `end;` +
    `${opVar}=bit32.band(bit32.lshift(_L,4)+_R,255) end;`
  );
}
