/**
 * Live decode-bound AT (Phase 53)
 *
 * Opcode bytes are xored with a mask of (vip, inner-AT acc, live identity).
 * The identity is re-evaluated every instruction — NOP the mix, or skip the
 * probe and substitute a constant, and dispatch sees the wrong wire.
 *
 * Applied to plaintext O AFTER VIP perm + data-cf (JMP collection must
 * see real opcodes), BEFORE product xor + execution-chain. Nested protos
 * share the profile (same iat acc, own vip). Phase 55 moved this bind
 * inside applyHostileSemanticStack so live-at cannot poison JT decode.
 *
 * Injecting the compile-time iat constant is not enough: the in-loop probe
 * must keep running. Complementary to Weave/Tide salt mix.
 */

import { emitLuaImulU32 } from "./lua-imul.js";
import { ETERNAL_DEPTH } from "./eternal-depth.js";

export type LiveAtRng = () => number;

export type LiveAtProfile = {
  k: number;
  rot: number;
  ident: number;
  identVal: number;
};

const IDENT_VAL = [3, 2, 4, 1, 5, 7, 6, 8] as const;

function u32(x: number): number {
  return x >>> 0;
}

function rotl(x: number, n: number): number {
  n &= 31;
  if (n === 0) return u32(x);
  return u32((x << n) | (x >>> (32 - n)));
}

export function createLiveAtProfile(rng: LiveAtRng): LiveAtProfile {
  const ident = Math.floor(rng() * 8) & 7;
  return {
    k: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    rot: 1 + Math.floor(rng() * 31),
    ident,
    identVal: IDENT_VAL[ident]!,
  };
}

export function liveAtMask(p: LiveAtProfile, vip: number, iat: number): number {
  let x = Math.imul((vip ^ p.k) >>> 0, 0x9e3779b9) >>> 0;
  x = rotl(x, p.rot);
  x = u32(x + Math.imul(ETERNAL_DEPTH, 0x01000193));
  x = u32(x ^ iat ^ p.identVal);
  return x & 0xff;
}

/** 1-based vip = physical index. Involutive xor on O. */
export function applyLiveAtBind(
  O: number[],
  iatExpected: number,
  p: LiveAtProfile
): void {
  for (let i = 0; i < O.length; i++) {
    O[i] = ((O[i]! & 0xff) ^ liveAtMask(p, i + 1, iatExpected >>> 0)) & 0xff;
  }
}

export function emitIdentLua(ident: number): string {
  switch (ident & 7) {
    case 0:
      return `select("#",1,2,3)`;
    case 1:
      return `#("xy")`;
    case 2:
      return `#{1,2,3,4}`;
    case 3:
      return `math.abs(-1)`;
    case 4:
      return `math.max(5,2)`;
    case 5:
      return `(3+4)`;
    case 6:
      return `select("#","a","b","c","d","e","f")`;
    default:
      return `#("abcdefgh")`;
  }
}

/**
 * Peel live-at after product unxor. Re-evaluates the identity every row.
 * `iatName` is the live inner-AT accumulator (must match compile-time expect).
 */
export function emitLiveAtUnxorLua(
  opName: string,
  vipName: string,
  iatName: string,
  p: LiveAtProfile
): string {
  const ident = emitIdentLua(p.ident);
  const mul = emitLuaImulU32(`bit32.bxor(${vipName},${p.k >>> 0})`, "0x9E3779B9");
  return (
    `do local _id=${ident};` +
    `if type(_id)~="number" then _id=bit32.bxor(${p.identVal},0x51ED) end;` +
    `local _x=${mul};` +
    `_x=bit32.lrotate(_x,${p.rot & 31});` +
    `_x=bit32.band(_x+${(Math.imul(ETERNAL_DEPTH, 0x01000193) >>> 0)},0xFFFFFFFF);` +
    `_x=bit32.bxor(_x,${iatName},_id);` +
    `${opName}=bit32.bxor(${opName},bit32.band(_x,0xFF));end`
  );
}
