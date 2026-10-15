/**
 * Phase 69 — Knot: non-linear S-box inside Lattice rounds
 *
 * Lattice-2/4 were ARX + odd-mul affine. That is linear (or affine) over
 * bits / Z/256Z — known-plaintext and symbolic solvers treat it as a
 * matrix. Knot inserts a data-dependent substitution after every Lattice
 * layer: each byte is S[(b + prev) mod 256], and prev becomes the
 * ciphertext byte. Previous-round output feeds the next lookup.
 *
 * The 256-entry permutation is per-build. It is NOT dumped as plaintext:
 * wire[i] = (S[i] * mul + add + i * roll) mod 256. Runtime decodes the
 * table once, builds INV, then peels. Inverse is not XOR.
 */

import { depthWord } from "./eternal-depth.js";

export type KnotRng = () => number;

export type KnotKey = {
  sbox: number[];
  inv: number[];
  wire: number[];
  mul: number;
  invMul: number;
  add: number;
  roll: number;
  rounds: number;
};

function oddByte(rng: KnotRng): number {
  let x = 1 + (Math.floor(rng() * 127) | 0) * 2;
  if (x === 1) x = 3;
  return x & 0xff;
}

function modInverseOdd(a: number): number {
  a &= 0xff;
  for (let b = 1; b < 256; b += 2) if (((a * b) & 0xff) === 1) return b;
  return 1;
}

function fisherYates(rng: KnotRng): number[] {
  const S = new Array<number>(256);
  for (let i = 0; i < 256; i++) S[i] = i;
  for (let i = 255; i >= 1; i--) {
    const j = Math.floor(rng() * (i + 1));
    const t = S[i]!;
    S[i] = S[j]!;
    S[j] = t;
  }
  return S;
}

function invert(S: number[]): number[] {
  const inv = new Array<number>(256);
  for (let i = 0; i < 256; i++) inv[S[i]!] = i;
  return inv;
}

export function createKnotKey(rng: KnotRng, rounds: number): KnotKey {
  const mul = oddByte(rng);
  const add = (1 + Math.floor(rng() * 254) ^ (depthWord(18) & 255)) || 1;
  const roll = (1 + Math.floor(rng() * 254) ^ (depthWord(19) & 255)) || 1;
  let sbox = fisherYates(rng);
  let guard = 0;
  while (sbox.every((v, i) => v === i) && guard++ < 4) sbox = fisherYates(rng);
  const wire = new Array<number>(256);
  for (let i = 0; i < 256; i++) {
    wire[i] = (sbox[i]! * mul + add + ((i * roll) & 0xff)) & 0xff;
  }
  return {
    sbox,
    inv: invert(sbox),
    wire,
    mul,
    invMul: modInverseOdd(mul),
    add,
    roll,
    rounds: Math.max(1, rounds | 0),
  };
}

/** Decode the dumped wire back to S. Used by tests. */
export function decodeKnotWire(key: KnotKey): number[] {
  const S = new Array<number>(256);
  for (let i = 0; i < 256; i++) {
    const y = (key.wire[i]! - key.add - ((i * key.roll) & 0xff) + 512) & 0xff;
    S[i] = (y * key.invMul) & 0xff;
  }
  return S;
}

function iv(key: KnotKey, salt: number, round: number): number {
  return (salt + round * key.roll + 1) & 0xff;
}

/** In-place. prev starts from salt+round, then becomes the substituted byte. */
export function knotEncRound(b: number[], key: KnotKey, salt: number, round: number): void {
  const S = key.sbox;
  let prev = iv(key, salt, round);
  for (let i = 0; i < b.length; i++) {
    const x = (b[i]! + prev) & 0xff;
    const y = S[x]!;
    b[i] = y;
    prev = y;
  }
}

export function knotDecRound(b: number[], key: KnotKey, salt: number, round: number): void {
  const I = key.inv;
  let prev = iv(key, salt, round);
  for (let i = 0; i < b.length; i++) {
    const cur = b[i]! & 0xff;
    b[i] = (I[cur]! - prev + 256) & 0xff;
    prev = cur;
  }
}

/**
 * Bit32-free: decode wire → S, INV once. Tables are 1-based Lua.
 * Wire is affine-encoded; a dump of `_kw` is not the permutation.
 */
export function emitKnotOpenLua(key: KnotKey, sName: string, invName: string): string {
  const lit = key.wire.join(",");
  return (
    `local ${sName}={};local ${invName}={};` +
    `do local _kw={${lit}};` +
    `local _m=${key.invMul};local _a=${key.add};local _r=${key.roll};` +
    `for _i=0,255 do ` +
    `local _y=(_kw[_i+1]-_a-(_i*_r)%256+512)%256;` +
    `local _s=(_y*_m)%256;` +
    `${sName}[_i+1]=_s;${invName}[_s+1]=_i end;` +
    `_kw=nil;_m=nil;_a=nil;_r=nil end;`
  );
}

/** Peel one Knot round. `n` and `_v` already in scope. ZERO bit32. */
export function emitKnotPeelRoundLua(
  invName: string,
  saltExpr: string,
  round: number,
  roll: number
): string {
  return (
    `do local _prev=((${saltExpr})+${round}*${roll}+1)%256;` +
    `for j=1,n do local _cur=_v[j];` +
    `_v[j]=(${invName}[_cur+1]-_prev+256)%256;_prev=_cur end end`
  );
}
