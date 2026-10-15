/**
 * Per-build AT poison. Never 0x0BADF00D — Radium folded that brand
 * out of every `a+b` split.
 *
 * Healthy path adds 0. Tamper adds `poison`. Missing API adds 0.
 */

export type PoisonRng = () => number;

export function randomPoison(rng: PoisonRng): number {
  let p = (0x10001 + Math.floor(rng() * 0x7ffe0000)) >>> 0;
  if (p === 0x0badf00d || p === 0xf00d0bad) p ^= 0x51edc001;
  return p === 0 ? 1 : p;
}

export function splitAdd(p: number): { a: number; b: number } {
  const v = p >>> 0;
  const a = (1 + (v % 0x7fff)) >>> 0;
  const b = (v - a) >>> 0;
  return { a, b };
}

/** `_d=_d+(a+b)` with per-value split. Sum is never a branded literal. */
export function emitDeltaAdd(dst: string, p: number): string {
  const { a, b } = splitAdd(p);
  return `${dst}=(${dst}+(${a}+${b}))%4294967296`;
}

/** Site poison derived from mix/seed/index — not a module constant. */
export function derivePoison(seed: number, mix: number, i: number): number {
  let x = (Math.imul((seed >>> 0) ^ (mix >>> 0) ^ (i * 0x9e3779b9), 0x85ebca6b) >>> 0);
  x ^= 0xa24baed5;
  if (x === 0x0badf00d || x === 0xf00d0bad || x === 0) x ^= 0x51edc001;
  return x >>> 0;
}
