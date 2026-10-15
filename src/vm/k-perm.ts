/**
 * Phase 66 — constant-pool permutation
 *
 * Luraph (and every 1:1 Lua ISA lifter) assumes K[i] lines up with LOADK B.
 * After compile we shuffle each proto's K and rewrite every K/RK operand.
 * A dump that decrypts slot i still gets the wrong constant for instruction i
 * unless it also recovers the permutation — which is per-proto, per-build.
 */

import {
  RegOp,
  RK_OFFSET,
  type RegBytecodeChunk,
} from "./bytecode.js";

const RAW_B = new Set<number>([
  RegOp.LOADK as number,
  RegOp.GETGLOBAL as number,
  RegOp.SETGLOBAL as number,
]);

const RK_BC = new Set<number>([
  RegOp.ADD as number,
  RegOp.SUB as number,
  RegOp.MUL as number,
  RegOp.DIV as number,
  RegOp.MOD as number,
  RegOp.POW as number,
  RegOp.IDIV as number,
  RegOp.EQ as number,
  RegOp.LT as number,
  RegOp.LE as number,
  RegOp.GETTABLE as number,
  RegOp.SETTABLE as number,
  RegOp.SELF as number,
  RegOp.FUSED_ADD_MOVE as number,
]);

function rngFrom(seed: number): () => number {
  let x = seed >>> 0;
  return () => {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    return x / 0x100000000;
  };
}

function shufflePerm(n: number, rng: () => number): number[] {
  const p = Array.from({ length: n }, (_, i) => i);
  for (let i = n - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const t = p[i]!;
    p[i] = p[j]!;
    p[j] = t;
  }
  return p;
}

function mapRaw(v: number, perm: number[]): number {
  if (v < 0 || v >= perm.length) return v;
  return perm[v]!;
}

function mapRk(v: number, perm: number[]): number {
  if (v < RK_OFFSET) return v;
  const old = v - RK_OFFSET;
  if (old < 0 || old >= perm.length) return v;
  return RK_OFFSET + perm[old]!;
}

function rewriteCode(code: number[], perm: number[]): void {
  let prev = -1;
  for (let i = 0; i + 3 < code.length; i += 4) {
    const op = code[i]!;
    if (RAW_B.has(op)) {
      code[i + 2] = mapRaw(code[i + 2]!, perm);
    } else if (op === (RegOp.EXTRAARG as number) && prev === (RegOp.LOADKX as number)) {
      code[i + 1] = mapRaw(code[i + 1]!, perm);
    } else if (RK_BC.has(op)) {
      code[i + 2] = mapRk(code[i + 2]!, perm);
      code[i + 3] = mapRk(code[i + 3]!, perm);
    }
    prev = op;
  }
}

export function permuteConstants(chunk: RegBytecodeChunk, seed: number): void {
  const rng = rngFrom((seed ^ 0x4b504552) >>> 0);
  const walk = (c: RegBytecodeChunk, salt: number) => {
    const n = c.K.length;
    if (n > 1) {
      const extra = Math.floor(rng() * 0xffffffff) >>> 0;
      const perm = shufflePerm(n, rngFrom((extra ^ salt) >>> 0));
      const identity = perm.every((v, i) => v === i);
      if (!identity) {
        const next = new Array(n);
        for (let i = 0; i < n; i++) next[perm[i]!] = c.K[i];
        rewriteCode(c.code, perm);
        c.K = next;
      }
    }
    if (c.protos) {
      for (let i = 0; i < c.protos.length; i++) {
        walk(c.protos[i]!, (salt + i * 0x10001 + 1) >>> 0);
      }
    }
  };
  walk(chunk, seed >>> 0);
}
