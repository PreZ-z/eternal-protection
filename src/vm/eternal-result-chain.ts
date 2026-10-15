/**
 * Instrumented register-result chain (Phase 55)
 *
 * Conservative data dependence on the VIP SoA: if instruction P is a
 * compile-time-known integer producer (LOADK / ADD of two RK integers /
 * MOVE of a known src) and its next[] successor S is not a jump target,
 * xor O[S] with mix(value). Runtime samples R[dest+1] after P and unxors
 * the next row. A static dump that treats opcodes as independent of the
 * register file reconstructs the wrong ISA.
 *
 * Applied AFTER data-cf (JMP collection needs plaintext O) and BEFORE
 * live-at / product / execution-chain. Peel is the reverse. Nested protos
 * share the mix profile, own dest table + K.
 */

import { emitLuaImulU32 } from "./lua-imul.js";
import { RegOp, RK_OFFSET, type Constant } from "./bytecode.js";

export type ResultChainRng = () => number;

export type ResultChainProfile = {
  salt: number;
  oddMul: number;
  rot: number;
};

export type DestMap = Map<number, number>;

function u32(x: number): number {
  return x >>> 0;
}

function rotl(x: number, n: number): number {
  n &= 31;
  if (n === 0) return u32(x);
  return u32((x << n) | (x >>> (32 - n)));
}

/** Integers that survive (val|0) in both JS and Luau bit32. */
function isI32(v: unknown): v is number {
  return typeof v === "number" && Number.isFinite(v) && v === (v | 0);
}

export function createResultChainProfile(rng: ResultChainRng): ResultChainProfile {
  return {
    salt: u32(1 + Math.floor(rng() * 0xfffffffe)),
    oddMul: (1 + Math.floor(rng() * 0x7ffffffe)) | 1,
    rot: 1 + Math.floor(rng() * 31),
  };
}

export function resultMix(p: ResultChainProfile, val: number): number {
  const v = (val | 0) >>> 0;
  let x = Math.imul(v ^ p.salt, p.oddMul) >>> 0;
  x = rotl(x, p.rot);
  return x & 0xff;
}

export function emitDestLit(dest: DestMap): string {
  if (dest.size === 0) return "{}";
  const parts: string[] = [];
  for (const [vip, d] of dest) {
    if ((vip | 0) > 0) parts.push(`[${vip | 0}]=${d | 0}`);
  }
  return parts.length === 0 ? "{}" : `{${parts.join(",")}}`;
}

type SoaCols = { O: number[]; A: number[]; B: number[]; C: number[] };

function kAt(K: Constant[] | undefined, idx: number): unknown {
  if (!K || idx < 0 || idx >= K.length) return undefined;
  return K[idx];
}

function rkConst(K: Constant[] | undefined, rk: number): unknown {
  if (rk < RK_OFFSET) return undefined;
  return kAt(K, rk - RK_OFFSET);
}

/**
 * XOR successor opcodes of known-integer producers. Returns dest map
 * (1-based physical vip → 0-based dest register) for the runtime sample.
 */
export function applyResultChain(
  soa: SoaCols,
  opts: {
    decode: (wire: number) => number;
    argPerm?: number[][];
    K?: Constant[];
    next: number[];
    jumpTargets: number[];
    profile: ResultChainProfile;
    entry?: number;
  }
): DestMap {
  const dest: DestMap = new Map();
  const n = soa.O.length;
  if (n === 0) return dest;
  const jt = new Set(opts.jumpTargets.filter((t) => (t | 0) > 0));
  const cols = [soa.A, soa.B, soa.C];
  const visited = new Set<number>();

  const process = (vip: number, known: Map<number, number>): void => {
    const idx = vip - 1;
    const sem = opts.decode(soa.O[idx]! & 0xff);
    const p = opts.argPerm?.[sem] ?? [1, 2, 3];
    const a = cols[(p[0]! - 1) as 0 | 1 | 2]![idx]! | 0;
    const b = cols[(p[1]! - 1) as 0 | 1 | 2]![idx]! | 0;
    const c = cols[(p[2]! - 1) as 0 | 1 | 2]![idx]! | 0;
    if (jt.has(vip)) known.clear();

    let produced: number | undefined;
    if (sem === (RegOp.LOADK as number)) {
      const kv = kAt(opts.K, b);
      if (isI32(kv)) produced = kv | 0;
    } else if (sem === (RegOp.ADD as number)) {
      const kb = rkConst(opts.K, b);
      const kc = rkConst(opts.K, c);
      if (isI32(kb) && isI32(kc)) produced = (kb | 0) + (kc | 0);
    } else if (sem === (RegOp.MOVE as number)) {
      if (known.has(b)) produced = known.get(b);
    }

    if (a >= 0 && a < RK_OFFSET) known.delete(a);
    if (produced !== undefined && a >= 0 && a < RK_OFFSET) {
      known.set(a, produced | 0);
      dest.set(vip, a);
      const succ = opts.next[vip] ?? 0;
      if (succ > 0 && succ <= n && !jt.has(succ)) {
        const si = succ - 1;
        soa.O[si] = ((soa.O[si]! & 0xff) ^ resultMix(opts.profile, produced)) & 0xff;
      }
    }
  };

  const walk = (start: number): void => {
    const known = new Map<number, number>();
    let vip = start | 0;
    while (vip > 0 && vip <= n && !visited.has(vip)) {
      visited.add(vip);
      process(vip, known);
      vip = opts.next[vip] ?? 0;
    }
  };

  walk(opts.entry && opts.entry > 0 ? opts.entry | 0 : 1);
  for (let v = 1; v <= n; v++) if (!visited.has(v)) walk(v);
  return dest;
}

/**
 * Peel after live-at unxor. `_rkOn` / `_rk` must already be in run() scope.
 */
export function emitResultChainUnxorLua(
  opName: string,
  rkName: string,
  p: ResultChainProfile
): string {
  const mul = emitLuaImulU32(
    `bit32.bxor(bit32.band(${rkName},0xFFFFFFFF),${p.salt >>> 0})`,
    String(p.oddMul >>> 0)
  );
  return (
    `if _rkOn then local _x=${mul};` +
    `_x=bit32.lrotate(_x,${p.rot & 31});` +
    `${opName}=bit32.bxor(${opName},bit32.band(_x,0xFF));end`
  );
}

/** After dispatch: sample producer dest at the *saved* vip (JMP may have moved pc). */
export function emitResultChainCommitLua(
  savedVip: string,
  rName: string,
  destName: string
): string {
  return (
    `do local _d=${destName}[${savedVip}];` +
    `if _d~=nil then local _v=${rName}[_d+1];` +
    `if type(_v)=="number" then _rk=_v;_rkOn=true else _rkOn=false end ` +
    `else _rkOn=false end end`
  );
}

export function emitResultChainInitLua(destLit: string): string {
  return `local _rcD=${destLit};local _rk=0;local _rkOn=false;`;
}
