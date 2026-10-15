/**
 * Eternal Protection — Luraph-class Native SoA VM (from-scratch design)
 *
 * Research synthesis (Luraph v14, IronBrew2, Prometheus Vmify, birk.blog parts 3–5):
 *
 *  PIPELINE
 *    Source → RegCompiler (custom ISA, NOT Lua bytecode)
 *         → per-build opcode shuffle (encode/decode tables)
 *         → SoA layout: O[vip], A[vip], B[vip], C[vip]
 *         → binary-tree dispatch on wire opcode
 *         → build-unique handler bodies
 *
 *  WHY SoA (Luraph):
 *    AoS packed words are lifter-friendly; parallel arrays break standard tools.
 *    VIP advances by 1 (instruction index), not by 4 (byte offset).
 *
 *  WHY binary-tree (IronBrew2 / Luraph):
 *    O(log n) dispatch; no flat H[op] map for pattern matchers.
 *
 *  WHY only-used handlers (IronBrew2):
 *    Smaller surface; fewer recoverable patterns.
 *
 *  Design choice vs Luraph dual-VM deserialize:
 *    Encryption sits outside this core (blob envelope). This module is the Real VM.
 */

import { RegOp, REG_OPCODE_COUNT } from "./bytecode.js";
import { emitFailStmt } from "./fail-emit.js";

export type LvmRng = () => number;

export type LvmNames = {
  run: string;
  R: string;
  K: string;
  env: string;
  ip: string; // VIP
  O: string;
  A: string;
  B: string;
  C: string;
  op: string;
  bxor: string;
  band: string;
  type: string;
  select: string;
  unpack: string;
  pcall: string;
};

function rn(rng: LvmRng, n = 2, used: Set<string>): string {
  const a = "abcdefghjkmnpqrstuvwxyz";
  let s = "";
  for (let t = 0; t < 400; t++) {
    s = a[Math.floor(rng() * a.length)]!;
    for (let i = 1; i < n; i++) s += a[Math.floor(rng() * a.length)]!;
    if (!used.has(s)) break;
    if (t > 200) n++;
  }
  used.add(s);
  return s;
}

/** Binary-tree dispatch over sorted wire opcodes → handler call */
function emitBinaryTree(
  wireOps: number[],
  handlerOf: Map<number, string>,
  opVar: string,
  rng: LvmRng
): string {
  if (wireOps.length === 0) return emitFailStmt(rng, { at: true });
  if (wireOps.length === 1) {
    const w = wireOps[0]!;
    return `${handlerOf.get(w)!}()`;
  }
  const mid = Math.floor(wireOps.length / 2);
  const pivot = wireOps[mid]!;
  const left = wireOps.slice(0, mid);
  const right = wireOps.slice(mid);
  // if op < pivot then left else right — Luraph/IronBrew style
  return (
    `if ${opVar}<${pivot} then ` +
    emitBinaryTree(left.length ? left : [wireOps[0]!], handlerOf, opVar, rng) +
    ` else ` +
    emitBinaryTree(right, handlerOf, opVar, rng) +
    ` end`
  );
}

/**
 * Emit one semantic handler body (register machine, Luau-safe).
 * A/B/C already loaded into locals a,b,c (0-based from SoA).
 */
function emitHandlerBody(semantic: number, n: LvmNames): string {
  const { R, K, env, ip, O } = n;
  // operands: a,b,c are 0-based register/const indices as stored
  switch (semantic) {
    case RegOp.NOP:
    case RegOp.EXTRAARG:
      return `${ip}=${ip}+1`;
    case RegOp.LOADK:
      return `${R}[a+1]=${K}[b+1];${ip}=${ip}+1`;
    case RegOp.LOADNIL:
      return `${R}[a+1]=nil;${ip}=${ip}+1`;
    case RegOp.LOADBOOL:
      return `${R}[a+1]=(b~=0);${ip}=${ip}+1`;
    case RegOp.MOVE:
      return `${R}[a+1]=${R}[b+1];${ip}=${ip}+1`;
    case RegOp.GETGLOBAL:
      return `${R}[a+1]=${env}[${K}[b+1]];${ip}=${ip}+1`;
    case RegOp.SETGLOBAL:
      return `${env}[${K}[b+1]]=${R}[a+1];${ip}=${ip}+1`;
    case RegOp.GETTABLE:
      return `${R}[a+1]=${R}[b+1][${R}[c+1]];${ip}=${ip}+1`;
    case RegOp.SETTABLE:
      return `${R}[a+1][${R}[b+1]]=${R}[c+1];${ip}=${ip}+1`;
    case RegOp.NEWTABLE:
      return `${R}[a+1]={};${ip}=${ip}+1`;
    case RegOp.ADD:
      return `${R}[a+1]=(${R}[b+1] or 0)+(${R}[c+1] or 0);${ip}=${ip}+1`;
    case RegOp.SUB:
      return `${R}[a+1]=(${R}[b+1] or 0)-(${R}[c+1] or 0);${ip}=${ip}+1`;
    case RegOp.MUL:
      return `${R}[a+1]=(${R}[b+1] or 0)*(${R}[c+1] or 0);${ip}=${ip}+1`;
    case RegOp.DIV:
      return `${R}[a+1]=(${R}[b+1] or 0)/(${R}[c+1] or 0);${ip}=${ip}+1`;
    case RegOp.MOD:
      return `${R}[a+1]=(${R}[b+1] or 0)%(${R}[c+1] or 0);${ip}=${ip}+1`;
    case RegOp.POW:
      return `${R}[a+1]=(${R}[b+1] or 0)^(${R}[c+1] or 0);${ip}=${ip}+1`;
    case RegOp.UNM:
      return `${R}[a+1]=-(${R}[b+1] or 0);${ip}=${ip}+1`;
    case RegOp.NOT:
      return `${R}[a+1]=not ${R}[b+1];${ip}=${ip}+1`;
    case RegOp.LEN:
      return `${R}[a+1]=#(${R}[b+1]);${ip}=${ip}+1`;
    case RegOp.CONCAT:
      // R(A) := R(B).. ... ..R(C) inclusive (match flat RegVM / VIP SoA)
      return (
        `do local _t={};for _i=b,c do _t[#_t+1]=tostring(${R}[_i+1]) end;` +
        `${R}[a+1]=table.concat(_t);${ip}=${ip}+1 end`
      );
    case RegOp.JMP:
      // b is signed offset in instructions
      return `${ip}=${ip}+1+b`;
    case RegOp.EQ:
      return `if (${R}[b+1]==${R}[c+1])==(a==0) then ${ip}=${ip}+1 else ${ip}=${ip}+2 end`;
    case RegOp.LT:
      return `if ((${R}[b+1] or 0)<(${R}[c+1] or 0))==(a==0) then ${ip}=${ip}+1 else ${ip}=${ip}+2 end`;
    case RegOp.LE:
      return `if ((${R}[b+1] or 0)<=(${R}[c+1] or 0))==(a==0) then ${ip}=${ip}+1 else ${ip}=${ip}+2 end`;
    case RegOp.TEST:
      return `if (not ${R}[a+1])==(c~=0) then ${ip}=${ip}+1 else ${ip}=${ip}+2 end`;
    case RegOp.CALL: {
      // a=base, b=nArgs+1 (0=var), c=nRet+1 (0=var) — simplified fixed
      return (
        `do local _f=${R}[a+1];local _n=(b==0) and (#${R}-a) or (b-1);` +
        `local _args={};for _i=1,_n do _args[_i]=${R}[a+1+_i] end;` +
        `local _rets={_f(unpack(_args,1,_n))};` +
        `local _nr=(c==0) and #_rets or (c-1);` +
        `for _i=1,_nr do ${R}[a+_i]=_rets[_i] end;` +
        `${ip}=${ip}+1 end`
      );
    }
    case RegOp.RETURN:
      return `do local _n=(b==0) and (#${R}-a+1) or (b-1);local _o={};for _i=0,_n-1 do _o[_i+1]=${R}[a+_i] end;return unpack(_o,1,_n) end`;
    case RegOp.GETUPVAL:
      return `${R}[a+1]=nil;${ip}=${ip}+1`; // simplified
    case RegOp.CLOSURE:
      return `${R}[a+1]=nil;${ip}=${ip}+1`;
    case RegOp.FUSED_GLOADK_CALL:
      // GETGLOBAL a K[b]; LOADK a+1 K[c]; CALL a 2 1
      return (
        `do local _f=${env}[${K}[b+1]];local _s=${K}[c+1];_f(_s);${ip}=${ip}+1 end`
      );
    case RegOp.FUSED_GGET_CALL:
      return (
        `do local _f=${env}[${K}[b+1]];_f();${ip}=${ip}+1 end`
      );
    default:
      return `${ip}=${ip}+1`;
  }
}

/**
 * Build full Luraph-class SoA VM function.
 * Input tables: O,A,B,C (1-based Lua arrays), K, env
 */
export function emitLuraphClassVm(opts: {
  rng: LvmRng;
  encode: number[]; // semantic -> wire
  usedSemantic: Set<number>;
  maxRegs: number;
}): { code: string; names: LvmNames } {
  const { rng, encode, usedSemantic, maxRegs } = opts;
  const used = new Set<string>([
    "bit32", "type", "pcall", "error", "select", "unpack", "table", "string", "pairs",
  ]);
  const names: LvmNames = {
    run: rn(rng, 2, used),
    R: rn(rng, 1, used),
    K: rn(rng, 1, used),
    env: rn(rng, 2, used),
    ip: rn(rng, 2, used),
    O: rn(rng, 1, used),
    A: rn(rng, 1, used),
    B: rn(rng, 1, used),
    C: rn(rng, 1, used),
    op: rn(rng, 2, used),
    bxor: "bit32.bxor",
    band: "bit32.band",
    type: "type",
    select: "select",
    unpack: "unpack",
    pcall: "pcall",
  };

  // wire opcode -> handler name
  const handlerOf = new Map<number, string>();
  const wireList: number[] = [];
  const handlerDefs: string[] = [];

  for (const sem of usedSemantic) {
    if (sem < 0 || sem >= REG_OPCODE_COUNT) continue;
    const wire = encode[sem] ?? sem;
    if (handlerOf.has(wire)) continue;
    const hName = rn(rng, 3, used);
    handlerOf.set(wire, hName);
    wireList.push(wire);
    const body = emitHandlerBody(sem, names);
    handlerDefs.push(
      `local function ${hName}() local a=${names.A}[${names.ip}];local b=${names.B}[${names.ip}];local c=${names.C}[${names.ip}];${body} end`
    );
  }
  wireList.sort((a, b) => a - b);

  const tree = emitBinaryTree(wireList, handlerOf, names.op, rng);

  // Main run: function(K, O, A, B, C, env, nParams, maxR)
  // Or accept flat and split — caller provides SoA
  const code =
    `local function ${names.run}(${names.K},${names.O},${names.A},${names.B},${names.C},${names.env})` +
    `local ${names.R}=table.create(${Math.max(8, maxRegs + 4)});` +
    `local ${names.ip}=1;` +
    handlerDefs.join(";") +
    `;while ${names.ip}<=#${names.O} do ` +
    `local ${names.op}=${names.O}[${names.ip}];` +
    tree +
    `;end;end`;

  return { code, names };
}

/**
 * Split flat [op,a,b,c,...] into SoA tables (after wire encoding + rot already applied).
 */
export function flatToSoa(flat: number[]): { O: number[]; A: number[]; B: number[]; C: number[] } {
  const O: number[] = [];
  const A: number[] = [];
  const B: number[] = [];
  const C: number[] = [];
  for (let i = 0; i + 3 < flat.length; i += 4) {
    O.push(flat[i]! & 0xff);
    A.push(flat[i + 1]! & 0xff);
    B.push(flat[i + 2]! & 0xff);
    C.push(flat[i + 3]! & 0xff);
  }
  return { O, A, B, C };
}

export function emitSoaLiteral(name: string, arr: number[]): string {
  return `local ${name}={${arr.join(",")}}`;
}
