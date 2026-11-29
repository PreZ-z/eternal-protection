/**
 * Semantic IR for the register VM.
 *
 * RegOp stays the wire-facing encoding. This module is the internal IR the
 * architecture generator and the superoperator compiler reason about.
 * It does not claim a program is un-liftable — it only makes the cost of
 * a single global opcode map higher (per-proto dialects, fusion, effects).
 */

import { RegOp } from "./bytecode.js";

export const enum SemIR {
  NOP = 0,
  LOAD_CONST = 1,
  LOAD_NIL = 2,
  LOAD_BOOL = 3,
  MOVE = 4,
  GET_GLOBAL = 5,
  SET_GLOBAL = 6,
  GET_TABLE = 7,
  SET_TABLE = 8,
  NEW_TABLE = 9,
  ADD = 10,
  SUB = 11,
  MUL = 12,
  DIV = 13,
  MOD = 14,
  POW = 15,
  IDIV = 16,
  UNM = 17,
  NOT = 18,
  LEN = 19,
  CONCAT = 20,
  BRANCH = 21,
  EQ = 22,
  LT = 23,
  LE = 24,
  TEST = 25,
  TESTSET = 26,
  CALL = 27,
  TAILCALL = 28,
  RETURN = 29,
  FOR_PREP = 30,
  FOR_LOOP = 31,
  TFOR = 32,
  SETLIST = 33,
  CLOSURE = 34,
  VARARG = 35,
  SELF = 36,
  GET_UPVAL = 37,
  SET_UPVAL = 38,
  CLOSE_UPVAL = 39,
  PCALL = 40,
  XPCALL = 41,
  ITER_PREP = 42,
  SUPER = 63,
}

export interface IRInsn {
  ir: SemIR;
  op: number;
  a: number;
  b: number;
  c: number;
  index: number;
  /** Writes a register (not a control-only op). */
  def: number | null;
  /** Registers or RK slots read. */
  use: number[];
  /** Control edge, call, or upvalue — fusion barrier. */
  barrier: boolean;
}

const BARRIER_OPS = new Set<number>([
  RegOp.JMP, RegOp.EQ, RegOp.LT, RegOp.LE, RegOp.TEST, RegOp.TESTSET,
  RegOp.CALL, RegOp.TAILCALL, RegOp.RETURN,
  RegOp.FORPREP, RegOp.FORLOOP, RegOp.TFORLOOP,
  RegOp.CLOSURE, RegOp.VARARG, RegOp.PCALL, RegOp.XPCALL, RegOp.ITERPREP,
  RegOp.SETLIST, RegOp.LOADBOOL, RegOp.LOADKX, RegOp.EXTRAARG, RegOp.SUPER,
  RegOp.GETUPVAL, RegOp.SETUPVAL, RegOp.CLOSEUPVAL,
  RegOp.FUSED_TEST_JMP, RegOp.FUSED_EQ_JMP, RegOp.FUSED_LT_JMP, RegOp.FUSED_LE_JMP,
  RegOp.FUSED_TESTSET_JMP, RegOp.FUSED_GGET, RegOp.FUSED_LOADKK, RegOp.FUSED_MOVE_MOVE,
  RegOp.FUSED_SELF_CALL, RegOp.FUSED_GGET_CALL, RegOp.FUSED_LOADK_RET, RegOp.FUSED_MOVE_RET,
  RegOp.FUSED_GLOADK_CALL, RegOp.FUSED_LOADK_MOVE, RegOp.FUSED_LOADNIL2,
  RegOp.FUSED_MOVE_LOADK, RegOp.FUSED_ADD_MOVE, RegOp.FUSED_GETTABLE_CALL,
]);

const OP_TO_IR: Record<number, SemIR> = {
  [RegOp.NOP]: SemIR.NOP,
  [RegOp.LOADK]: SemIR.LOAD_CONST,
  [RegOp.LOADNIL]: SemIR.LOAD_NIL,
  [RegOp.LOADBOOL]: SemIR.LOAD_BOOL,
  [RegOp.MOVE]: SemIR.MOVE,
  [RegOp.GETGLOBAL]: SemIR.GET_GLOBAL,
  [RegOp.SETGLOBAL]: SemIR.SET_GLOBAL,
  [RegOp.GETTABLE]: SemIR.GET_TABLE,
  [RegOp.SETTABLE]: SemIR.SET_TABLE,
  [RegOp.NEWTABLE]: SemIR.NEW_TABLE,
  [RegOp.ADD]: SemIR.ADD,
  [RegOp.SUB]: SemIR.SUB,
  [RegOp.MUL]: SemIR.MUL,
  [RegOp.DIV]: SemIR.DIV,
  [RegOp.MOD]: SemIR.MOD,
  [RegOp.POW]: SemIR.POW,
  [RegOp.IDIV]: SemIR.IDIV,
  [RegOp.UNM]: SemIR.UNM,
  [RegOp.NOT]: SemIR.NOT,
  [RegOp.LEN]: SemIR.LEN,
  [RegOp.CONCAT]: SemIR.CONCAT,
  [RegOp.JMP]: SemIR.BRANCH,
  [RegOp.EQ]: SemIR.EQ,
  [RegOp.LT]: SemIR.LT,
  [RegOp.LE]: SemIR.LE,
  [RegOp.TEST]: SemIR.TEST,
  [RegOp.TESTSET]: SemIR.TESTSET,
  [RegOp.CALL]: SemIR.CALL,
  [RegOp.TAILCALL]: SemIR.TAILCALL,
  [RegOp.RETURN]: SemIR.RETURN,
  [RegOp.FORPREP]: SemIR.FOR_PREP,
  [RegOp.FORLOOP]: SemIR.FOR_LOOP,
  [RegOp.TFORLOOP]: SemIR.TFOR,
  [RegOp.SETLIST]: SemIR.SETLIST,
  [RegOp.CLOSURE]: SemIR.CLOSURE,
  [RegOp.VARARG]: SemIR.VARARG,
  [RegOp.SELF]: SemIR.SELF,
  [RegOp.GETUPVAL]: SemIR.GET_UPVAL,
  [RegOp.SETUPVAL]: SemIR.SET_UPVAL,
  [RegOp.CLOSEUPVAL]: SemIR.CLOSE_UPVAL,
  [RegOp.PCALL]: SemIR.PCALL,
  [RegOp.XPCALL]: SemIR.XPCALL,
  [RegOp.ITERPREP]: SemIR.ITER_PREP,
  [RegOp.SUPER]: SemIR.SUPER,
};

function usesOf(op: number, a: number, b: number, c: number): number[] {
  switch (op) {
    case RegOp.MOVE:
    case RegOp.UNM:
    case RegOp.NOT:
    case RegOp.LEN:
      return [b];
    case RegOp.ADD:
    case RegOp.SUB:
    case RegOp.MUL:
    case RegOp.DIV:
    case RegOp.MOD:
    case RegOp.POW:
    case RegOp.IDIV:
    case RegOp.EQ:
    case RegOp.LT:
    case RegOp.LE:
    case RegOp.GETTABLE:
    case RegOp.SETTABLE:
    case RegOp.SELF:
      return [b, c];
    case RegOp.SETGLOBAL:
    case RegOp.TESTSET:
      return [a, b];
    case RegOp.TEST:
      return [a];
    case RegOp.CONCAT: {
      const out: number[] = [];
      for (let r = b; r <= c; r++) out.push(r);
      return out;
    }
    default:
      return [];
  }
}

function defOf(op: number, a: number): number | null {
  switch (op) {
    case RegOp.LOADK:
    case RegOp.LOADNIL:
    case RegOp.LOADBOOL:
    case RegOp.MOVE:
    case RegOp.GETGLOBAL:
    case RegOp.GETTABLE:
    case RegOp.NEWTABLE:
    case RegOp.ADD:
    case RegOp.SUB:
    case RegOp.MUL:
    case RegOp.DIV:
    case RegOp.MOD:
    case RegOp.POW:
    case RegOp.IDIV:
    case RegOp.UNM:
    case RegOp.NOT:
    case RegOp.LEN:
    case RegOp.CONCAT:
    case RegOp.SELF:
    case RegOp.GETUPVAL:
    case RegOp.VARARG:
    case RegOp.CLOSURE:
      return a;
    default:
      return null;
  }
}

export function lowerInsn(op: number, a: number, b: number, c: number, index: number): IRInsn {
  return {
    ir: OP_TO_IR[op] ?? SemIR.NOP,
    op,
    a, b, c, index,
    def: defOf(op, a),
    use: usesOf(op, a, b, c),
    barrier: BARRIER_OPS.has(op),
  };
}

export function lowerCode(code: number[]): IRInsn[] {
  const out: IRInsn[] = [];
  for (let i = 0; i + 3 < code.length; i += 4) {
    out.push(lowerInsn(code[i]!, code[i + 1]!, code[i + 2]!, code[i + 3]!, i / 4));
  }
  return out;
}

/** Instruction indices that a branch may land on. Fusion must not swallow these except as a head. */
export function branchTargets(code: number[]): Set<number> {
  const n = (code.length / 4) | 0;
  const t = new Set<number>();
  for (let i = 0; i < n; i++) {
    const op = code[i * 4]!;
    const b = code[i * 4 + 2]! | 0;
    const c = code[i * 4 + 3]! | 0;
    if (op === RegOp.JMP || op === RegOp.FORPREP || op === RegOp.FORLOOP) {
      const dest = i + 1 + b;
      if (dest >= 0 && dest < n) t.add(dest);
    }
    if (
      op === RegOp.EQ || op === RegOp.LT || op === RegOp.LE ||
      op === RegOp.TEST || op === RegOp.TESTSET || op === RegOp.TFORLOOP
    ) {
      if (i + 1 < n) t.add(i + 1);
      if (i + 2 < n) t.add(i + 2);
    }
    if (op === RegOp.LOADBOOL && c !== 0 && i + 2 < n) t.add(i + 2);
  }
  return t;
}

export interface UsedChain {
  /** Opcodes present in this proto only. */
  perProto: number[][];
  /** Union before fusion expansion (same as bytecode after the fusion pass). */
  semantic: number[];
  /** semantic ∪ fusion payloads' component ops (for metrics; handlers follow semantic). */
  expanded: number[];
}

function walkProto(code: number[], protos: { code: number[]; protos?: any[] }[] | undefined, perProto: number[][], into: Set<number>): void {
  const local = new Set<number>();
  for (let i = 0; i + 3 < code.length; i += 4) local.add(code[i]! & 0xff);
  perProto.push([...local].sort((a, b) => a - b));
  for (const op of local) into.add(op);
  if (protos) {
    for (const p of protos) walkProto(p.code, p.protos, perProto, into);
  }
}

/**
 * Dead-handler chain:
 *   semantic used → per-proto used → fusion-expanded used.
 * The architecture generator consumes `perProto`. The emitter consumes
 * `semantic` (what the bytecode actually dispatches). Component ops that
 * were fully folded into SUPER stay in `expanded` for cost metrics only.
 */
export function buildUsedChain(
  chunk: { code: number[]; protos?: { code: number[]; protos?: any[] }[] },
  componentOps: number[] = []
): UsedChain {
  const perProto: number[][] = [];
  const semantic = new Set<number>();
  walkProto(chunk.code, chunk.protos, perProto, semantic);
  const expanded = new Set<number>(semantic);
  for (const op of componentOps) expanded.add(op & 0xff);
  return {
    perProto,
    semantic: [...semantic].sort((a, b) => a - b),
    expanded: [...expanded].sort((a, b) => a - b),
  };
}
