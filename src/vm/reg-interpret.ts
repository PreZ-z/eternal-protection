/**
 * Straight register interpreter for differential tests.
 * Semantics match the VIP/flat handlers for the supported subset:
 * multi-return calls, vararg lists, pcall/xpcall (all results, yield-shaped
 * direct pcall), iterator protocol, closures and upvalues.
 *
 * This is the semantic reference, not the shipped Hostile image.
 */

import { RegOp, RK_OFFSET, type RegBytecodeChunk, type Constant } from "./bytecode.js";

export interface InterpEnv {
  globals: Record<string, unknown>;
}

export interface InterpResult {
  values: unknown[];
}

function rk(R: unknown[], K: Constant[], x: number): unknown {
  if (x >= RK_OFFSET) return K[x - RK_OFFSET];
  return R[x];
}

const MULTI = Symbol("multi");

function asMulti(values: unknown[]): unknown {
  return { [MULTI]: true, values };
}

/** Host helpers (pcall/xpcall stand-ins) return this so CALL keeps every result. */
export function multiReturn(values: unknown[]): unknown {
  return asMulti(values);
}

function callFn(fn: unknown, args: unknown[]): unknown[] {
  if (typeof fn !== "function") {
    throw new Error(`attempt to call a ${fn === null || fn === undefined ? "nil" : typeof fn} value`);
  }
  const out = (fn as (...a: unknown[]) => unknown)(...args);
  if (out && typeof out === "object" && MULTI in (out as object)) {
    return (out as { values: unknown[] }).values;
  }
  if (out === undefined) return [];
  return [out];
}

function truthy(v: unknown): boolean {
  return !(v === null || v === undefined || v === false);
}

export function interpretChunk(
  chunk: RegBytecodeChunk,
  env: InterpEnv,
  args: unknown[] = [],
  upvalues?: { cell: { v: unknown } }[]
): InterpResult {
  const K = chunk.K;
  const code = chunk.code;
  const R: unknown[] = [];
  const nParams = chunk.nParams ?? 0;
  for (let i = 0; i < nParams && i < args.length; i++) R[i] = args[i];
  const varargs = chunk.isVararg ? args.slice(nParams) : [];
  let top = 0;
  const open: { cell: { v: unknown }; reg: number; boxed: boolean }[] = [];
  const uvs = upvalues ?? [];
  let pc = 0;
  const nIns = (code.length / 4) | 0;

  const readUv = (i: number): unknown => {
    const u = uvs[i];
    return u ? u.cell.v : undefined;
  };
  const writeUv = (i: number, val: unknown) => {
    const u = uvs[i];
    if (u) u.cell.v = val;
  };

  while (pc >= 0 && pc < nIns) {
    const op = code[pc * 4]!;
    const a = code[pc * 4 + 1]! | 0;
    const b = code[pc * 4 + 2]! | 0;
    const c = code[pc * 4 + 3]! | 0;
    switch (op) {
      case RegOp.NOP:
      case RegOp.EXTRAARG:
        pc += 1;
        break;
      case RegOp.LOADK:
        R[a] = K[b];
        pc += 1;
        break;
      case RegOp.LOADNIL:
        R[a] = undefined;
        pc += 1;
        break;
      case RegOp.LOADBOOL:
        R[a] = b !== 0;
        pc += c !== 0 ? 2 : 1;
        break;
      case RegOp.MOVE:
        R[a] = R[b];
        pc += 1;
        break;
      case RegOp.GETGLOBAL:
        R[a] = env.globals[String(K[b])];
        pc += 1;
        break;
      case RegOp.SETGLOBAL:
        env.globals[String(K[b])] = R[a];
        pc += 1;
        break;
      case RegOp.GETTABLE: {
        const t = R[b] as Record<string, unknown> | undefined;
        const key = rk(R, K, c);
        R[a] = t ? t[key as keyof typeof t] : undefined;
        pc += 1;
        break;
      }
      case RegOp.SETTABLE: {
        const t = R[a] as Record<string, unknown>;
        const key = rk(R, K, b);
        t[key as keyof typeof t] = rk(R, K, c) as never;
        pc += 1;
        break;
      }
      case RegOp.NEWTABLE:
        R[a] = {};
        pc += 1;
        break;
      case RegOp.ADD:
        R[a] = (Number(rk(R, K, b)) || 0) + (Number(rk(R, K, c)) || 0);
        pc += 1;
        break;
      case RegOp.SUB:
        R[a] = (Number(rk(R, K, b)) || 0) - (Number(rk(R, K, c)) || 0);
        pc += 1;
        break;
      case RegOp.MUL:
        R[a] = (Number(rk(R, K, b)) || 0) * (Number(rk(R, K, c)) || 0);
        pc += 1;
        break;
      case RegOp.DIV:
        R[a] = (Number(rk(R, K, b)) || 0) / (Number(rk(R, K, c)) || 0);
        pc += 1;
        break;
      case RegOp.MOD:
        R[a] = (Number(rk(R, K, b)) || 0) % (Number(rk(R, K, c)) || 0);
        pc += 1;
        break;
      case RegOp.POW:
        R[a] = (Number(rk(R, K, b)) || 0) ** (Number(rk(R, K, c)) || 0);
        pc += 1;
        break;
      case RegOp.IDIV:
        R[a] = Math.floor((Number(rk(R, K, b)) || 0) / (Number(rk(R, K, c)) || 1));
        pc += 1;
        break;
      case RegOp.UNM:
        R[a] = -(Number(R[b]) || 0);
        pc += 1;
        break;
      case RegOp.NOT:
        R[a] = !truthy(R[b]);
        pc += 1;
        break;
      case RegOp.LEN: {
        R[a] = luaLen(R[b]);
        pc += 1;
        break;
      }
      case RegOp.CONCAT: {
        let s = "";
        for (let i = b; i <= c; i++) s += String(R[i] ?? "");
        R[a] = s;
        pc += 1;
        break;
      }
      case RegOp.JMP:
        pc = pc + 1 + b;
        break;
      case RegOp.EQ:
        pc += (rk(R, K, b) === rk(R, K, c)) !== (a === 0) ? 1 : 2;
        break;
      case RegOp.LT:
        pc += ((Number(rk(R, K, b)) || 0) < (Number(rk(R, K, c)) || 0)) !== (a === 0) ? 1 : 2;
        break;
      case RegOp.LE:
        pc += ((Number(rk(R, K, b)) || 0) <= (Number(rk(R, K, c)) || 0)) !== (a === 0) ? 1 : 2;
        break;
      case RegOp.TEST:
        pc += (!truthy(R[a])) !== (c !== 0) ? 1 : 2;
        break;
      case RegOp.TESTSET:
        if ((!truthy(R[b])) !== (c !== 0)) pc += 1;
        else {
          R[a] = R[b];
          pc += 2;
        }
        break;
      case RegOp.CALL:
      case RegOp.PCALL:
      case RegOp.XPCALL:
      case RegOp.TAILCALL: {
        const fn = R[a];
        let callArgs: unknown[];
        let handler: unknown = fn;
        if (op === RegOp.XPCALL) {
          handler = R[a];
          const eh = R[a + 1];
          const nArg = b <= 2 ? 0 : b === 0 ? Math.max(0, top - a - 2) : b - 2;
          callArgs = [];
          for (let i = 0; i < nArg; i++) callArgs.push(R[a + 2 + i]);
          let rets: unknown[];
          try {
            rets = [true, ...callFn(handler, callArgs)];
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            if (typeof eh === "function") {
              try {
                rets = [false, ...callFn(eh, [msg])];
              } catch (err2) {
                rets = [false, err2 instanceof Error ? err2.message : String(err2)];
              }
            } else {
              rets = [false, msg];
            }
          }
          const nret = c === 0 ? rets.length : c - 1;
          for (let i = 0; i < nret; i++) R[a + i] = rets[i];
          if (c === 0) top = a + nret;
          pc += 1;
          break;
        }
        const nArg = b === 0 ? Math.max(0, top - a - 1) : b - 1;
        callArgs = [];
        for (let i = 0; i < nArg; i++) callArgs.push(R[a + 1 + i]);
        let rets: unknown[];
        if (op === RegOp.PCALL) {
          try {
            rets = [true, ...callFn(fn, callArgs)];
          } catch (err) {
            rets = [false, err instanceof Error ? err.message : String(err)];
          }
        } else {
          rets = callFn(fn, callArgs);
        }
        if (op === RegOp.TAILCALL) return { values: rets };
        const nret = c === 0 ? rets.length : c - 1;
        for (let i = 0; i < nret; i++) R[a + i] = rets[i];
        if (c === 0) top = a + rets.length;
        pc += 1;
        break;
      }
      case RegOp.RETURN: {
        const nret = b === 0 ? Math.max(0, top - a) : b - 1;
        const values: unknown[] = [];
        for (let i = 0; i < nret; i++) values.push(R[a + i]);
        return { values };
      }
      case RegOp.VARARG: {
        const n = b === 0 ? varargs.length : b - 1;
        for (let i = 0; i < n; i++) R[a + i] = varargs[i];
        if (b === 0) top = a + n;
        pc += 1;
        break;
      }
      case RegOp.CLOSURE: {
        const proto = chunk.protos?.[b];
        if (!proto) {
          R[a] = undefined;
        } else {
          const captured = (proto.upvalues ?? []).map((uv) => {
            if (uv[0] === 1) {
              let found = open.find((o) => o.reg === uv[1]);
              if (!found) {
                const cell = { v: R[uv[1]] };
                found = { cell, reg: uv[1], boxed: true };
                open.push(found);
                const reg = uv[1];
                Object.defineProperty(R, reg, {
                  configurable: true,
                  enumerable: true,
                  get: () => cell.v,
                  set: (v) => {
                    cell.v = v;
                  },
                });
              }
              return found;
            }
            return uvs[uv[1]] ?? { cell: { v: undefined } };
          });
          R[a] = (...inner: unknown[]) =>
            asMulti(interpretChunk(proto, env, inner, captured.map((x) => ({ cell: x.cell }))).values);
        }
        pc += 1;
        break;
      }
      case RegOp.GETUPVAL:
        R[a] = readUv(b);
        pc += 1;
        break;
      case RegOp.SETUPVAL:
        writeUv(b, R[a]);
        pc += 1;
        break;
      case RegOp.ITERPREP: {
        const it = R[a];
        if (typeof it === "function") {
          pc += 1;
          break;
        }
        const mt = it && typeof it === "object" ? (it as { __mt?: Record<string, unknown> }).__mt : undefined;
        const iter = mt && typeof mt.__iter === "function" ? mt.__iter : undefined;
        if (typeof iter === "function") {
          const got = callFn(iter, [it]);
          R[a] = got[0];
          R[a + 1] = got[1];
          R[a + 2] = got[2];
        } else if (it && typeof it === "object") {
          R[a] = env.globals.next;
          R[a + 1] = it;
          R[a + 2] = undefined;
        }
        pc += 1;
        break;
      }
      case RegOp.TFORLOOP: {
        const fn = R[a];
        const state = R[a + 1];
        const ctrl = R[a + 2];
        const got = callFn(fn, [state, ctrl]);
        for (let i = 0; i < c; i++) R[a + 3 + i] = got[i];
        if (got[0] !== undefined && got[0] !== null) {
          R[a + 2] = got[0];
          pc += 2;
        } else pc += 1;
        break;
      }
      case RegOp.FORPREP:
        R[a] = (Number(R[a]) || 0) - (Number(R[a + 2]) || 1);
        pc = pc + 1 + b;
        break;
      case RegOp.FORLOOP: {
        const step = Number(R[a + 2]) || 1;
        const idx = (Number(R[a]) || 0) + step;
        R[a] = idx;
        const lim = Number(R[a + 1]) || 0;
        if ((step >= 0 && idx <= lim) || (step < 0 && idx >= lim)) {
          R[a + 3] = idx;
          pc = pc + 1 + b;
        } else pc += 1;
        break;
      }
      case RegOp.SELF: {
        const o = R[b] as Record<string, unknown>;
        R[a + 1] = o;
        R[a] = o?.[rk(R, K, c) as keyof typeof o];
        pc += 1;
        break;
      }
      case RegOp.SETLIST: {
        const t = R[a] as Record<number, unknown>;
        const n = b === 0 ? Math.max(0, top - a) : b;
        for (let i = 1; i <= n; i++) t[(c - 1) * 50 + i] = R[a + i];
        pc += 1;
        break;
      }
      case RegOp.SUPER:
        pc += 1;
        break;
      default:
        pc += 1;
        break;
    }
  }
  return { values: [] };
}

function luaLen(v: unknown): number {
  if (typeof v === "string") return v.length;
  if (v && typeof v === "object") {
    let n = 0;
    const t = v as Record<number, unknown>;
    while (t[n + 1] !== undefined && t[n + 1] !== null) n++;
    return n;
  }
  return 0;
}
