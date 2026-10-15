/**
 * JS VIP SoA semantic simulator — mirrors emitHandlerBody in vip-soa-runtime.ts.
 * Runs RegBytecodeChunk with VIP+=1 semantics (no shuffle/encrypt). Used by goldens.
 * No stack VM. Nested protos + upvalue boxes supported.
 */
import { RK_OFFSET } from "../dist/vm/bytecode.js";

// Mirror RegOp const-enum (erased from JS)
export const Op = {
  NOP: 0, LOADK: 1, LOADNIL: 2, LOADBOOL: 3, MOVE: 4,
  GETGLOBAL: 5, SETGLOBAL: 6, GETTABLE: 7, SETTABLE: 8, NEWTABLE: 9,
  ADD: 10, SUB: 11, MUL: 12, DIV: 13, MOD: 14, POW: 15, IDIV: 16,
  UNM: 17, NOT: 18, LEN: 19, CONCAT: 20, JMP: 21,
  EQ: 22, LT: 23, LE: 24, TEST: 25, TESTSET: 26,
  CALL: 27, TAILCALL: 28, RETURN: 29, FORPREP: 30, FORLOOP: 31,
  TFORLOOP: 32, SETLIST: 33, CLOSURE: 34, VARARG: 35, SELF: 36,
  GETUPVAL: 37, SETUPVAL: 38, CLOSEUPVAL: 39, PCALL: 40, XPCALL: 41,
  ITERPREP: 42, LOADKX: 43, EXTRAARG: 44,
};

const STUB = new Set([
  Op.XPCALL, Op.LOADKX, Op.EXTRAARG,
]);

function len(x) {
  if (typeof x === "string") return x.length;
  if (Array.isArray(x) || (x && typeof x === "object")) {
    let n = 0;
    while (x[n + 1] !== undefined) n++;
    // Luau #: for array-like 1-based
    if (Array.isArray(x)) return x.length; // our tables are 1-based objects often
    let i = 1;
    while (x[i] !== undefined && x[i] !== null) i++;
    // count contiguous from 1
    i = 0;
    while (x[i + 1] !== undefined) i++;
    return i;
  }
  return 0;
}

function tableLen(t) {
  if (t == null) return 0;
  if (typeof t === "string") return t.length;
  let n = 0;
  while (Object.prototype.hasOwnProperty.call(t, n + 1) || t[n + 1] !== undefined) {
    if (t[n + 1] === undefined && !Object.prototype.hasOwnProperty.call(t, n + 1)) break;
    n++;
    if (n > 10000) break;
  }
  return n;
}

/**
 * @param {import('../dist/vm/bytecode.js').RegBytecodeChunk} chunk
 * @param {Record<string, any>} env
 * @param {any[]} upvalues boxes {1: storage, 2: index|null}
 * @param {any[]} args
 */
export function runVipSim(chunk, env = {}, upvalues = [], args = []) {
  const prints = [];
  const baseEnv = {
    print: (...xs) => {
      prints.push(xs.map(String).join("\t"));
      baseEnv._lastPrint = prints[prints.length - 1];
    },
    pcall: (f, ...a) => {
      try {
        const r = f(...a);
        const out = [true, r];
        out.__multi = true;
        return out;
      } catch (e) {
        const out = [false, e && e.message ? e.message : String(e)];
        out.__multi = true;
        return out;
      }
    },
    type: (x) => {
      if (x === null || x === undefined) return "nil";
      if (Array.isArray(x) || (typeof x === "object")) return "table";
      return typeof x;
    },
    tostring: (x) => (x === null || x === undefined ? "nil" : String(x)),
    pairs: (t) => {
      const keys = Object.keys(t).filter((k) => k !== "__mt");
      let i = 0;
      return function nextPair() {
        if (i >= keys.length) return [];
        const k = keys[i++];
        const kn = Number(k);
        const key = Number.isFinite(kn) && String(kn) === k ? kn : k;
        return [key, t[k]];
      };
    },
    next: (t, k) => {
      const keys = Object.keys(t).filter((x) => x !== "__mt");
      const pack = (kk, vv) => {
        const out = [kk, vv];
        out.__multi = true;
        return out;
      };
      if (k === undefined || k === null) {
        if (!keys.length) return [];
        const key = keys[0];
        const kn = Number(key);
        const kk = Number.isFinite(kn) && String(kn) === key ? kn : key;
        return pack(kk, t[key]);
      }
      const ks = String(k);
      const idx = keys.indexOf(ks);
      if (idx < 0 || idx + 1 >= keys.length) return [];
      const key = keys[idx + 1];
      const kn = Number(key);
      const kk = Number.isFinite(kn) && String(kn) === key ? kn : key;
      return pack(kk, t[key]);
    },
    getmetatable: (t) => (t && t.__mt) || null,
    setmetatable: (t, mt) => {
      if (t && typeof t === "object") t.__mt = mt || null;
      return t;
    },
    select: (n, ...rest) => {
      if (n === "#") return rest.length;
      return rest[n - 1];
    },
    unpack: (t, i = 1, j) => {
      const end = j ?? tableLen(t);
      const out = [];
      for (let x = i; x <= end; x++) out.push(t[x]);
      return out;
    },
    math: {
      floor: Math.floor,
      max: Math.max,
    },
    bit32: {
      band: (a, b) => (a & b) >>> 0,
      bxor: (a, b) => (a ^ b) >>> 0,
    },
    table: {
      create: () => ({}),
      unpack: (t, i, j) => {
        const end = j ?? tableLen(t);
        const out = [];
        for (let x = i ?? 1; x <= end; x++) out.push(t[x]);
        return out;
      },
    },
    ...env,
  };
  // wrap print capture if env overrides
  if (env.print) {
    const ep = env.print;
    baseEnv.print = (...xs) => {
      prints.push(xs.map(String).join("\t"));
      return ep(...xs);
    };
  }

  const result = runChunk(chunk, baseEnv, upvalues, args, prints);
  return { result, prints, env: baseEnv };
}

function runChunk(chunk, env, upvalues, args, prints) {
  const R = {};
  const nParams = chunk.nParams ?? 0;
  for (let i = 0; i < Math.min(args.length, nParams); i++) R[i + 1] = args[i];

  const openUVs = [];
  const K = chunk.K;
  const code = chunk.code;
  const protos = chunk.protos || [];
  let vip = 0; // 0-based instruction index
  let top = 0; // 1-based last live register (multi-ret), matches flat RegVM
  const nInstr = code.length / 4;

  const RK = (x) => {
    if (x >= RK_OFFSET) return K[x - RK_OFFSET];
    return R[x + 1];
  };

  const multi = (fn, argArr) => {
    const r = fn(...argArr);
    if (Array.isArray(r) && r.__multi) return r;
    if (r === undefined) return [];
    return [r];
  };

  while (vip < nInstr) {
    const i = vip * 4;
    const op = code[i] & 0xff;
    const a = code[i + 1] | 0;
    const b = code[i + 2] | 0;
    const c = code[i + 3] | 0;

    switch (op) {
      case Op.NOP:
      case Op.EXTRAARG:
        vip += 1;
        break;
      case Op.LOADK:
        R[a + 1] = K[b];
        vip += 1;
        break;
      case Op.LOADNIL:
        R[a + 1] = null;
        vip += 1;
        break;
      case Op.LOADBOOL:
        R[a + 1] = b !== 0;
        vip += c !== 0 ? 2 : 1;
        break;
      case Op.MOVE:
        R[a + 1] = R[b + 1];
        vip += 1;
        break;
      case Op.GETGLOBAL:
        R[a + 1] = env[K[b]];
        vip += 1;
        break;
      case Op.SETGLOBAL:
        env[K[b]] = R[a + 1];
        vip += 1;
        break;
      case Op.GETTABLE: {
        const tbl = R[b + 1];
        const key = RK(c);
        let v = tbl != null ? tbl[key] : undefined;
        if ((v === undefined || v === null) && tbl && tbl.__mt) {
          const idx = tbl.__mt.__index;
          if (idx && typeof idx === "object") v = idx[key];
          else if (typeof idx === "function") v = idx(tbl, key);
        }
        R[a + 1] = v === undefined ? null : v;
        vip += 1;
        break;
      }
      case Op.SETTABLE:
        R[a + 1][RK(b)] = RK(c);
        vip += 1;
        break;
      case Op.NEWTABLE:
        R[a + 1] = {};
        vip += 1;
        break;
      case Op.ADD:
        R[a + 1] = (RK(b) || 0) + (RK(c) || 0);
        vip += 1;
        break;
      case Op.SUB:
        R[a + 1] = (RK(b) || 0) - (RK(c) || 0);
        vip += 1;
        break;
      case Op.MUL:
        R[a + 1] = (RK(b) || 0) * (RK(c) || 0);
        vip += 1;
        break;
      case Op.DIV:
        R[a + 1] = (RK(b) || 0) / (RK(c) || 0);
        vip += 1;
        break;
      case Op.MOD:
        R[a + 1] = (RK(b) || 0) % (RK(c) || 0);
        vip += 1;
        break;
      case Op.POW:
        R[a + 1] = (RK(b) || 0) ** (RK(c) || 0);
        vip += 1;
        break;
      case Op.IDIV:
        R[a + 1] = Math.floor((RK(b) || 0) / (RK(c) || 1));
        vip += 1;
        break;
      case Op.UNM:
        R[a + 1] = -(R[b + 1] || 0);
        vip += 1;
        break;
      case Op.NOT:
        R[a + 1] = !R[b + 1];
        vip += 1;
        break;
      case Op.LEN: {
        const v = R[b + 1];
        R[a + 1] = typeof v === "string" ? v.length : tableLen(v);
        vip += 1;
        break;
      }
      case Op.CONCAT: {
        // R(A) := R(B).. ... ..R(C) inclusive — match Lua / RegCompiler / VIP SoA
        let s = "";
        for (let i = b; i <= c; i++) s += String(R[i + 1] ?? "nil");
        R[a + 1] = s;
        vip += 1;
        break;
      }
      case Op.JMP:
        vip = vip + 1 + b;
        break;
      case Op.EQ:
        vip += (RK(b) === RK(c)) === (a === 0) ? 1 : 2;
        break;
      case Op.LT:
        vip += ((RK(b) || 0) < (RK(c) || 0)) === (a === 0) ? 1 : 2;
        break;
      case Op.LE:
        vip += ((RK(b) || 0) <= (RK(c) || 0)) === (a === 0) ? 1 : 2;
        break;
      case Op.TEST:
        vip += (!R[a + 1]) === (c !== 0) ? 1 : 2;
        break;
      case Op.TESTSET:
        if ((!R[b + 1]) === (c !== 0)) vip += 1;
        else {
          R[a + 1] = R[b + 1];
          vip += 2;
        }
        break;
      case Op.CALL: {
        const f = R[a + 1];
        const n = b === 0 ? Math.max(0, (top || tableLen(R)) - a - 1) : b - 1;
        const callArgs = [];
        for (let j = 1; j <= n; j++) callArgs.push(R[a + 1 + j]);
        if (typeof f !== "function") throw new Error(`CALL non-function at vip=${vip} a=${a}`);
        const raw = f(...callArgs);
        const rets = Array.isArray(raw) && raw.__multi ? raw : raw === undefined ? [] : [raw];
        const nr = c === 0 ? rets.length : c - 1;
        for (let j = 1; j <= nr; j++) R[a + j] = rets[j - 1];
        if (c === 0) top = a + nr;
        vip += 1;
        break;
      }
      case Op.TAILCALL: {
        const f = R[a + 1];
        const n = b === 0 ? Math.max(0, (top || tableLen(R)) - a - 1) : b - 1;
        const callArgs = [];
        for (let j = 1; j <= n; j++) callArgs.push(R[a + 1 + j]);
        return f(...callArgs);
      }
      case Op.RETURN: {
        const n = b === 0 ? Math.max(0, (top || tableLen(R)) - a) : b - 1;
        const out = [];
        for (let j = 1; j <= n; j++) out.push(R[a + j]);
        if (out.length <= 1) return out[0];
        out.__multi = true;
        return out;
      }
      case Op.FORPREP: {
        const idx = (R[a + 1] || 0) - (R[a + 3] || 1);
        R[a + 1] = idx;
        vip = vip + 1 + b;
        break;
      }
      case Op.FORLOOP: {
        const step = R[a + 3] || 1;
        const idx = (R[a + 1] || 0) + step;
        R[a + 1] = idx;
        const lim = R[a + 2] || 0;
        if ((step >= 0 && idx <= lim) || (step < 0 && idx >= lim)) {
          R[a + 4] = idx;
          vip = vip + 1 + b;
        } else vip += 1;
        break;
      }
      case Op.SELF: {
        const o = R[b + 1];
        R[a + 2] = o;
        R[a + 1] = o[RK(c)];
        vip += 1;
        break;
      }
      case Op.VARARG: {
        const n = b === 0 ? 0 : b - 1;
        for (let j = 0; j < n; j++) R[a + j] = null;
        vip += 1;
        break;
      }
      case Op.PCALL: {
        const f = R[a + 1];
        const n = b === 0 ? Math.max(0, tableLen(R) - a) : b - 1;
        const callArgs = [];
        for (let j = 1; j <= n; j++) callArgs.push(R[a + 1 + j]);
        try {
          const r = f(...callArgs);
          R[a + 1] = true;
          R[a + 2] = r;
        } catch (e) {
          R[a + 1] = false;
          R[a + 2] = e && e.message ? e.message : String(e);
        }
        vip += 1;
        break;
      }
      case Op.SETLIST: {
        const t = R[a + 1];
        const n = b === 0 ? Math.max(0, tableLen(R) - a) : b;
        for (let j = 1; j <= n; j++) t[(c - 1) * 50 + j] = R[a + j];
        vip += 1;
        break;
      }
      case Op.GETUPVAL: {
        const box = upvalues[b];
        if (!box) throw new Error(`GETUPVAL missing uv ${b}`);
        R[a + 1] = box[2] != null ? box[1][box[2]] : box[1];
        vip += 1;
        break;
      }
      case Op.SETUPVAL: {
        const box = upvalues[b];
        if (!box) throw new Error(`SETUPVAL missing uv ${b}`);
        if (box[2] != null) box[1][box[2]] = R[a + 1];
        else box[1] = R[a + 1];
        vip += 1;
        break;
      }
      case Op.CLOSEUPVAL: {
        const kept = [];
        for (const box of openUVs) {
          if (box[2] != null && box[2] >= a + 1) {
            box[1] = box[1][box[2]];
            box[2] = null;
          } else kept.push(box);
        }
        openUVs.length = 0;
        for (const x of kept) openUVs.push(x);
        vip += 1;
        break;
      }
      case Op.CLOSURE: {
        const proto = protos[b];
        if (!proto) {
          R[a + 1] = null;
          vip += 1;
          break;
        }
        const nU = [];
        const uds = proto.upvalues || [];
        for (let ui = 0; ui < uds.length; ui++) {
          const [isLocal, index] = uds[ui];
          if (isLocal === 1) {
            let box = openUVs.find((x) => x[2] === index + 1);
            if (!box) {
              box = { 1: R, 2: index + 1 };
              openUVs.push(box);
            }
            nU[ui] = box;
          } else {
            nU[ui] = upvalues[index];
          }
        }
        R[a + 1] = (...callArgs) =>
          runChunk(proto, env, nU, callArgs, prints);
        vip += 1;
        break;
      }
      case Op.ITERPREP: {
        const it = R[a + 1];
        if (it && typeof it === "object" && typeof it !== "function") {
          const mt = it.__mt;
          if (mt && typeof mt.__iter === "function") {
            R[a + 1] = mt.__iter(it);
          } else {
            R[a + 1] = env.next;
            R[a + 2] = it;
            R[a + 3] = null;
          }
        }
        vip += 1;
        break;
      }
      case Op.TFORLOOP: {
        const f = R[a + 1];
        const s = R[a + 2];
        const v = R[a + 3];
        let r = f(s, v);
        if (!Array.isArray(r)) r = r === undefined || r === null ? [] : [r];
        // if next returns [k,v] as array from our next()
        for (let j = 1; j <= c; j++) R[a + 3 + j] = r[j - 1];
        if (r[0] != null) {
          R[a + 3] = r[0];
          vip += 2;
        } else vip += 1;
        break;
      }
      default:
        if (STUB.has(op) || op >= 45) {
          throw new Error(`EP VIP stub: op=${op} at vip=${vip}`);
        }
        throw new Error(`unknown op ${op} at vip=${vip}`);
    }
  }
  return undefined;
}

/** Collect semantic ops used in chunk tree */
export function collectOps(chunk, set = new Set()) {
  for (let i = 0; i + 3 < chunk.code.length; i += 4) set.add(chunk.code[i] & 0xff);
  if (chunk.protos) for (const p of chunk.protos) collectOps(p, set);
  return set;
}

export function opsSupported(chunk) {
  const used = collectOps(chunk);
  const unsupported = [];
  for (const op of used) {
    if (op >= 45 || STUB.has(op)) unsupported.push(op);
  }
  return { used, unsupported, ok: unsupported.length === 0 };
}
