/**
 * Reference executors. Each family has its own state and dispatch.
 * Host helpers (calls, tables, upvalues) are shared; the instruction loops are not.
 */
import { BR, FIRE, PORT } from "./model.js";
import type { LoweredProto } from "./model.js";
import { extraBackend } from "./registry.js";

// Lua runtime values are dynamically typed; this alias localizes that fact.
type V = any;

export interface LTable { __t: true; m: Map<V, V>; }
export interface LClosure { __cl: true; proto: LoweredProto; ups: UpCell[]; }
export interface LMulti { __m: true; v: V[]; }

interface UpCell { open: boolean; reg: number; frame: Frame; v: V; }
interface Frame {
    L: V[];
    top: number;
    va: V[];
    open: Map<number, UpCell>;
    ups: UpCell[];
    proto: LoweredProto;
}

type Env = Record<string, V>;
interface Gas { n: number; }

const GAS = 2_000_000;

export function truth(v: V): boolean {
    return v !== null && v !== undefined && v !== false;
}

export function newTable(): LTable {
    return { __t: true, m: new Map<V, V>() };
}

export function multi(values: V[]): LMulti {
    return { __m: true, v: values };
}

function isNil(v: V): boolean {
    return v === null || v === undefined;
}

function bin(op: string, x: V, y: V): V {
    if (op === "ADD") return x + y;
    if (op === "SUB") return x - y;
    if (op === "MUL") return x * y;
    if (op === "DIV") return x / y;
    if (op === "MOD") return x - Math.floor(x / y) * y;
    if (op === "POW") return x ** y;
    if (op === "IDIV") return Math.floor(x / y);
    throw new Error(op);
}

function asStr(v: V): string {
    if (typeof v === "number") return Object.is(v, -0) ? "0" : String(v);
    if (typeof v === "string") return v;
    throw new Error("attempt to concatenate a non-string");
}

function cat(a: V, b: V): string {
    return asStr(a) + asStr(b);
}

function llen(v: V): number {
    if (typeof v === "string") return v.length;
    if (v && v.__t) {
        let n = 0;
        while (v.m.has(n + 1)) n++;
        return n;
    }
    throw new Error("attempt to get length");
}

function same(a: V, b: V): boolean {
    if (isNil(a) && isNil(b)) return true;
    return a === b;
}

function cmp(op: string, x: V, y: V): boolean {
    if (op === "EQ") return same(x, y);
    if (typeof x === "number" && typeof y === "number")
        return op === "LT" ? x < y : x <= y;
    if (typeof x === "string" && typeof y === "string")
        return op === "LT" ? x < y : x <= y;
    throw new Error("attempt to compare");
}

function tget(t: V, k: V): V {
    if (!t || !t.__t) throw new Error("attempt to index");
    return t.m.has(k) ? t.m.get(k) : null;
}

function tset(t: V, k: V, v: V): void {
    if (!t || !t.__t) throw new Error("attempt to index");
    if (isNil(k)) throw new Error("table index is nil");
    if (isNil(v)) t.m.delete(k);
    else t.m.set(k, v);
}

function gget(env: Env, name: V): V {
    if (env && Object.prototype.hasOwnProperty.call(env, name)) return env[name];
    return null;
}

function gset(env: Env, name: V, v: V): void {
    env[name] = v;
}

function kget(K: V[], i: number): V {
    const v = K[i];
    return v === undefined ? null : v;
}

function lget(L: V[], i: number): V {
    const v = L[i];
    return v === undefined ? null : v;
}

function uvGet(cell: UpCell | undefined): V {
    if (!cell) return null;
    if (cell.open) return lget(cell.frame.L, cell.reg);
    return cell.v ?? null;
}

function uvSet(cell: UpCell, val: V): void {
    if (cell.open) cell.frame.L[cell.reg] = val;
    else cell.v = val;
}

function closeUp(frame: Frame, a: number): void {
    for (const reg of [...frame.open.keys()]) {
        if (reg >= a) {
            const cell = frame.open.get(reg)!;
            cell.v = lget(frame.L, reg);
            cell.open = false;
            frame.open.delete(reg);
        }
    }
}

function capture(frame: Frame, proto: LoweredProto, index: number): LClosure {
    const child = proto.protos[index];
    if (!child) throw new Error("bad closure proto");
    const ups: UpCell[] = [];
    for (const [isLocal, idx] of child.upvalues) {
        if (isLocal) {
            let cell = frame.open.get(idx);
            if (!cell) {
                cell = { open: true, reg: idx, frame, v: null };
                frame.open.set(idx, cell);
            }
            ups.push(cell);
        }
        else {
            ups.push(frame.ups[idx]);
        }
    }
    return { __cl: true, proto: child, ups };
}

function makeFrame(proto: LoweredProto, args: V[], ups: UpCell[]): Frame {
    const L: V[] = [];
    const n = proto.nParams | 0;
    for (let i = 0; i < n; i++)
        L[i] = i < args.length ? args[i] : null;
    return { L, top: n, va: args.slice(n), open: new Map<number, UpCell>(), ups: ups || [], proto };
}

function invoke(fn: V, args: V[], env: Env, gas: Gas): V[] {
    if (fn && fn.__cl)
        return run(fn.proto, args, fn.ups, env, gas);
    if (typeof fn === "function") {
        const r = fn(...args);
        if (r && r.__m) return r.v;
        if (r === undefined) return [];
        return [r];
    }
    throw new Error("attempt to call a nil value");
}

function place(frame: Frame, dest: number, c: number, rets: V[]): void {
    const n = c === 0 ? rets.length : Math.max(0, c - 1);
    for (let i = 0; i < n; i++)
        frame.L[dest + i] = i < rets.length ? rets[i] : null;
    frame.top = dest + n;
}

function callLocals(frame: Frame, base: number, b: number, c: number, env: Env, gas: Gas): void {
    const nargs = b === 0 ? frame.top - (base + 1) : b - 1;
    const args: V[] = [];
    for (let i = 0; i < nargs; i++)
        args.push(lget(frame.L, base + 1 + i));
    const rets = invoke(lget(frame.L, base), args, env, gas);
    place(frame, base, c, rets);
}

function takeRet(frame: Frame, a: number, b: number, open: boolean): V[] {
    const n = open ? frame.top - a : Math.max(0, b - 1);
    const out: V[] = [];
    for (let i = 0; i < n; i++)
        out.push(lget(frame.L, a + i));
    return out;
}

function doVarg(frame: Frame, dest: number, b: number): void {
    const n = b === 0 ? frame.va.length : Math.max(0, b - 1);
    for (let i = 0; i < n; i++)
        frame.L[dest + i] = i < frame.va.length ? frame.va[i] : null;
    frame.top = dest + n;
}

function doSetList(frame: Frame, tableReg: number, start: number, bMode: number): void {
    const t = lget(frame.L, tableReg);
    const from = tableReg + 1;
    const n = bMode === 0 ? frame.top - from : bMode;
    for (let i = 0; i < n; i++)
        tset(t, start + i, lget(frame.L, from + i));
}

function doIprep(frame: Frame, a: number, env: Env): void {
    const it = lget(frame.L, a);
    if (typeof it === "function" || (it && it.__cl))
        return;
    if (it && it.__t) {
        frame.L[a] = env.next ?? null;
        frame.L[a + 1] = it;
        frame.L[a + 2] = null;
    }
}

function doTfor(frame: Frame, base: number, nvars: number, env: Env, gas: Gas): boolean {
    const rets = invoke(lget(frame.L, base), [lget(frame.L, base + 1), lget(frame.L, base + 2)], env, gas);
    for (let i = 0; i < nvars; i++)
        frame.L[base + 3 + i] = i < rets.length ? rets[i] : null;
    const first = rets.length ? rets[0] : null;
    if (!isNil(first)) {
        frame.L[base + 2] = first;
        return true;
    }
    return false;
}

function bump(gas: Gas): void {
    if (--gas.n < 0)
        throw new Error("vm step limit");
}

export function run(proto: LoweredProto, args: V[] = [], ups: UpCell[] = [], env: Env = {}, gas: Gas = { n: GAS }): V[] {
    const extra = extraBackend(proto.family);
    if (extra) {
        if (typeof extra.exec !== "function")
            throw new Error(`no executor for ${proto.family}`);
        return extra.exec(proto, args, ups, env, gas) as V[];
    }
    if (proto.family === "register") return runRegister(proto, args, ups, env, gas);
    if (proto.family === "stack") return runStack(proto, args, ups, env, gas);
    if (proto.family === "accumulator") return runAcc(proto, args, ups, env, gas);
    if (proto.family === "hybrid") return runHybrid(proto, args, ups, env, gas);
    if (proto.family === "custom") return runCustom(proto, args, ups, env, gas);
    throw new Error(`no executor for ${proto.family}`);
}

function rkget(L: V[], K: V[], x: number): V {
    if ((x | 0) >= 256) return kget(K, (x | 0) - 256);
    return lget(L, x | 0);
}

/** Triadic register file. ADD writes rA from rB and rC. Not the Aether stack. */
function runRegister(proto: LoweredProto, args: V[], ups: UpCell[], env: Env, gas: Gas): V[] {
    const frame = makeFrame(proto, args, ups);
    const { L } = frame;
    const K = proto.K as V[];
    let pc = 0;
    const code = proto.code;
    while (pc >= 0 && pc < code.length) {
        bump(gas);
        const ins = code[pc];
        const o = (ins.op as number) | 0;
        const a = ins.a | 0;
        const b = ins.b | 0;
        const c = ins.c | 0;
        if (o === 0) pc++;
        else if (o === 1) { L[a] = kget(K, b); pc++; }
        else if (o === 2) {
            for (let i = 0; i <= b; i++) L[a + i] = null;
            pc++;
        }
        else if (o === 3) { L[a] = b !== 0; pc += c ? 2 : 1; }
        else if (o === 4) { L[a] = lget(L, b); pc++; }
        else if (o === 5) { L[a] = gget(env, kget(K, b)); pc++; }
        else if (o === 6) { gset(env, kget(K, b), lget(L, a)); pc++; }
        else if (o === 7) { L[a] = tget(lget(L, b), rkget(L, K, c)); pc++; }
        else if (o === 8) { tset(lget(L, a), rkget(L, K, b), rkget(L, K, c)); pc++; }
        else if (o === 9) { L[a] = newTable(); pc++; }
        else if (o >= 10 && o <= 16) {
            const op = ["ADD", "SUB", "MUL", "DIV", "MOD", "POW", "IDIV"][o - 10];
            L[a] = bin(op, rkget(L, K, b), rkget(L, K, c));
            pc++;
        }
        else if (o === 17) { L[a] = -lget(L, b); pc++; }
        else if (o === 18) { L[a] = !truth(lget(L, b)); pc++; }
        else if (o === 19) { L[a] = llen(lget(L, b)); pc++; }
        else if (o === 20) {
            let s = lget(L, b);
            for (let r = b + 1; r <= c; r++) s = cat(s, lget(L, r));
            L[a] = s;
            pc++;
        }
        else if (o === 21) pc = pc + 1 + b;
        else if (o === 22 || o === 23 || o === 24) {
            const op = o === 22 ? "EQ" : o === 23 ? "LT" : "LE";
            const hit = cmp(op, rkget(L, K, b), rkget(L, K, c));
            pc += hit === (a === 0) ? 2 : 1;
        }
        else if (o === 25) {
            const hit = truth(lget(L, a));
            pc += (c === 0 ? hit : !hit) ? 2 : 1;
        }
        else if (o === 26) {
            const falsy = !truth(lget(L, b));
            if (falsy !== (c !== 0)) pc++;
            else { L[a] = lget(L, b); pc += 2; }
        }
        else if (o === 27 || o === 28) {
            const nArg = b === 0 ? Math.max(0, frame.top - a - 1) : b - 1;
            const callArgs: V[] = [];
            for (let i = 0; i < nArg; i++) callArgs.push(lget(L, a + 1 + i));
            const rets = invoke(lget(L, a), callArgs, env, gas);
            const nret = c === 0 ? rets.length : Math.max(0, c - 1);
            for (let i = 0; i < nret; i++) L[a + i] = i < rets.length ? rets[i] : null;
            if (c === 0) frame.top = a + rets.length;
            pc++;
        }
        else if (o === 29) {
            const nret = b === 0 ? Math.max(0, frame.top - a) : Math.max(0, b - 1);
            const values: V[] = [];
            for (let i = 0; i < nret; i++) values.push(lget(L, a + i));
            return values;
        }
        else if (o === 30) {
            L[a] = lget(L, a) - lget(L, a + 2);
            pc = pc + 1 + b;
        }
        else if (o === 31) {
            const step = lget(L, a + 2);
            const idx = lget(L, a) + step;
            L[a] = idx;
            const lim = lget(L, a + 1);
            if ((step >= 0 && idx <= lim) || (step < 0 && idx >= lim)) {
                L[a + 3] = idx;
                pc = pc + 1 + b;
            }
            else pc++;
        }
        else if (o === 32) {
            if (doTfor(frame, a, c, env, gas)) pc += 2;
            else pc++;
        }
        else if (o === 33) {
            const t = lget(L, a);
            const from = a + 1;
            const n = b === 0 ? Math.max(0, frame.top - from) : b;
            for (let i = 0; i < n; i++)
                tset(t, c + i, lget(L, from + i));
            pc++;
        }
        else if (o === 34) { L[a] = capture(frame, proto, b); pc++; }
        else if (o === 35) {
            const n = b === 0 ? frame.va.length : Math.max(0, b - 1);
            for (let i = 0; i < n; i++) L[a + i] = i < frame.va.length ? frame.va[i] : null;
            if (b === 0) frame.top = a + n;
            pc++;
        }
        else if (o === 36) {
            const obj = lget(L, b);
            L[a + 1] = obj;
            L[a] = tget(obj, rkget(L, K, c));
            pc++;
        }
        else if (o === 37) { L[a] = uvGet(frame.ups[b]); pc++; }
        else if (o === 38) { uvSet(frame.ups[b], lget(L, a)); pc++; }
        else if (o === 39) { closeUp(frame, a); pc++; }
        else if (o === 42) { doIprep(frame, a, env); pc++; }
        else throw new Error("register op " + o);
    }
    return [];
}

function runStack(proto: LoweredProto, args: V[], ups: UpCell[], env: Env, gas: Gas): V[] {
    const frame = makeFrame(proto, args, ups);
    const { L } = frame;
    const K = proto.K as V[];
    const S: V[] = [];
    let sp = 0;
    let pc = 0;
    const code = proto.code;
    const push = (v: V) => { S[sp++] = v; };
    const pop = (): V => {
        if (sp <= 0) throw new Error("operand stack underflow");
        return S[--sp];
    };
    while (pc >= 0 && pc < code.length) {
        bump(gas);
        const ins = code[pc];
        const o = ins.op as string;
        if (o === "S_PUSHK") { push(kget(K, ins.a)); pc++; }
        else if (o === "S_PUSHNIL") { push(null); pc++; }
        else if (o === "S_PUSHB") { push(ins.a ? true : false); pc++; }
        else if (o === "S_PUSHI") { push(ins.a); pc++; }
        else if (o === "S_PUSHT") { push(newTable()); pc++; }
        else if (o === "S_LOAD") { push(lget(L, ins.a)); pc++; }
        else if (o === "S_STORE") { L[ins.a] = pop(); pc++; }
        else if (o === "S_ADD" || o === "S_SUB" || o === "S_MUL" || o === "S_DIV" || o === "S_MOD" || o === "S_POW" || o === "S_IDIV") {
            const r = pop(); const l = pop();
            push(bin(o.slice(2), l, r)); pc++;
        }
        else if (o === "S_UNM") { push(-pop()); pc++; }
        else if (o === "S_NOT") { push(!truth(pop())); pc++; }
        else if (o === "S_LEN") { push(llen(pop())); pc++; }
        else if (o === "S_CAT") {
            const n = ins.a;
            const parts: V[] = [];
            for (let i = 0; i < n; i++) parts.push(pop());
            parts.reverse();
            let s = asStr(parts[0]);
            for (let i = 1; i < parts.length; i++) s = cat(s, parts[i]);
            push(s); pc++;
        }
        else if (o === "S_EQ" || o === "S_LT" || o === "S_LE") {
            const r = pop(); const l = pop();
            push(cmp(o.slice(2), l, r)); pc++;
        }
        else if (o === "S_JMP") pc = pc + 1 + ins.a;
        else if (o === "S_JMPT") pc = truth(pop()) ? pc + 1 + ins.a : pc + 1;
        else if (o === "S_JMPF") pc = !truth(pop()) ? pc + 1 + ins.a : pc + 1;
        else if (o === "S_GETG") { push(gget(env, pop())); pc++; }
        else if (o === "S_SETG") { const name = pop(); const val = pop(); gset(env, name, val); pc++; }
        else if (o === "S_GETT") { const k = pop(); const t = pop(); push(tget(t, k)); pc++; }
        else if (o === "S_SETT") { const v = pop(); const k = pop(); const t = pop(); tset(t, k, v); pc++; }
        else if (o === "S_CALLN") {
            const nargs = ins.b;
            const argsV: V[] = [];
            for (let i = 0; i < nargs; i++) argsV.push(pop());
            argsV.reverse();
            const fn = pop();
            place(frame, ins.a, ins.c, invoke(fn, argsV, env, gas));
            pc++;
        }
        else if (o === "S_CALLV") { callLocals(frame, ins.a, 0, ins.b, env, gas); pc++; }
        else if (o === "S_RET") return takeRet(frame, ins.a, ins.b, false);
        else if (o === "S_RETV") return takeRet(frame, ins.a, 0, true);
        else if (o === "S_GETU") { push(uvGet(frame.ups[ins.a])); pc++; }
        else if (o === "S_SETU") { uvSet(frame.ups[ins.a], pop()); pc++; }
        else if (o === "S_CLSR") { push(capture(frame, proto, ins.a)); pc++; }
        else if (o === "S_CLOSE") { closeUp(frame, ins.a); pc++; }
        else if (o === "S_VARG") { doVarg(frame, ins.a, ins.b); pc++; }
        else if (o === "S_SETL") { doSetList(frame, ins.a, ins.b, ins.c); pc++; }
        else if (o === "S_TFOR") pc = doTfor(frame, ins.a, ins.b, env, gas) ? pc + 1 + ins.c : pc + 1;
        else if (o === "S_IPREP") { doIprep(frame, ins.a, env); pc++; }
        else throw new Error("stack op " + o);
    }
    return [];
}

function runAcc(proto: LoweredProto, args: V[], ups: UpCell[], env: Env, gas: Gas): V[] {
    const frame = makeFrame(proto, args, ups);
    const { L } = frame;
    const K = proto.K as V[];
    let acc: V = null;
    let pc = 0;
    const code = proto.code;
    while (pc >= 0 && pc < code.length) {
        bump(gas);
        const ins = code[pc];
        const o = ins.op as string;
        const bank = accBank(o);
        if (bank === 0) {
            if (o === "A_LD") acc = lget(L, ins.a);
            else if (o === "A_ST") L[ins.a] = acc;
            else if (o === "A_LDI") acc = kget(K, ins.a);
            else if (o === "A_LDNIL") acc = null;
            else if (o === "A_LDB") acc = ins.a ? true : false;
            else if (o === "A_LDT") acc = newTable();
            else if (o === "A_IMM") acc = ins.a;
            else throw new Error("acc mem " + o);
            pc++;
        }
        else if (bank === 1) {
            if (o === "A_ADD") acc = bin("ADD", acc, lget(L, ins.a));
            else if (o === "A_ADDK") acc = bin("ADD", acc, kget(K, ins.a));
            else if (o === "A_SUB") acc = bin("SUB", acc, lget(L, ins.a));
            else if (o === "A_SUBK") acc = bin("SUB", acc, kget(K, ins.a));
            else if (o === "A_MUL") acc = bin("MUL", acc, lget(L, ins.a));
            else if (o === "A_MULK") acc = bin("MUL", acc, kget(K, ins.a));
            else if (o === "A_DIV") acc = bin("DIV", acc, lget(L, ins.a));
            else if (o === "A_DIVK") acc = bin("DIV", acc, kget(K, ins.a));
            else if (o === "A_MOD") acc = bin("MOD", acc, lget(L, ins.a));
            else if (o === "A_MODK") acc = bin("MOD", acc, kget(K, ins.a));
            else if (o === "A_POW") acc = bin("POW", acc, lget(L, ins.a));
            else if (o === "A_POWK") acc = bin("POW", acc, kget(K, ins.a));
            else if (o === "A_IDIV") acc = bin("IDIV", acc, lget(L, ins.a));
            else if (o === "A_IDIVK") acc = bin("IDIV", acc, kget(K, ins.a));
            else if (o === "A_UNM") acc = -acc;
            else if (o === "A_NOT") acc = !truth(acc);
            else throw new Error("acc arith " + o);
            pc++;
        }
        else if (bank === 2) {
            if (o === "A_JMP") { pc = pc + 1 + ins.a; continue; }
            if (o === "A_JMPT") { pc = truth(acc) ? pc + 1 + ins.a : pc + 1; continue; }
            if (o === "A_JMPF") { pc = !truth(acc) ? pc + 1 + ins.a : pc + 1; continue; }
            if (o === "A_CMPEQ") acc = cmp("EQ", acc, lget(L, ins.a));
            else if (o === "A_CMPEQK") acc = cmp("EQ", acc, kget(K, ins.a));
            else if (o === "A_CMPLT") acc = cmp("LT", acc, lget(L, ins.a));
            else if (o === "A_CMPLTK") acc = cmp("LT", acc, kget(K, ins.a));
            else if (o === "A_CMPLE") acc = cmp("LE", acc, lget(L, ins.a));
            else if (o === "A_CMPLEK") acc = cmp("LE", acc, kget(K, ins.a));
            else if (o === "A_CMPLTI") acc = cmp("LT", acc, ins.a);
            else if (o === "A_LEN") acc = llen(acc);
            else if (o === "A_CAT") acc = cat(acc, lget(L, ins.a));
            else if (o === "A_CATK") acc = cat(acc, kget(K, ins.a));
            else throw new Error("acc ctrl " + o);
            pc++;
        }
        else {
            if (o === "A_RET") return takeRet(frame, ins.a, ins.b, false);
            if (o === "A_RETV") return takeRet(frame, ins.a, 0, true);
            if (o === "A_CALL") { callLocals(frame, ins.a, ins.b, ins.c, env, gas); pc++; }
            else if (o === "A_CALLV") { callLocals(frame, ins.a, 0, ins.c, env, gas); pc++; }
            else if (o === "A_GETG") { acc = gget(env, acc); pc++; }
            else if (o === "A_SETG") { gset(env, kget(K, ins.a), acc); pc++; }
            else if (o === "A_GETT") { acc = tget(lget(L, ins.a), lget(L, ins.b)); pc++; }
            else if (o === "A_GETTK") { acc = tget(lget(L, ins.a), kget(K, ins.b)); pc++; }
            else if (o === "A_SETT") { tset(lget(L, ins.a), lget(L, ins.b), acc); pc++; }
            else if (o === "A_SETTK") { tset(lget(L, ins.a), kget(K, ins.b), acc); pc++; }
            else if (o === "A_GETU") { acc = uvGet(frame.ups[ins.a]); pc++; }
            else if (o === "A_SETU") { uvSet(frame.ups[ins.a], acc); pc++; }
            else if (o === "A_CLSR") { acc = capture(frame, proto, ins.a); pc++; }
            else if (o === "A_CLOSE") { closeUp(frame, ins.a); pc++; }
            else if (o === "A_VARG") { doVarg(frame, ins.a, ins.b); pc++; }
            else if (o === "A_SETL") { doSetList(frame, ins.a, ins.b, ins.c); pc++; }
            else if (o === "A_TFOR") pc = doTfor(frame, ins.a, ins.b, env, gas) ? pc + 1 + ins.c : pc + 1;
            else if (o === "A_IPREP") { doIprep(frame, ins.a, env); pc++; }
            else throw new Error("acc obj " + o);
        }
    }
    return [];
}

function accBank(op: string): number {
    if (op === "A_LD" || op === "A_ST" || op === "A_LDI" || op === "A_LDNIL" || op === "A_LDB" || op === "A_LDT" || op === "A_IMM")
        return 0;
    if (op.startsWith("A_ADD") || op.startsWith("A_SUB") || op.startsWith("A_MUL") || op.startsWith("A_DIV") ||
        op.startsWith("A_MOD") || op.startsWith("A_POW") || op.startsWith("A_IDIV") || op === "A_UNM" || op === "A_NOT")
        return 1;
    if (op === "A_JMP" || op === "A_JMPT" || op === "A_JMPF" || op.startsWith("A_CMP") || op === "A_LEN" || op === "A_CAT" || op === "A_CATK")
        return 2;
    return 3;
}

function runHybrid(proto: LoweredProto, args: V[], ups: UpCell[], env: Env, gas: Gas): V[] {
    const frame = makeFrame(proto, args, ups);
    const R = frame.L;
    const K = proto.K as V[];
    const stk: V[] = [];
    let sp = 0;
    let pc = 0;
    const code = proto.code;
    const push = (v: V) => { stk[sp++] = v; };
    const pop = (): V => {
        if (sp <= 0) throw new Error("hybrid stack underflow");
        return stk[--sp];
    };
    while (pc >= 0 && pc < code.length) {
        bump(gas);
        const ins = code[pc];
        const o = ins.op as string;
        const fence = o.startsWith("H_S") ? 1 : o.startsWith("H_JMP") ? 2 : 0;
        if (fence === 0) {
            if (o === "H_RMOVE") R[ins.a] = lget(R, ins.b);
            else if (o === "H_RLOADK") R[ins.a] = kget(K, ins.b);
            else if (o === "H_RLOADN") R[ins.a] = null;
            else if (o === "H_RLOADB") R[ins.a] = ins.b ? true : false;
            else if (o === "H_RGETG") R[ins.a] = gget(env, kget(K, ins.b));
            else if (o === "H_RSETG") gset(env, kget(K, ins.b), lget(R, ins.a));
            else if (o === "H_RGETU") R[ins.a] = uvGet(frame.ups[ins.b]);
            else if (o === "H_RSETU") uvSet(frame.ups[ins.b], lget(R, ins.a));
            else if (o === "H_RCLSR") R[ins.a] = capture(frame, proto, ins.b);
            else if (o === "H_RCALL") callLocals(frame, ins.a, ins.b, ins.c, env, gas);
            else if (o === "H_RCALLV") callLocals(frame, ins.a, 0, ins.c, env, gas);
            else if (o === "H_RRET") return takeRet(frame, ins.a, ins.b, false);
            else if (o === "H_RRETV") return takeRet(frame, ins.a, 0, true);
            else if (o === "H_RVARG") doVarg(frame, ins.a, ins.b);
            else if (o === "H_RSETL") doSetList(frame, ins.a, ins.b, ins.c);
            else if (o === "H_RCLOSE") closeUp(frame, ins.a);
            else if (o === "H_RTFOR") { pc = doTfor(frame, ins.a, ins.b, env, gas) ? pc + 1 + ins.c : pc + 1; continue; }
            else if (o === "H_RIPREP") { doIprep(frame, ins.a, env); pc++; continue; }
            else throw new Error("hybrid reg " + o);
            pc++;
        }
        else if (fence === 2) {
            if (o === "H_JMP") pc = pc + 1 + ins.a;
            else if (o === "H_JMPT") pc = truth(pop()) ? pc + 1 + ins.a : pc + 1;
            else if (o === "H_JMPF") pc = !truth(pop()) ? pc + 1 + ins.a : pc + 1;
            else throw new Error("hybrid jmp " + o);
        }
        else {
            if (o === "H_SPUSH") push(lget(R, ins.a));
            else if (o === "H_SPUSHK") push(kget(K, ins.a));
            else if (o === "H_SPUSHI") push(ins.a);
            else if (o === "H_SPUSHB") push(ins.a ? true : false);
            else if (o === "H_SPUSHT") push(newTable());
            else if (o === "H_SPOP") R[ins.a] = pop();
            else if (o === "H_SADD" || o === "H_SSUB" || o === "H_SMUL" || o === "H_SDIV" || o === "H_SMOD" || o === "H_SPOW" || o === "H_SIDIV") {
                const r = pop(); const l = pop();
                push(bin(o.slice(3), l, r));
            }
            else if (o === "H_SUNM") push(-pop());
            else if (o === "H_SNOT") push(!truth(pop()));
            else if (o === "H_SLEN") push(llen(pop()));
            else if (o === "H_SCAT") {
                const n = ins.a;
                const parts: V[] = [];
                for (let i = 0; i < n; i++) parts.push(pop());
                parts.reverse();
                let s = asStr(parts[0]);
                for (let i = 1; i < parts.length; i++) s = cat(s, parts[i]);
                push(s);
            }
            else if (o === "H_SEQ" || o === "H_SLT" || o === "H_SLE") {
                const r = pop(); const l = pop();
                push(cmp(o.slice(3), l, r));
            }
            else if (o === "H_SGETT") { const k = pop(); const t = pop(); push(tget(t, k)); }
            else if (o === "H_SSETT") { const v = pop(); const k = pop(); const t = pop(); tset(t, k, v); }
            else throw new Error("hybrid stack " + o);
            pc++;
        }
    }
    return [];
}

function runCustom(proto: LoweredProto, args: V[], ups: UpCell[], env: Env, gas: Gas): V[] {
    const frame = makeFrame(proto, args, ups);
    const { L } = frame;
    const K = proto.K as V[];
    let LA: V = null, LB: V = null, LV: V = null, RES: V = null, P = false;
    let pc = 0;
    const code = proto.code;
    while (pc >= 0 && pc < code.length) {
        bump(gas);
        const ins = code[pc];
        const trig = ins.op as string;
        if (trig === "T_MOV") {
            const port = ins.a;
            if (port === PORT.LA_L) LA = lget(L, ins.b);
            else if (port === PORT.LA_K) LA = kget(K, ins.b);
            else if (port === PORT.LB_L) LB = lget(L, ins.b);
            else if (port === PORT.LB_K) LB = kget(K, ins.b);
            else if (port === PORT.LV_L) LV = lget(L, ins.b);
            else if (port === PORT.LV_K) LV = kget(K, ins.b);
            else if (port === PORT.L_RES) L[ins.b] = RES;
            else if (port === PORT.P_RES) P = truth(RES);
            else if (port === PORT.LA_IMM) LA = ins.b;
            else if (port === PORT.LB_IMM) LB = ins.b;
            else if (port === PORT.LA_NIL) LA = null;
            else if (port === PORT.LA_BOOL) LA = ins.b ? true : false;
            else if (port === PORT.LA_TBL) LA = newTable();
            else if (port === PORT.L_LA) L[ins.b] = LA;
            else if (port === PORT.LA_RES) LA = RES;
            else throw new Error("port " + port);
            pc++;
        }
        else if (trig === "T_FIRE") {
            const unit = ins.a;
            if (unit === FIRE.ADD) RES = bin("ADD", LA, LB);
            else if (unit === FIRE.SUB) RES = bin("SUB", LA, LB);
            else if (unit === FIRE.MUL) RES = bin("MUL", LA, LB);
            else if (unit === FIRE.DIV) RES = bin("DIV", LA, LB);
            else if (unit === FIRE.MOD) RES = bin("MOD", LA, LB);
            else if (unit === FIRE.POW) RES = bin("POW", LA, LB);
            else if (unit === FIRE.IDIV) RES = bin("IDIV", LA, LB);
            else if (unit === FIRE.UNM) RES = -LA;
            else if (unit === FIRE.NOT) RES = !truth(LA);
            else if (unit === FIRE.LEN) RES = llen(LA);
            else if (unit === FIRE.CAT) RES = cat(LA, LB);
            else if (unit === FIRE.EQ) RES = cmp("EQ", LA, LB);
            else if (unit === FIRE.LT) RES = cmp("LT", LA, LB);
            else if (unit === FIRE.LE) RES = cmp("LE", LA, LB);
            else if (unit === FIRE.GETT) RES = tget(LA, LB);
            else if (unit === FIRE.SETT) tset(LA, LB, LV);
            else if (unit === FIRE.GETG) RES = gget(env, LA);
            else if (unit === FIRE.SETG) gset(env, LA, LV);
            else if (unit === FIRE.TRUTH) RES = truth(LA);
            else throw new Error("fire " + unit);
            pc++;
        }
        else if (trig === "T_BR") {
            const cond = ins.a;
            const take = cond === BR.ALWAYS || (cond === BR.P && P) || (cond === BR.NP && !P);
            pc = take ? pc + 1 + ins.b : pc + 1;
        }
        else if (trig === "T_CALL") { callLocals(frame, ins.a, ins.b, ins.c, env, gas); pc++; }
        else if (trig === "T_CALLV") { callLocals(frame, ins.a, 0, ins.c, env, gas); pc++; }
        else if (trig === "T_RET") return takeRet(frame, ins.a, ins.b, false);
        else if (trig === "T_RETV") return takeRet(frame, ins.a, 0, true);
        else if (trig === "T_CLSR") { RES = capture(frame, proto, ins.a); pc++; }
        else if (trig === "T_CLOSE") { closeUp(frame, ins.a); pc++; }
        else if (trig === "T_VARG") { doVarg(frame, ins.a, ins.b); pc++; }
        else if (trig === "T_SETL") { doSetList(frame, ins.a, ins.b, ins.c); pc++; }
        else if (trig === "T_TFOR") pc = doTfor(frame, ins.a, ins.b, env, gas) ? pc + 1 + ins.c : pc + 1;
        else if (trig === "T_IPREP") { doIprep(frame, ins.a, env); pc++; }
        else if (trig === "T_GETU") { RES = uvGet(frame.ups[ins.a]); pc++; }
        else if (trig === "T_SETU") { uvSet(frame.ups[ins.a], LA); pc++; }
        else throw new Error("trigger " + trig);
    }
    return [];
}
