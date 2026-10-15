/**
 * Register IR -> family bytecode.
 *
 * Stack arithmetic is PUSH / PUSH / ADD. Accumulator arithmetic is LD / ADD mem / ST.
 * Hybrid keeps moves and calls on a register file and sends ALU through an operand
 * stack. Custom computation happens only when a latch is fired into a trigger port.
 */
import { BR, FIRE, PORT, RK_OFF, mnemonic } from "./model.js";
import type { Ins, LoweredProto } from "./model.js";
import type { RegBytecodeChunk } from "../bytecode.js";

const REG: Record<string, number> = {
    NOP: 0, LOADK: 1, LOADNIL: 2, LOADBOOL: 3, MOVE: 4,
    GETGLOBAL: 5, SETGLOBAL: 6, GETTABLE: 7, SETTABLE: 8, NEWTABLE: 9,
    ADD: 10, SUB: 11, MUL: 12, DIV: 13, MOD: 14, POW: 15, IDIV: 16,
    UNM: 17, NOT: 18, LEN: 19, CONCAT: 20, JMP: 21, EQ: 22, LT: 23, LE: 24,
    TEST: 25, CALL: 27, TAILCALL: 28, RETURN: 29, FORPREP: 30, FORLOOP: 31,
    TFORLOOP: 32, SETLIST: 33, CLOSURE: 34, VARARG: 35, SELF: 36,
    GETUPVAL: 37, SETUPVAL: 38, CLOSEUPVAL: 39, LOADKX: 43, EXTRAARG: 44,
    ITERPREP: 42,
};

const ARITH: Record<number, string> = {
    [REG.ADD]: "ADD", [REG.SUB]: "SUB", [REG.MUL]: "MUL", [REG.DIV]: "DIV",
    [REG.MOD]: "MOD", [REG.POW]: "POW", [REG.IDIV]: "IDIV",
};

function rk(x: number): { k?: number; r?: number } {
    return (x | 0) >= RK_OFF ? { k: (x | 0) - RK_OFF } : { r: x | 0 };
}

function I(op: string | number, a = 0, b = 0, c = 0): Ins {
    return { op, a, b, c };
}

function setField(ins: Ins, field: string, v: number): void {
    if (field === "b") ins.b = v;
    else if (field === "c") ins.c = v;
    else ins.a = v;
}

function go(ins: Ins, targetReg: number, field = "a"): Ins {
    ins.targetReg = targetReg;
    ins.targetField = field;
    return ins;
}

function to(ins: Ins, label: string, field = "a"): Ins {
    ins.to = label;
    ins.relField = field;
    return ins;
}

function at(ins: Ins, name: string): Ins {
    ins.label = name;
    return ins;
}

function linkLocal(seq: Ins[]): Ins[] {
    const atLabel = new Map<string, number>();
    for (let i = 0; i < seq.length; i++) {
        if (seq[i].label)
            atLabel.set(seq[i].label!, i);
    }
    return seq.map((ins, i) => {
        if (!ins.to)
            return ins;
        const dest = ins.to === "$end" ? seq.length : atLabel.get(ins.to);
        if (dest === undefined)
            throw new Error(`family lower: missing label ${ins.to}`);
        const rel = dest - (i + 1);
        const out: Ins = { op: ins.op, a: ins.a, b: ins.b, c: ins.c };
        const field = ins.relField || "a";
        setField(out, field, rel);
        if (ins.targetReg !== undefined) {
            out.targetReg = ins.targetReg;
            out.targetField = ins.targetField || "a";
        }
        return out;
    });
}

function decode(chunk: RegBytecodeChunk): Ins[] {
    const ins: Ins[] = [];
    const code = chunk.code;
    for (let i = 0; i < code.length; i += 4) {
        ins.push({ op: code[i] | 0, a: code[i + 1] | 0, b: code[i + 2] | 0, c: code[i + 3] | 0 });
    }
    return ins;
}

function skipOf(origin: number): number { return origin + 2; }
function jmpOf(origin: number, sbx: number): number { return origin + 1 + sbx; }

function layout(regIns: Ins[], sequences: Ins[][]): Ins[] {
    const starts: number[] = [];
    let pc = 0;
    for (const seq of sequences) {
        starts.push(pc);
        pc += seq.length;
    }
    const end = pc;
    const flat: Ins[] = [];
    for (const seq of sequences) {
        for (const ins of seq) {
            const out: Ins = { op: ins.op, a: ins.a | 0, b: ins.b | 0, c: ins.c | 0 };
            if (ins.targetReg !== undefined) {
                const dest = ins.targetReg >= regIns.length ? end : starts[ins.targetReg];
                out._target = dest;
                out._field = ins.targetField || "a";
            }
            flat.push(out);
        }
    }
    for (let i = 0; i < flat.length; i++) {
        if (flat[i]._target !== undefined) {
            setField(flat[i], flat[i]._field || "a", flat[i]._target! - (i + 1));
            delete flat[i]._target;
            delete flat[i]._field;
        }
    }
    return flat;
}

// --- stack -----------------------------------------------------------------

function sPushRK(x: number): Ins[] {
    const v = rk(x);
    return v.k !== undefined ? [I("S_PUSHK", v.k)] : [I("S_LOAD", v.r!)];
}

function expandForStack(kind: string, a: number, targetReg: number): Ins[] {
    const ld = (r: number) => (kind === "stack" ? I("S_LOAD", r) : I("H_SPUSH", r));
    const st = (r: number) => (kind === "stack" ? I("S_STORE", r) : I("H_SPOP", r));
    const zero = kind === "stack" ? I("S_PUSHI", 0) : I("H_SPUSHI", 0);
    const add = kind === "stack" ? I("S_ADD") : I("H_SADD");
    const lt = kind === "stack" ? I("S_LT") : I("H_SLT");
    const le = kind === "stack" ? I("S_LE") : I("H_SLE");
    const jmpf = () => (kind === "stack" ? I("S_JMPF") : I("H_JMPF"));
    const jmp = () => (kind === "stack" ? I("S_JMP") : I("H_JMP"));
    return linkLocal([
        ld(a), ld(a + 2), add, st(a),
        ld(a + 2), zero, lt,
        to(jmpf(), "pos"),
        ld(a + 1), ld(a), le,
        to(jmpf(), "$end"),
        ld(a), st(a + 3),
        go(jmp(), targetReg),
        at(ld(a), "pos"), ld(a + 1), le,
        to(jmpf(), "$end"),
        ld(a), st(a + 3),
        go(jmp(), targetReg),
    ]);
}

function lowerStack(ins: Ins, origin: number): Ins[] {
    const o = ins.op as number;
    const { a, b, c } = ins;
    const skip = skipOf(origin);
    if (o === REG.NOP || o === REG.EXTRAARG) return [];
    if (o === REG.ITERPREP) return [I("S_IPREP", a)];
    if (o === REG.LOADK) return [I("S_PUSHK", b), I("S_STORE", a)];
    if (o === REG.LOADKX) return [I("S_PUSHK", ins.kx!), I("S_STORE", a)];
    if (o === REG.LOADNIL) {
        const seq: Ins[] = [];
        for (let i = 0; i <= b; i++) seq.push(I("S_PUSHNIL"), I("S_STORE", a + i));
        return seq;
    }
    if (o === REG.LOADBOOL) {
        const seq = [I("S_PUSHB", b ? 1 : 0), I("S_STORE", a)];
        if (c) seq.push(go(I("S_JMP"), skip));
        return seq;
    }
    if (o === REG.MOVE) return [I("S_LOAD", b), I("S_STORE", a)];
    if (o === REG.GETGLOBAL) return [I("S_PUSHK", b), I("S_GETG"), I("S_STORE", a)];
    if (o === REG.SETGLOBAL) return [I("S_LOAD", a), I("S_PUSHK", b), I("S_SETG")];
    if (o === REG.GETTABLE) return [I("S_LOAD", b), ...sPushRK(c), I("S_GETT"), I("S_STORE", a)];
    if (o === REG.SETTABLE) return [I("S_LOAD", a), ...sPushRK(b), ...sPushRK(c), I("S_SETT")];
    if (o === REG.NEWTABLE) return [I("S_PUSHT"), I("S_STORE", a)];
    if (ARITH[o]) return [...sPushRK(b), ...sPushRK(c), I("S_" + ARITH[o]), I("S_STORE", a)];
    if (o === REG.UNM) return [I("S_LOAD", b), I("S_UNM"), I("S_STORE", a)];
    if (o === REG.NOT) return [I("S_LOAD", b), I("S_NOT"), I("S_STORE", a)];
    if (o === REG.LEN) return [I("S_LOAD", b), I("S_LEN"), I("S_STORE", a)];
    if (o === REG.CONCAT) {
        const seq: Ins[] = [];
        for (let r = b; r <= c; r++) seq.push(I("S_LOAD", r));
        seq.push(I("S_CAT", c - b + 1), I("S_STORE", a));
        return seq;
    }
    if (o === REG.JMP) return [go(I("S_JMP"), jmpOf(origin, b))];
    if (o === REG.EQ || o === REG.LT || o === REG.LE) {
        const name = o === REG.EQ ? "S_EQ" : o === REG.LT ? "S_LT" : "S_LE";
        return [...sPushRK(b), ...sPushRK(c), I(name), go(I(a ? "S_JMPF" : "S_JMPT"), skip)];
    }
    if (o === REG.TEST) return [I("S_LOAD", a), go(I(c ? "S_JMPF" : "S_JMPT"), skip)];
    if (o === REG.CALL || o === REG.TAILCALL) {
        if (b === 0) return [I("S_CALLV", a, c)];
        const seq = [I("S_LOAD", a)];
        for (let i = 0; i < b - 1; i++) seq.push(I("S_LOAD", a + 1 + i));
        seq.push(I("S_CALLN", a, b - 1, c));
        return seq;
    }
    if (o === REG.RETURN) return [I(b === 0 ? "S_RETV" : "S_RET", a, b)];
    if (o === REG.FORPREP) {
        return [I("S_LOAD", a), I("S_LOAD", a + 2), I("S_SUB"), I("S_STORE", a), go(I("S_JMP"), jmpOf(origin, b))];
    }
    if (o === REG.FORLOOP) return expandForStack("stack", a, jmpOf(origin, b));
    if (o === REG.TFORLOOP) return [go(I("S_TFOR", a, c), skip, "c")];
    if (o === REG.SETLIST) return [I("S_SETL", a, c, b)];
    if (o === REG.CLOSURE) return [I("S_CLSR", b), I("S_STORE", a)];
    if (o === REG.VARARG) return [I("S_VARG", a, b)];
    if (o === REG.SELF) {
        return [
            I("S_LOAD", b), I("S_STORE", a + 1),
            I("S_LOAD", b), ...sPushRK(c), I("S_GETT"), I("S_STORE", a),
        ];
    }
    if (o === REG.GETUPVAL) return [I("S_GETU", b), I("S_STORE", a)];
    if (o === REG.SETUPVAL) return [I("S_LOAD", a), I("S_SETU", b)];
    if (o === REG.CLOSEUPVAL) return [I("S_CLOSE", a)];
    throw new Error(`stack lower: unsupported register op ${o}`);
}

// --- accumulator -----------------------------------------------------------

function aLdRK(x: number): Ins {
    const v = rk(x);
    return v.k !== undefined ? I("A_LDI", v.k) : I("A_LD", v.r!);
}

const ARITH_OPK: Record<string, string[]> = {
    ADD: ["A_ADD", "A_ADDK"], SUB: ["A_SUB", "A_SUBK"], MUL: ["A_MUL", "A_MULK"],
    DIV: ["A_DIV", "A_DIVK"], MOD: ["A_MOD", "A_MODK"], POW: ["A_POW", "A_POWK"],
    IDIV: ["A_IDIV", "A_IDIVK"],
};

const CMP_OPK: Record<string, string[]> = {
    EQ: ["A_CMPEQ", "A_CMPEQK"],
    LT: ["A_CMPLT", "A_CMPLTK"],
    LE: ["A_CMPLE", "A_CMPLEK"],
};

function accArith(kind: string, dest: number, rb: number, rc: number): Ins[] {
    const right = rk(rc);
    const opk = ARITH_OPK[kind];
    const second = right.k !== undefined ? I(opk[1], right.k) : I(opk[0], right.r!);
    return [aLdRK(rb), second, I("A_ST", dest)];
}

function accCmp(kind: string, invert: number, rb: number, rc: number, skip: number): Ins[] {
    const right = rk(rc);
    const opk = CMP_OPK[kind];
    const second = right.k !== undefined ? I(opk[1], right.k) : I(opk[0], right.r!);
    const seq = [aLdRK(rb), second];
    if (invert) seq.push(I("A_NOT"));
    seq.push(go(I("A_JMPT"), skip));
    return seq;
}

function accForLoop(a: number, targetReg: number): Ins[] {
    return linkLocal([
        I("A_LD", a), I("A_ADD", a + 2), I("A_ST", a),
        I("A_LD", a + 2), I("A_CMPLTI", 0),
        to(I("A_JMPF"), "pos"),
        I("A_LD", a + 1), I("A_CMPLE", a),
        to(I("A_JMPF"), "$end"),
        I("A_LD", a), I("A_ST", a + 3),
        go(I("A_JMP"), targetReg),
        at(I("A_LD", a), "pos"), I("A_CMPLE", a + 1),
        to(I("A_JMPF"), "$end"),
        I("A_LD", a), I("A_ST", a + 3),
        go(I("A_JMP"), targetReg),
    ]);
}

function lowerAcc(ins: Ins, origin: number): Ins[] {
    const o = ins.op as number;
    const { a, b, c } = ins;
    const skip = skipOf(origin);
    if (o === REG.NOP || o === REG.EXTRAARG) return [];
    if (o === REG.ITERPREP) return [I("A_IPREP", a)];
    if (o === REG.LOADK) return [I("A_LDI", b), I("A_ST", a)];
    if (o === REG.LOADKX) return [I("A_LDI", ins.kx!), I("A_ST", a)];
    if (o === REG.LOADNIL) {
        const seq: Ins[] = [];
        for (let i = 0; i <= b; i++) seq.push(I("A_LDNIL"), I("A_ST", a + i));
        return seq;
    }
    if (o === REG.LOADBOOL) {
        const seq = [I("A_LDB", b ? 1 : 0), I("A_ST", a)];
        if (c) seq.push(go(I("A_JMP"), skip));
        return seq;
    }
    if (o === REG.MOVE) return [I("A_LD", b), I("A_ST", a)];
    if (o === REG.GETGLOBAL) return [I("A_LDI", b), I("A_GETG"), I("A_ST", a)];
    if (o === REG.SETGLOBAL) return [I("A_LD", a), I("A_SETG", b)];
    if (o === REG.GETTABLE) {
        const key = rk(c);
        const get = key.k !== undefined ? I("A_GETTK", b, key.k) : I("A_GETT", b, key.r!);
        return [get, I("A_ST", a)];
    }
    if (o === REG.SETTABLE) {
        const key = rk(b);
        const val = rk(c);
        return [
            val.k !== undefined ? I("A_LDI", val.k) : I("A_LD", val.r!),
            key.k !== undefined ? I("A_SETTK", a, key.k) : I("A_SETT", a, key.r!),
        ];
    }
    if (o === REG.NEWTABLE) return [I("A_LDT"), I("A_ST", a)];
    if (ARITH[o]) return accArith(ARITH[o], a, b, c);
    if (o === REG.UNM) return [I("A_LD", b), I("A_UNM"), I("A_ST", a)];
    if (o === REG.NOT) return [I("A_LD", b), I("A_NOT"), I("A_ST", a)];
    if (o === REG.LEN) return [I("A_LD", b), I("A_LEN"), I("A_ST", a)];
    if (o === REG.CONCAT) {
        const seq = [I("A_LD", b)];
        for (let r = b + 1; r <= c; r++) seq.push(I("A_CAT", r));
        seq.push(I("A_ST", a));
        return seq;
    }
    if (o === REG.JMP) return [go(I("A_JMP"), jmpOf(origin, b))];
    if (o === REG.EQ) return accCmp("EQ", a, b, c, skip);
    if (o === REG.LT) return accCmp("LT", a, b, c, skip);
    if (o === REG.LE) return accCmp("LE", a, b, c, skip);
    if (o === REG.TEST) {
        const seq = [I("A_LD", a)];
        if (c) seq.push(I("A_NOT"));
        seq.push(go(I("A_JMPT"), skip));
        return seq;
    }
    if (o === REG.CALL || o === REG.TAILCALL)
        return [I(b === 0 ? "A_CALLV" : "A_CALL", a, b, c)];
    if (o === REG.RETURN) return [I(b === 0 ? "A_RETV" : "A_RET", a, b)];
    if (o === REG.FORPREP) {
        return [I("A_LD", a), I("A_SUB", a + 2), I("A_ST", a), go(I("A_JMP"), jmpOf(origin, b))];
    }
    if (o === REG.FORLOOP) return accForLoop(a, jmpOf(origin, b));
    if (o === REG.TFORLOOP) return [go(I("A_TFOR", a, c), skip, "c")];
    if (o === REG.SETLIST) return [I("A_SETL", a, c, b)];
    if (o === REG.CLOSURE) return [I("A_CLSR", b), I("A_ST", a)];
    if (o === REG.VARARG) return [I("A_VARG", a, b)];
    if (o === REG.SELF) {
        const key = rk(c);
        const get = key.k !== undefined ? I("A_GETTK", b, key.k) : I("A_GETT", b, key.r!);
        return [I("A_LD", b), I("A_ST", a + 1), get, I("A_ST", a)];
    }
    if (o === REG.GETUPVAL) return [I("A_GETU", b), I("A_ST", a)];
    if (o === REG.SETUPVAL) return [I("A_LD", a), I("A_SETU", b)];
    if (o === REG.CLOSEUPVAL) return [I("A_CLOSE", a)];
    throw new Error(`accumulator lower: unsupported register op ${o}`);
}

// --- hybrid ----------------------------------------------------------------

function hPushRK(x: number): Ins[] {
    const v = rk(x);
    return v.k !== undefined ? [I("H_SPUSHK", v.k)] : [I("H_SPUSH", v.r!)];
}

function lowerHybrid(ins: Ins, origin: number): Ins[] {
    const o = ins.op as number;
    const { a, b, c } = ins;
    const skip = skipOf(origin);
    if (o === REG.NOP || o === REG.EXTRAARG) return [];
    if (o === REG.ITERPREP) return [I("H_RIPREP", a)];
    if (o === REG.LOADK) return [I("H_RLOADK", a, b)];
    if (o === REG.LOADKX) return [I("H_RLOADK", a, ins.kx!)];
    if (o === REG.LOADNIL) {
        const seq: Ins[] = [];
        for (let i = 0; i <= b; i++) seq.push(I("H_RLOADN", a + i));
        return seq;
    }
    if (o === REG.LOADBOOL) {
        const seq = [I("H_RLOADB", a, b ? 1 : 0)];
        if (c) seq.push(go(I("H_JMP"), skip));
        return seq;
    }
    if (o === REG.MOVE) return [I("H_RMOVE", a, b)];
    if (o === REG.GETGLOBAL) return [I("H_RGETG", a, b)];
    if (o === REG.SETGLOBAL) return [I("H_RSETG", a, b)];
    if (o === REG.GETTABLE)
        return [I("H_SPUSH", b), ...hPushRK(c), I("H_SGETT"), I("H_SPOP", a)];
    if (o === REG.SETTABLE)
        return [I("H_SPUSH", a), ...hPushRK(b), ...hPushRK(c), I("H_SSETT")];
    if (o === REG.NEWTABLE) return [I("H_SPUSHT"), I("H_SPOP", a)];
    if (ARITH[o])
        return [...hPushRK(b), ...hPushRK(c), I("H_S" + ARITH[o]), I("H_SPOP", a)];
    if (o === REG.UNM) return [I("H_SPUSH", b), I("H_SUNM"), I("H_SPOP", a)];
    if (o === REG.NOT) return [I("H_SPUSH", b), I("H_SNOT"), I("H_SPOP", a)];
    if (o === REG.LEN) return [I("H_SPUSH", b), I("H_SLEN"), I("H_SPOP", a)];
    if (o === REG.CONCAT) {
        const seq: Ins[] = [];
        for (let r = b; r <= c; r++) seq.push(I("H_SPUSH", r));
        seq.push(I("H_SCAT", c - b + 1), I("H_SPOP", a));
        return seq;
    }
    if (o === REG.JMP) return [go(I("H_JMP"), jmpOf(origin, b))];
    if (o === REG.EQ || o === REG.LT || o === REG.LE) {
        const name = o === REG.EQ ? "H_SEQ" : o === REG.LT ? "H_SLT" : "H_SLE";
        return [...hPushRK(b), ...hPushRK(c), I(name), go(I(a ? "H_JMPF" : "H_JMPT"), skip)];
    }
    if (o === REG.TEST) return [I("H_SPUSH", a), go(I(c ? "H_JMPF" : "H_JMPT"), skip)];
    if (o === REG.CALL || o === REG.TAILCALL)
        return [I(b === 0 ? "H_RCALLV" : "H_RCALL", a, b, c)];
    if (o === REG.RETURN) return [I(b === 0 ? "H_RRETV" : "H_RRET", a, b)];
    if (o === REG.FORPREP) {
        return [
            I("H_SPUSH", a), I("H_SPUSH", a + 2), I("H_SSUB"), I("H_SPOP", a),
            go(I("H_JMP"), jmpOf(origin, b)),
        ];
    }
    if (o === REG.FORLOOP) return expandForStack("hybrid", a, jmpOf(origin, b));
    if (o === REG.TFORLOOP) return [go(I("H_RTFOR", a, c), skip, "c")];
    if (o === REG.SETLIST) return [I("H_RSETL", a, c, b)];
    if (o === REG.CLOSURE) return [I("H_RCLSR", a, b)];
    if (o === REG.VARARG) return [I("H_RVARG", a, b)];
    if (o === REG.SELF) {
        return [
            I("H_RMOVE", a + 1, b),
            I("H_SPUSH", b), ...hPushRK(c), I("H_SGETT"), I("H_SPOP", a),
        ];
    }
    if (o === REG.GETUPVAL) return [I("H_RGETU", a, b)];
    if (o === REG.SETUPVAL) return [I("H_RSETU", a, b)];
    if (o === REG.CLOSEUPVAL) return [I("H_RCLOSE", a)];
    throw new Error(`hybrid lower: unsupported register op ${o}`);
}

// --- transport-triggered custom --------------------------------------------

function tLA(x: number): Ins {
    const v = rk(x);
    return v.k !== undefined ? I("T_MOV", PORT.LA_K, v.k) : I("T_MOV", PORT.LA_L, v.r!);
}
function tLB(x: number): Ins {
    const v = rk(x);
    return v.k !== undefined ? I("T_MOV", PORT.LB_K, v.k) : I("T_MOV", PORT.LB_L, v.r!);
}
function tLV(x: number): Ins {
    const v = rk(x);
    return v.k !== undefined ? I("T_MOV", PORT.LV_K, v.k) : I("T_MOV", PORT.LV_L, v.r!);
}
function tStore(dest: number): Ins {
    return I("T_MOV", PORT.L_RES, dest);
}
function tPred(): Ins {
    return I("T_MOV", PORT.P_RES, 0);
}

function customFor(a: number, targetReg: number): Ins[] {
    const br = (cond: number, label: string) => to(I("T_BR", cond), label, "b");
    const jump = (target: number) => go(I("T_BR", BR.ALWAYS), target, "b");
    return linkLocal([
        I("T_MOV", PORT.LA_L, a), I("T_MOV", PORT.LB_L, a + 2), I("T_FIRE", FIRE.ADD), I("T_MOV", PORT.L_RES, a),
        I("T_MOV", PORT.LA_L, a + 2), I("T_MOV", PORT.LB_IMM, 0), I("T_FIRE", FIRE.LT), tPred(),
        br(BR.NP, "pos"),
        I("T_MOV", PORT.LA_L, a + 1), I("T_MOV", PORT.LB_L, a), I("T_FIRE", FIRE.LE), tPred(),
        br(BR.NP, "$end"),
        I("T_MOV", PORT.LA_L, a), I("T_MOV", PORT.L_LA, a + 3),
        jump(targetReg),
        at(I("T_MOV", PORT.LA_L, a), "pos"), I("T_MOV", PORT.LB_L, a + 1), I("T_FIRE", FIRE.LE), tPred(),
        br(BR.NP, "$end"),
        I("T_MOV", PORT.LA_L, a), I("T_MOV", PORT.L_LA, a + 3),
        jump(targetReg),
    ]);
}

function lowerCustom(ins: Ins, origin: number): Ins[] {
    const o = ins.op as number;
    const { a, b, c } = ins;
    const skip = skipOf(origin);
    const br = (cond: number, target: number) => go(I("T_BR", cond), target, "b");
    if (o === REG.NOP || o === REG.EXTRAARG) return [];
    if (o === REG.ITERPREP) return [I("T_IPREP", a)];
    if (o === REG.LOADK) return [I("T_MOV", PORT.LA_K, b), I("T_MOV", PORT.L_LA, a)];
    if (o === REG.LOADKX) return [I("T_MOV", PORT.LA_K, ins.kx!), I("T_MOV", PORT.L_LA, a)];
    if (o === REG.LOADNIL) {
        const seq: Ins[] = [];
        for (let i = 0; i <= b; i++) seq.push(I("T_MOV", PORT.LA_NIL, 0), I("T_MOV", PORT.L_LA, a + i));
        return seq;
    }
    if (o === REG.LOADBOOL) {
        const seq = [I("T_MOV", PORT.LA_BOOL, b ? 1 : 0), I("T_MOV", PORT.L_LA, a)];
        if (c) seq.push(br(BR.ALWAYS, skip));
        return seq;
    }
    if (o === REG.MOVE) return [I("T_MOV", PORT.LA_L, b), I("T_MOV", PORT.L_LA, a)];
    if (o === REG.GETGLOBAL)
        return [I("T_MOV", PORT.LA_K, b), I("T_FIRE", FIRE.GETG), tStore(a)];
    if (o === REG.SETGLOBAL)
        return [I("T_MOV", PORT.LA_K, b), I("T_MOV", PORT.LV_L, a), I("T_FIRE", FIRE.SETG)];
    if (o === REG.GETTABLE)
        return [I("T_MOV", PORT.LA_L, b), tLB(c), I("T_FIRE", FIRE.GETT), tStore(a)];
    if (o === REG.SETTABLE)
        return [I("T_MOV", PORT.LA_L, a), tLB(b), tLV(c), I("T_FIRE", FIRE.SETT)];
    if (o === REG.NEWTABLE) return [I("T_MOV", PORT.LA_TBL, 0), I("T_MOV", PORT.L_LA, a)];
    if (ARITH[o])
        return [tLA(b), tLB(c), I("T_FIRE", FIRE[ARITH[o]]), tStore(a)];
    if (o === REG.UNM) return [I("T_MOV", PORT.LA_L, b), I("T_FIRE", FIRE.UNM), tStore(a)];
    if (o === REG.NOT) return [I("T_MOV", PORT.LA_L, b), I("T_FIRE", FIRE.NOT), tStore(a)];
    if (o === REG.LEN) return [I("T_MOV", PORT.LA_L, b), I("T_FIRE", FIRE.LEN), tStore(a)];
    if (o === REG.CONCAT) {
        if (c <= b) return [I("T_MOV", PORT.LA_L, b), I("T_MOV", PORT.L_LA, a)];
        const seq = [I("T_MOV", PORT.LA_L, b)];
        for (let r = b + 1; r <= c; r++) {
            seq.push(I("T_MOV", PORT.LB_L, r), I("T_FIRE", FIRE.CAT), I("T_MOV", PORT.LA_RES, 0));
        }
        seq.push(tStore(a));
        return seq;
    }
    if (o === REG.JMP) return [br(BR.ALWAYS, jmpOf(origin, b))];
    if (o === REG.EQ || o === REG.LT || o === REG.LE) {
        const unit = o === REG.EQ ? FIRE.EQ : o === REG.LT ? FIRE.LT : FIRE.LE;
        return [tLA(b), tLB(c), I("T_FIRE", unit), tPred(), br(a ? BR.NP : BR.P, skip)];
    }
    if (o === REG.TEST) {
        return [I("T_MOV", PORT.LA_L, a), I("T_FIRE", FIRE.TRUTH), tPred(), br(c ? BR.NP : BR.P, skip)];
    }
    if (o === REG.CALL || o === REG.TAILCALL)
        return [I(b === 0 ? "T_CALLV" : "T_CALL", a, b, c)];
    if (o === REG.RETURN) return [I(b === 0 ? "T_RETV" : "T_RET", a, b)];
    if (o === REG.FORPREP) {
        return [
            I("T_MOV", PORT.LA_L, a), I("T_MOV", PORT.LB_L, a + 2), I("T_FIRE", FIRE.SUB), tStore(a),
            br(BR.ALWAYS, jmpOf(origin, b)),
        ];
    }
    if (o === REG.FORLOOP) return customFor(a, jmpOf(origin, b));
    if (o === REG.TFORLOOP) return [go(I("T_TFOR", a, c), skip, "c")];
    if (o === REG.SETLIST) return [I("T_SETL", a, c, b)];
    if (o === REG.CLOSURE) return [I("T_CLSR", b), I("T_MOV", PORT.L_RES, a)];
    if (o === REG.VARARG) return [I("T_VARG", a, b)];
    if (o === REG.SELF) {
        return [
            I("T_MOV", PORT.LA_L, b), I("T_MOV", PORT.L_LA, a + 1),
            I("T_MOV", PORT.LA_L, b), tLB(c), I("T_FIRE", FIRE.GETT), tStore(a),
        ];
    }
    if (o === REG.GETUPVAL) return [I("T_GETU", b), tStore(a)];
    if (o === REG.SETUPVAL) return [I("T_MOV", PORT.LA_L, a), I("T_SETU", b)];
    if (o === REG.CLOSEUPVAL) return [I("T_CLOSE", a)];
    throw new Error(`custom lower: unsupported register op ${o}`);
}

const LOWERS: Record<string, (ins: Ins, origin: number) => Ins[]> = {
    stack: lowerStack,
    accumulator: lowerAcc,
    hybrid: lowerHybrid,
    custom: lowerCustom,
};

export function lowerBody(chunk: RegBytecodeChunk, family: string): LoweredProto {
    const lower = LOWERS[family];
    if (!lower)
        throw new Error(`cannot lower into family ${family}`);
    const regIns = decode(chunk);
    const seqs = regIns.map((ins, i) => {
        let cur = ins;
        if (ins.op === REG.LOADKX) {
            const nx = regIns[i + 1];
            if (!nx || nx.op !== REG.EXTRAARG)
                throw new Error("LOADKX without EXTRAARG");
            cur = { ...ins, kx: nx.a | 0 };
        }
        return lower(cur, i);
    });
    const code = layout(regIns, seqs);
    return {
        family,
        K: chunk.K.slice(),
        code,
        nParams: chunk.nParams | 0,
        isVararg: !!chunk.isVararg,
        upvalues: (chunk.upvalues || []).map((uv) => [uv[0] | 0, uv[1] | 0] as [number, number]),
        protos: [],
        maxRegs: chunk.maxRegs | 0,
        mnemonics: code.map((ins) => mnemonic(family, ins)),
    };
}

/** Triadic register body. Children are attached by the linker, not this function. */
export function lowerRegister(chunk: RegBytecodeChunk): LoweredProto {
    const regIns = decode(chunk);
    const code: Ins[] = [];
    for (let i = 0; i < regIns.length; i++) {
        const ins = regIns[i];
        if (ins.op === REG.EXTRAARG)
            continue;
        if (ins.op === REG.LOADKX) {
            const nx = regIns[i + 1];
            if (!nx || nx.op !== REG.EXTRAARG)
                throw new Error("LOADKX without EXTRAARG");
            code.push({ op: REG.LOADK, a: ins.a, b: nx.a | 0, c: 0 });
            continue;
        }
        code.push({ op: ins.op, a: ins.a, b: ins.b, c: ins.c });
    }
    return {
        family: "register",
        K: chunk.K.slice(),
        code,
        nParams: chunk.nParams | 0,
        isVararg: !!chunk.isVararg,
        upvalues: (chunk.upvalues || []).map((uv) => [uv[0] | 0, uv[1] | 0] as [number, number]),
        protos: [],
        maxRegs: chunk.maxRegs | 0,
        mnemonics: code.map((ins) => "R" + ins.op),
    };
}

export function lowerProto(chunk: RegBytecodeChunk, family: string): LoweredProto {
    const body = lowerBody(chunk, family);
    body.protos = (chunk.protos || []).map((p) => lowerProto(p, family));
    return body;
}

export { FIRE, PORT, BR } from "./model.js";
