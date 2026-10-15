/**
 * Multi-family VM models.
 *
 * These are not renames of one interpreter. Each family has its own
 * instruction set, operand model, and execution state:
 *
 *   register     triadic  ADD rD, rA, rB
 *   stack        zero-addr PUSH; PUSH; ADD
 *   accumulator  one acc  LD; ADD mem; ST
 *   hybrid       both     RMOVE plus PUSH; ADD; POP in one stream
 *   custom       transport latches + FIRE trigger, no ADD-with-operands
 *
 * A backend is a profile (axes), not a renamed interpreter. The compiler,
 * the lowerer and the bytecode layout all read that profile.
 */

export const FAMILIES: string[] = ["register", "stack", "accumulator", "hybrid", "custom"];

const AXIS_KEYS = [
    "backend", "isa", "state", "regModel", "stackModel", "operandModel",
    "dispatch", "layout", "decoder", "handlers", "codec", "endian", "bcWidth", "salt",
] as const;

/** One register IR / native instruction. op is numeric for register, a string mnemonic otherwise. */
export interface Ins {
    op: string | number;
    a: number;
    b: number;
    c: number;
    targetReg?: number;
    targetField?: string;
    to?: string;
    relField?: string;
    label?: string;
    kx?: number;
    _target?: number;
    _field?: string;
}

/** The axis fields that describe one backend profile. */
export interface ProfileFields {
    backend: string;
    isa: string;
    state: string;
    regModel: string;
    stackModel: string;
    operandModel: string;
    dispatch: string;
    layout: string;
    decoder: string;
    handlers: string;
    codec: string;
    endian: string;
    bcWidth: string;
    salt: number;
}

export interface Profile extends ProfileFields {
    fingerprint: string;
    axes(): Array<string | number>;
}

const BUILTIN_PROFILES: Record<string, ProfileFields> = {
    register: {
        backend: "register",
        isa: "triadic",
        state: "register-file",
        regModel: "triadic",
        stackModel: "none",
        operandModel: "inline-abc",
        dispatch: "numeric-switch",
        layout: "quad-le",
        decoder: "direct",
        handlers: "inline-switch",
        codec: "plain",
        endian: "le",
        bcWidth: "fixed",
        salt: 0,
    },
    stack: {
        backend: "stack",
        isa: "zero-address",
        state: "operand-stack+locals",
        regModel: "none",
        stackModel: "operand",
        operandModel: "pushed",
        dispatch: "handler-table",
        layout: "quad-le",
        decoder: "direct",
        handlers: "table",
        codec: "add",
        endian: "le",
        bcWidth: "fixed",
        salt: 0x57ac,
    },
    accumulator: {
        backend: "accumulator",
        isa: "accumulator",
        state: "single-acc+locals",
        regModel: "accum",
        stackModel: "none",
        operandModel: "mem-or-immediate",
        dispatch: "nibble-bank",
        layout: "quad-le",
        decoder: "nibble",
        handlers: "banked",
        codec: "sub",
        endian: "le",
        bcWidth: "fixed",
        salt: 0xac00,
    },
    hybrid: {
        backend: "hybrid",
        isa: "regstack",
        state: "registers+operand-stack",
        regModel: "triadic-moves",
        stackModel: "operand-alu",
        operandModel: "mixed",
        dispatch: "dual-fence",
        layout: "quad-be",
        decoder: "fence",
        handlers: "fenced",
        codec: "add",
        endian: "be",
        bcWidth: "fixed",
        salt: 0xab1d,
    },
    custom: {
        backend: "custom",
        isa: "transport",
        state: "latches+trigger-ports",
        regModel: "none",
        stackModel: "none",
        operandModel: "port-move",
        dispatch: "trigger-state",
        layout: "quad-be",
        decoder: "stateful",
        handlers: "trigger",
        codec: "sub",
        endian: "be",
        bcWidth: "fixed",
        salt: 0x7a00,
    },
};

export function makeProfile(fields: ProfileFields): Profile {
    const rec = fields as unknown as Record<string, string | number>;
    const out: Record<string, string | number> = {};
    for (const key of AXIS_KEYS) {
        if (rec[key] === undefined)
            throw new Error(`profile missing ${key}`);
        out[key] = rec[key];
    }
    const profile = out as unknown as Profile;
    profile.fingerprint = AXIS_KEYS.map((key) => String(out[key])).join("|");
    profile.axes = () => AXIS_KEYS.map((key) => out[key]);
    return profile;
}

const PROFILES: Record<string, Profile> = Object.fromEntries(
    Object.entries(BUILTIN_PROFILES).map(([name, fields]) => [name, makeProfile(fields)]),
);

export interface FamilyAxes {
    isa: string;
    state: string;
    regModel: string;
    stackModel: string;
    operandModel: string;
    dispatch: string;
    layout: string;
    decoder: string;
    handlers: string;
    codec: string;
    endian: string;
}

export const FAMILY_AXES: Record<string, FamilyAxes> = Object.fromEntries(
    Object.entries(PROFILES).map(([name, profile]) => [name, {
        isa: profile.isa,
        state: profile.state,
        regModel: profile.regModel,
        stackModel: profile.stackModel,
        operandModel: profile.operandModel,
        dispatch: profile.dispatch,
        layout: profile.layout,
        decoder: profile.decoder,
        handlers: profile.handlers,
        codec: profile.codec,
        endian: profile.endian,
    }]),
);

export function profileOf(name: string): Profile {
    const profile = PROFILES[name];
    if (!profile)
        throw new Error(`unknown backend ${name}`);
    return profile;
}

export const RK_OFF = 256;

export function rkOf(x: number): { k?: number; r?: number } {
    if ((x | 0) >= RK_OFF)
        return { k: (x | 0) - RK_OFF };
    return { r: x | 0 };
}

/** Accumulator opcodes sit in nibble banks: mem / arith / cmp / obj. */
export const A: Record<string, number> = {
    LD: 0, ST: 1, LDI: 2, LDNIL: 3, LDB: 4, LDT: 5, IMM: 6,
    ADD: 16, ADDK: 17, SUB: 18, SUBK: 19, MUL: 20, MULK: 21,
    DIV: 22, DIVK: 23, MOD: 24, MODK: 25, POW: 26, POWK: 27,
    IDIV: 28, IDIVK: 29, UNM: 30, NOT: 31,
    JMP: 32, JMPT: 33, JMPF: 34, CMPEQ: 35, CMPEQK: 36, CMPLT: 37,
    CMPLTK: 38, CMPLE: 39, CMPLEK: 40, CMPLTI: 41, LEN: 42, CAT: 43, CATK: 44,
    RET: 48, RETV: 49, CALL: 50, CALLV: 51, GETG: 52, SETG: 53,
    GETT: 54, GETTK: 55, SETT: 56, SETTK: 57, GETU: 58, SETU: 59,
    CLSR: 60, CLOSE: 61, VARG: 62, SETL: 63, TFOR: 64, IPREP: 65,
};

const A_NAMES: Record<string, string> = Object.fromEntries(
    Object.entries(A).map(([n, v]) => [v, "A_" + n]),
);

export function accName(op: number): string {
    return A_NAMES[op] || "A_?";
}

export const PORT: Record<string, number> = {
    LA_L: 1, LA_K: 2, LB_L: 3, LB_K: 4, LV_L: 5, LV_K: 6, L_RES: 7, P_RES: 8,
    LA_IMM: 9, LB_IMM: 10, LA_NIL: 11, LA_BOOL: 12, LA_TBL: 13, L_LA: 14, LA_RES: 15,
};

export const FIRE: Record<string, number> = {
    ADD: 1, SUB: 2, MUL: 3, DIV: 4, MOD: 5, POW: 6, IDIV: 7, UNM: 8, NOT: 9,
    LEN: 10, CAT: 11, EQ: 12, LT: 13, LE: 14, GETT: 15, SETT: 16, GETG: 17, SETG: 18, TRUTH: 19,
};

export const BR: Record<string, number> = { ALWAYS: 0, P: 1, NP: 2 };

/** Custom triggers. ALU work exists only as T_FIRE. */
export const T: Record<string, number> = {
    MOV: 1, FIRE: 2, BR: 3, CALL: 4, CALLV: 5, RET: 6, RETV: 7, CLSR: 8,
    CLOSE: 9, VARG: 10, SETL: 11, TFOR: 12, GETU: 13, SETU: 14, IPREP: 15,
};

const T_NAMES: Record<number, string> = {
    [T.MOV]: "T_MOV",
    [T.FIRE]: "T_FIRE",
    [T.BR]: "T_BR",
    [T.CALL]: "T_CALL",
    [T.CALLV]: "T_CALLV",
    [T.RET]: "T_RET",
    [T.RETV]: "T_RETV",
    [T.CLSR]: "T_CLSR",
    [T.CLOSE]: "T_CLOSE",
    [T.VARG]: "T_VARG",
    [T.SETL]: "T_SETL",
    [T.TFOR]: "T_TFOR",
    [T.GETU]: "T_GETU",
    [T.SETU]: "T_SETU",
};

export function customName(op: number, a: number): string {
    if (op === T.FIRE)
        return "T_FIRE_" + (Object.entries(FIRE).find(([, v]) => v === a)?.[0] || "?");
    if (op === T.MOV)
        return "T_MOV_" + (Object.entries(PORT).find(([, v]) => v === a)?.[0] || "?");
    if (op === T.BR)
        return "T_BR_" + (Object.entries(BR).find(([, v]) => v === a)?.[0] || "?");
    return T_NAMES[op] || "T_?";
}

export function mnemonic(family: string, ins: Ins): string {
    if (family === "accumulator")
        return String(ins.op);
    if (family === "custom") {
        if (ins.op === "T_FIRE") {
            const name = Object.entries(FIRE).find(([, v]) => v === ins.a)?.[0] || "?";
            return "T_FIRE_" + name;
        }
        if (ins.op === "T_MOV") {
            const name = Object.entries(PORT).find(([, v]) => v === ins.a)?.[0] || "?";
            return "T_MOV_" + name;
        }
        if (ins.op === "T_BR") {
            const name = Object.entries(BR).find(([, v]) => v === ins.a)?.[0] || "?";
            return "T_BR_" + name;
        }
        return String(ins.op);
    }
    return String(ins.op);
}

export function isKnownFamily(name: string): boolean {
    return FAMILIES.includes(name);
}

// --- shared cross-module types ---------------------------------------------

import type { Constant } from "../bytecode.js";

/** Operand signature a backend's lowerer may use. */
export interface Sig {
    kind: string;
    fields: string;
}

/** Sealed wire image for one prototype. */
export interface BytecodeImage {
    words: number[][];
    codec: string;
    mask: number;
    endian: string;
    sig: Sig;
    axes: string;
}

export interface Shape {
    arith: number;
    calls: number;
    branches: number;
    size: number;
}

/** Op mnemonic -> wire number. */
export type WireMap = Record<string, number>;

/** A lowered prototype: native ops plus the metadata the linker/encoder attach. */
export interface LoweredProto {
    family: string;
    K: Constant[];
    code: Ins[];
    nParams: number;
    isVararg: boolean;
    upvalues: [number, number][];
    protos: LoweredProto[];
    maxRegs: number;
    mnemonics: string[];
    id?: number;
    shape?: Shape;
    image?: BytecodeImage | null;
    profile?: Profile;
}

/** A pluggable backend registered at runtime, or a resolved builtin. */
export interface BackendSpec {
    name: string;
    lower: (chunk: any) => LoweredProto;
    profile: Profile;
    tag?: number;
    builtin?: boolean;
    exec?: (proto: LoweredProto, args: unknown[], ups: unknown[], env: unknown, gas: unknown) => unknown[];
    emit?: (seed: number) => string;
    wires?: (seed: number) => WireMap;
}
