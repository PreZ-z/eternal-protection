/**
 * Family bytecode layouts.
 *
 * The lowerer emits native ops. This module is the only place that turns
 * those ops into wire words. The Lua runtime asks for the same map, so the
 * encoder and the decoder cannot drift.
 *
 *   register      raw triadic opcode numbers (no rename)
 *   stack         full permutation, handler-table index
 *   accumulator   shuffle inside a nibble bank (floor(op/16) stays valid)
 *   hybrid        shuffle inside a fence (reg < 32, jump >= 32, stack >= 64)
 *   custom        full permutation of transport triggers
 */
import { A, profileOf } from "./model.js";
import type { BytecodeImage, LoweredProto, Profile, Sig, WireMap } from "./model.js";
import { extraBackend } from "./registry.js";

interface CipherParams {
    codec: string;
    mask: number;
    endian: string;
}

function rngOf(seed: number): () => number {
    let x = seed >>> 0;
    if (x === 0) x = 0x9e3779b9;
    return () => {
        x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
        return x;
    };
}

function shuffle<T>(list: T[], rng: () => number): T[] {
    const a = list.slice();
    for (let i = a.length - 1; i > 0; i--) {
        const j = rng() % (i + 1);
        const t = a[i];
        a[i] = a[j];
        a[j] = t;
    }
    return a;
}

export function stackWires(seed: number): WireMap {
    const names = [
        "S_PUSHK", "S_PUSHNIL", "S_PUSHB", "S_PUSHI", "S_PUSHT", "S_LOAD", "S_STORE",
        "S_ADD", "S_SUB", "S_MUL", "S_DIV", "S_MOD", "S_POW", "S_IDIV",
        "S_UNM", "S_NOT", "S_LEN", "S_CAT", "S_EQ", "S_LT", "S_LE",
        "S_JMP", "S_JMPT", "S_JMPF", "S_GETG", "S_SETG", "S_GETT", "S_SETT",
        "S_CALLN", "S_CALLV", "S_RET", "S_RETV", "S_GETU", "S_SETU", "S_CLSR", "S_CLOSE",
        "S_VARG", "S_SETL", "S_TFOR", "S_IPREP",
    ];
    const slots = shuffle(names.map((_, i) => i + 1), rngOf(seed));
    const map: WireMap = {};
    names.forEach((n, i) => { map[n] = slots[i]; });
    return map;
}

export function accWires(seed: number): WireMap {
    const rng = rngOf(seed ^ 0xac00);
    const entries = Object.entries(A).map(([name, num]) => ({ name: "A_" + name, num }));
    const banks = new Map<number, { name: string; num: number }[]>();
    for (const e of entries) {
        const b = Math.floor(e.num / 16);
        if (!banks.has(b)) banks.set(b, []);
        banks.get(b)!.push(e);
    }
    const map: WireMap = {};
    for (const group of banks.values()) {
        const nums = shuffle(group.map((g) => g.num), rng);
        group.forEach((g, i) => { map[g.name] = nums[i]; });
    }
    return map;
}

export function hybridWires(seed: number): WireMap {
    const rng = rngOf(seed ^ 0xab1d);
    const reg = ["H_RMOVE", "H_RLOADK", "H_RLOADN", "H_RLOADB", "H_RGETG", "H_RSETG", "H_RGETU", "H_RSETU", "H_RCLSR", "H_RCALL", "H_RCALLV", "H_RRET", "H_RRETV", "H_RVARG", "H_RSETL", "H_RCLOSE", "H_RTFOR", "H_RIPREP"];
    const jmp = ["H_JMP", "H_JMPT", "H_JMPF"];
    const stk = ["H_SPUSH", "H_SPUSHK", "H_SPUSHI", "H_SPUSHB", "H_SPUSHT", "H_SPOP", "H_SADD", "H_SSUB", "H_SMUL", "H_SDIV", "H_SMOD", "H_SPOW", "H_SIDIV", "H_SUNM", "H_SNOT", "H_SLEN", "H_SCAT", "H_SEQ", "H_SLT", "H_SLE", "H_SGETT", "H_SSETT"];
    const map: WireMap = {};
    const put = (ns: string[], base: number) => {
        const slots = shuffle(ns.map((_, i) => base + i), rng);
        ns.forEach((n, i) => { map[n] = slots[i]; });
    };
    put(reg, 1);
    put(jmp, 32);
    put(stk, 64);
    return map;
}

export function customWires(seed: number): WireMap {
    const names = ["T_MOV", "T_FIRE", "T_BR", "T_CALL", "T_CALLV", "T_RET", "T_RETV", "T_CLSR", "T_CLOSE", "T_VARG", "T_SETL", "T_TFOR", "T_GETU", "T_SETU", "T_IPREP"];
    const slots = shuffle(names.map((_, i) => i + 1), rngOf(seed ^ 0x7a00));
    const map: WireMap = {};
    names.forEach((n, i) => { map[n] = slots[i]; });
    return map;
}

/** Wire map shared by the encoder and that family's Lua decoder. */
export function wiresFor(family: string, seed: number): WireMap | null {
    const s = seed >>> 0;
    if (family === "register") return null;
    if (family === "stack") return stackWires(s ^ 0x57ac);
    if (family === "accumulator") return accWires(s);
    if (family === "hybrid") return hybridWires(s);
    if (family === "custom") return customWires(s);
    const extra = extraBackend(family);
    if (extra && typeof extra.wires === "function")
        return extra.wires(s);
    throw new Error(`no bytecode layout for ${family}`);
}

/** Operand shape the lowerer is allowed to use. Two backends must not share one. */
export function sigFor(profile: Profile): Sig {
    if (profile.backend === "register")
        return { kind: "triadic", fields: "abc" };
    if (profile.backend === "stack")
        return { kind: "zero-address", fields: "tos" };
    if (profile.backend === "accumulator")
        return { kind: "accum", fields: "a" };
    if (profile.backend === "hybrid")
        return { kind: "mixed", fields: "reg|stack" };
    if (profile.backend === "custom")
        return { kind: "transport", fields: "port" };
    return { kind: profile.operandModel || "custom", fields: profile.layout || "?" };
}

/**
 * Schedule shared by encodeImage and the Lua open step.
 * plain leaves operands alone. add/sub are exact on both JS and Lua numbers.
 * be swaps the operand slots; le does not.
 */
export function cipherParams(profile: Profile, seed: number): CipherParams {
    const endian = profile.endian === "be" ? "be" : "le";
    if (profile.codec === "plain")
        return { codec: "plain", mask: 0, endian };
    const mixed = ((seed >>> 0) ^ (profile.salt >>> 0)) || 1;
    const x = Math.imul(mixed ^ (mixed >>> 16), 0x45d9f3b) >>> 0;
    const mask = (x & 0xffff) || 1;
    const codec = profile.codec === "sub" ? "sub" : "add";
    return { codec, mask, endian };
}

function applyOperand(value: number, params: CipherParams): number {
    const n = value | 0;
    if (params.codec === "plain")
        return n;
    if (params.codec === "add")
        return (n + params.mask) | 0;
    return (n - params.mask) | 0;
}

function undoOperand(value: number, params: CipherParams): number {
    const n = value | 0;
    if (params.codec === "plain")
        return n;
    if (params.codec === "add")
        return (n - params.mask) | 0;
    return (n + params.mask) | 0;
}

export function encodeWords(proto: LoweredProto, seed: number): number[][] {
    const profile = proto.profile || profileOf(proto.family);
    const params = cipherParams(profile, seed);
    const wires = wiresFor(proto.family, seed);
    return proto.code.map((ins) => {
        const w: number | undefined = wires ? wires[ins.op] : (Number(ins.op) | 0);
        if (w === undefined)
            throw new Error("unwired " + ins.op);
        const a = applyOperand(ins.a | 0, params);
        const b = applyOperand(ins.b | 0, params);
        const c = applyOperand(ins.c | 0, params);
        if (params.endian === "be")
            return [w | 0, c, b, a];
        return [w | 0, a, b, c];
    });
}

export function decodeWords(words: number[][], profile: Profile, seed: number): number[][] {
    const params = cipherParams(profile, seed);
    return words.map((word) => {
        if (params.endian === "be")
            return [word[0] | 0, undoOperand(word[3], params), undoOperand(word[2], params), undoOperand(word[1], params)];
        return [word[0] | 0, undoOperand(word[1], params), undoOperand(word[2], params), undoOperand(word[3], params)];
    });
}

/** Native ops -> wire image. Encoder and the Lua runtime share cipherParams. */
export function encodeImage(proto: LoweredProto, seed: number): BytecodeImage {
    const profile = proto.profile || profileOf(proto.family);
    const params = cipherParams(profile, seed);
    return {
        words: encodeWords(proto, seed),
        codec: params.codec,
        mask: params.mask,
        endian: params.endian,
        sig: sigFor(profile),
        axes: profile.fingerprint,
    };
}

/** Lua that restores native operands before dispatch. */
export function luaOpen(profile: Profile, seed: number): string {
    const params = cipherParams(profile, seed);
    const expr = params.codec === "add"
        ? `n-${params.mask}`
        : params.codec === "sub"
            ? `n+${params.mask}`
            : "n";
    const packed = params.endian === "be"
        ? "{w[1],u(w[4]),u(w[3]),u(w[2])}"
        : "{w[1],u(w[2]),u(w[3]),u(w[4])}";
    return `local function u(n) return ${expr} end local _raw=C C={} for _i=1,#_raw do local w=_raw[_i] C[_i]=${packed} end`;
}

function luaLit(v: unknown): string {
    if (v === null || v === undefined) return "nil";
    if (v === true) return "true";
    if (v === false) return "false";
    if (typeof v === "number") {
        if (!Number.isFinite(v)) throw new Error("non-finite constant");
        return Object.is(v, -0) ? "-0.0" : String(v);
    }
    if (typeof v === "string") {
        let o = "\"";
        for (let i = 0; i < v.length; i++) {
            const c = v.charCodeAt(i);
            if (c === 34 || c === 92) o += "\\" + v[i];
            else if (c === 10) o += "\\n";
            else if (c === 13) o += "\\r";
            else if (c < 32 || c > 126) o += "\\" + String(c).padStart(3, "0");
            else o += v[i];
        }
        return o + "\"";
    }
    throw new Error("unsupported constant");
}

const FAM_TAG: Record<string, number> = { register: 0, stack: 1, accumulator: 2, hybrid: 3, custom: 4 };

export function encodeLiteral(proto: LoweredProto, seed: number): string {
    const words = proto.image && proto.image.words ? proto.image.words : encodeWords(proto, seed);
    const k = proto.K.map(luaLit).join(",");
    const c = words.map((w) => `{${w[0]},${w[1]},${w[2]},${w[3]}}`).join(",");
    const u = proto.upvalues.map(([loc, idx]) => `{${loc | 0},${idx | 0}}`).join(",");
    const ch = (proto.protos || []).map((kid) => {
        const cu = (kid.upvalues || []).map(([loc, idx]) => `{${loc | 0},${idx | 0}}`).join(",");
        return `{id=${kid.id! | 0},u={${cu}}}`;
    }).join(",");
    const known: number | undefined = FAM_TAG[proto.family];
    const extra = known === undefined ? extraBackend(proto.family) : null;
    const fam: number | null | undefined = known !== undefined ? known : (extra && extra.tag);
    if (fam === undefined || fam === null)
        throw new Error("untagged " + proto.family);
    return `{f=${fam},id=${proto.id! | 0},np=${proto.nParams | 0},va=${proto.isVararg ? "true" : "false"},k={${k}},c={${c}},u={${u}},ch={${ch}}}`;
}
