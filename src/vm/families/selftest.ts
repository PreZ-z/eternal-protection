import { lex } from "../../lexer/Lexer.js";
import { parse } from "../../parser/Parser.js";
import { regCompile } from "../RegCompiler.js";
import type { RegBytecodeChunk } from "../bytecode.js";
import { lowerProto, lowerBody } from "./lower.js";
import { linkProgram } from "./engine.js";
import { run, multi } from "./exec.js";
import { wiresFor, encodeImage, decodeWords, sigFor } from "./bytecode.js";
import { A, FAMILY_AXES, makeProfile, profileOf } from "./model.js";
import type { LoweredProto } from "./model.js";
import { registerBackend, unregisterBackend } from "./registry.js";
import { compileFunction } from "./compile.js";

const FAM = ["stack", "accumulator", "hybrid", "custom"];

function compile(source: string): RegBytecodeChunk {
    const { tokens, errors } = lex(source);
    if (errors.length)
        throw new Error(errors.map((e) => e.message).join("; "));
    return regCompile(parse(tokens));
}

function eq(a: unknown, b: unknown): boolean {
    if (Array.isArray(a) && Array.isArray(b)) {
        return a.length === b.length && a.every((v, i) => v === b[i]);
    }
    return false;
}

const cases: [string, unknown[]][] = [
    ["return 1+2", [3]],
    ["return 7-2", [5]],
    ["return 6*7", [42]],
    ["return 8/2", [4]],
    ["return 7%4", [3]],
    ["return 2^5", [32]],
    ["return 7//2", [3]],
    ["return -5", [-5]],
    ["return not false", [true]],
    ["return not true", [false]],
    ["local s='ab' return #s", [2]],
    ["return 'a'..'b'..1", ["ab1"]],
    ["local a=10 local b=a+5 return b", [15]],
    ["local s=0 for i=1,4 do s=s+i end return s", [10]],
    ["local s=0 for i=4,1,-1 do s=s+i end return s", [10]],
    ["if 1<2 then return 7 else return 9 end", [7]],
    ["if 2<1 then return 7 else return 9 end", [9]],
    ["return (true and 5) or 9", [5]],
    ["return (false and 5) or 9", [9]],
    ["return 1==1", [true]],
    ["return 1~=1", [false]],
    ["return 2>=2", [true]],
    ["return 3>5", [false]],
    ["local t={n=3} return t.n", [3]],
    ["local t={} t[2]=8 return t[2]", [8]],
    ["local function f(x) return x*2 end return f(4)", [8]],
    ["local x=1 local function g() x=x+1 return x end g() return g()", [3]],
    ["local s=0 while s<3 do s=s+1 end return s", [3]],
    ["local s=0 repeat s=s+1 until s==3 return s", [3]],
    ["local function f(a,...) return ... end return f(1,2,3)", [2, 3]],
    ["local t={a=1} function t:f(x) return self.a+x end return t:f(4)", [5]],
    ["local t={} for i=1,3 do t[i]=i*i end return t[1], t[2], t[3]", [1, 4, 9]],
    ["local function f() return 4,5 end local a,b=f() return a,b", [4, 5]],
    ["local function f() return 8,9 end local t={1,f()} return t[1],t[2],t[3]", [1, 8, 9]],
];

function env(): Record<string, unknown> {
    return {
        ipairs(t: any) {
            let i = 0;
            const iter = () => {
                i++;
                if (!t.m.has(i)) return multi([]);
                return multi([i, t.m.get(i)]);
            };
            return multi([iter, t, 0]);
        },
    };
}

let failed = 0;
for (const [src, expect] of cases) {
    let chunk: RegBytecodeChunk;
    try {
        chunk = compile(src);
    }
    catch (err) {
        console.log("PARSE", src, (err as Error).message);
        failed++;
        continue;
    }
    for (const fam of FAM) {
        try {
            const prog = lowerProto(chunk, fam);
            const got = run(prog, [], [], env());
            if (!eq(got, expect)) {
                console.log("FAIL", fam, src, "got", got, "expect", expect);
                console.log("  mnem", prog.mnemonics.join(" "));
                failed++;
            }
        }
        catch (err) {
            console.log("ERR", fam, src, (err as Error).message);
            failed++;
        }
    }
}

const sample = lowerProto(compile("local a=1 local b=2 return a+b"), "stack");
const acc = lowerProto(compile("local a=1 local b=2 return a+b"), "accumulator");
const hy = lowerProto(compile("local a=1 local b=2 return a+b"), "hybrid");
const cu = lowerProto(compile("local a=1 local b=2 return a+b"), "custom");
const sets = [sample, acc, hy, cu].map((p) => new Set(p.mnemonics));
for (let i = 0; i < sets.length; i++) {
    for (let j = i + 1; j < sets.length; j++) {
        const overlap = [...sets[i]].filter((m) => sets[j].has(m));
        if (overlap.length) {
            console.log("OVERLAP", overlap);
            failed++;
        }
    }
}
const axes = FAM.map((f) => JSON.stringify(FAMILY_AXES[f]));
if (new Set(axes).size !== FAM.length) {
    console.log("AXES not distinct");
    failed++;
}
if (!sample.mnemonics.includes("S_ADD") || !acc.mnemonics.includes("A_ADD") || !hy.mnemonics.includes("H_SADD") || !cu.mnemonics.some((m) => m.startsWith("T_FIRE_ADD"))) {
    console.log("ALU shape missing", sample.mnemonics, acc.mnemonics, hy.mnemonics, cu.mnemonics);
    failed++;
}
const mixSrc = "local x=10\nlocal function inc()\n x=x+1\n return x\nend\nlocal function twice()\n inc()\n return inc()\nend\nreturn twice()";
const mix = linkProgram(compile(mixSrc), 0);
const mixFams: string[] = [];
(function walk(p: LoweredProto) { mixFams.push(p.family); for (const c of p.protos) walk(c); })(mix);
if (new Set(mixFams).size < 3) {
    console.log("MIX families", mixFams);
    failed++;
}
try {
    const got = run(mix, [], [], env());
    if (!eq(got, [12])) {
        console.log("MIX got", got, mixFams);
        failed++;
    }
}
catch (err) {
    console.log("MIX err", (err as Error).message, mixFams);
    failed++;
}
for (const [src, expect] of cases) {
    for (let s = 0; s < 5; s++) {
        try {
            const prog = linkProgram(compile(src), s);
            const got = run(prog, [], [], env());
            if (!eq(got, expect)) {
                const fams: string[] = [];
                (function walk(p: LoweredProto) { fams.push(p.family); for (const c of p.protos) walk(c); })(prog);
                console.log("LINK", s, fams.join(">"), src, "got", got, "expect", expect);
                failed++;
            }
        }
        catch (err) {
            console.log("LINKERR", s, src, (err as Error).message);
            failed++;
        }
    }
}
const prints = ["register", "stack", "accumulator", "hybrid", "custom"].map((name) => profileOf(name).fingerprint);
if (new Set(prints).size !== 5) {
    console.log("PROFILE overlap", prints);
    failed++;
}
const accMap = wiresFor("accumulator", 5)!;
for (const [name, num] of Object.entries(A)) {
    const wire = accMap["A_" + name];
    if (Math.floor(wire / 16) !== Math.floor(num / 16)) {
        console.log("ACC bank broke", name, num, wire);
        failed++;
    }
}
const hyMap = wiresFor("hybrid", 5)!;
if (!(hyMap.H_RMOVE < 32 && hyMap.H_JMP >= 32 && hyMap.H_JMP < 64 && hyMap.H_SADD >= 64)) {
    console.log("HYBRID fence broke", hyMap.H_RMOVE, hyMap.H_JMP, hyMap.H_SADD);
    failed++;
}
if (JSON.stringify(wiresFor("stack", 1)) === JSON.stringify(wiresFor("stack", 2))) {
    console.log("STACK layout not seeded");
    failed++;
}
const regOnly = linkProgram(compile("return 1"), 1);
if (!regOnly.profile || regOnly.profile.backend !== regOnly.family) {
    console.log("PROFILE missing", regOnly.family, regOnly.profile);
    failed++;
}
if (!regOnly.image || regOnly.image.codec !== regOnly.profile!.codec) {
    console.log("IMAGE missing", regOnly.family, regOnly.image);
    failed++;
}
const sigs = ["register", "stack", "accumulator", "hybrid", "custom"].map((name) => sigFor(profileOf(name)).kind);
if (new Set(sigs).size !== 5) {
    console.log("SIG overlap", sigs);
    failed++;
}
const axesFull = ["register", "stack", "accumulator", "hybrid", "custom"].map((name) => profileOf(name).axes().join("|"));
if (new Set(axesFull).size !== 5) {
    console.log("AXES overlap", axesFull);
    failed++;
}
function checkRoundtrip(src: string, seed: number): void {
    const prog = linkProgram(compile(src), seed);
    (function walk(p: LoweredProto) {
        const back = decodeWords(p.image!.words, p.profile!, seed);
        const wires = wiresFor(p.family, seed);
        if (back.length !== p.code.length) {
            console.log("ROUND len", p.family);
            failed++;
        }
        for (let i = 0; i < p.code.length; i++) {
            const ins = p.code[i];
            const op = wires ? wires[ins.op] : (Number(ins.op) | 0);
            if (back[i][0] !== op || back[i][1] !== (ins.a | 0) || back[i][2] !== (ins.b | 0) || back[i][3] !== (ins.c | 0)) {
                console.log("ROUND", p.family, i, back[i], ins, op);
                failed++;
                break;
            }
        }
        if (p.image!.endian !== p.profile!.endian || p.image!.codec !== p.profile!.codec) {
            console.log("IMAGE codec", p.family, p.image);
            failed++;
        }
        for (const c of p.protos) walk(c);
    })(prog);
}
checkRoundtrip("local s=0 for i=1,4,-1 do s=s+i end return s", 9);
checkRoundtrip("local function a(x) return x+1 end local function b() return a(4) end return b()", 3);
let pluginThrew = false;
try {
    registerBackend({
        name: "probe",
        profile: profileOf("stack"),
        lower: (chunk: any) => lowerBody(chunk, "stack"),
    });
}
catch {
    pluginThrew = true;
}
if (!pluginThrew) {
    console.log("PLUGIN collision accepted");
    failed++;
    unregisterBackend("probe");
}
const probeProfile = makeProfile({
    backend: "probe",
    isa: "probe-stack",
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
    salt: 0x1111,
});
registerBackend({
    name: "probe",
    profile: probeProfile,
    lower(chunk: any) {
        const body = lowerBody(chunk, "stack");
        body.family = "probe";
        return body;
    },
    exec(proto: any, args: any, ups: any, env2: any, gas: any) {
        return run({ ...proto, family: "stack" }, args, ups, env2, gas);
    },
    wires(seed: number) {
        return wiresFor("stack", seed)!;
    },
});
try {
    const probe = compileFunction(compile("return 1+2"), "probe");
    probe.image = encodeImage(probe, 4);
    const got = run(probe, [], [], env());
    if (probe.family !== "probe" || probe.profile!.fingerprint === profileOf("stack").fingerprint || !eq(got, [3])) {
        console.log("PLUGIN exec", probe.family, got);
        failed++;
    }
    const back = decodeWords(probe.image!.words, probe.profile!, 4);
    if (back.length !== probe.code.length) {
        console.log("PLUGIN image");
        failed++;
    }
}
finally {
    unregisterBackend("probe");
}
console.log(failed === 0 ? "JS-EXEC OK" : `JS-EXEC FAILURES ${failed}`);
process.exit(failed === 0 ? 0 : 1);
