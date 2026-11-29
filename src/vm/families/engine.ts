import { FAMILY_AXES, FAMILIES, profileOf } from "./model.js";
import type { LoweredProto } from "./model.js";
import { lowerProto } from "./lower.js";
import { emitLinked } from "./emit.js";
import { run } from "./exec.js";
import { compileProgram } from "./driver.js";
import { compileFunction, resolveBackend } from "./compile.js";
import { registerBackend, unregisterBackend } from "./registry.js";
import type { RegBytecodeChunk } from "../bytecode.js";

function walkFamilies(node: LoweredProto, out: string[] = []): string[] {
    out.push(node.family);
    for (const child of node.protos || [])
        walkFamilies(child, out);
    return out;
}

/** Per-function backend selection, then one shared emit of the runtimes. */
export function linkProgram(chunk: RegBytecodeChunk, seed = 1): LoweredProto {
    return compileProgram(chunk, seed >>> 0);
}

export function generateLinkedVM(chunk: RegBytecodeChunk, seed = 1) {
    const prog = linkProgram(chunk, seed >>> 0);
    const output = emitLinked(prog, seed >>> 0);
    return {
        output,
        seed: seed >>> 0,
        prog,
        families: walkFamilies(prog),
        axes: FAMILY_AXES,
    };
}

export function generateFamilyVM(chunk: RegBytecodeChunk, family: string, seed = 1) {
    if (!FAMILIES.includes(family) || family === "register") {
        throw new Error(`vm family must be stack, accumulator, hybrid, or custom (got ${family})`);
    }
    const prog = lowerProto(chunk, family);
    const output = emitLinked(prog, seed >>> 0);
    return {
        output,
        family,
        seed: seed >>> 0,
        axes: FAMILY_AXES[family],
        mnemonics: prog.mnemonics,
        prog,
    };
}

export function execLowered(prog: LoweredProto, args: unknown[], env: Record<string, unknown>) {
    return run(prog, args, [], env);
}

export { FAMILY_AXES, FAMILIES, profileOf, lowerProto, compileProgram, compileFunction, resolveBackend, registerBackend, unregisterBackend, run };
