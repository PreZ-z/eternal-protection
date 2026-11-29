/**
 * Pick a backend per prototype and compile the chunk.
 *
 * Selection is the shape of THIS function (not a coin flip, not one VM
 * renamed): call-heavy -> stack, arithmetic -> accumulator, branchy -> hybrid,
 * call-only leftover -> custom, straight-line data -> register.
 * A family already used in this program is skipped until every backend has
 * been used, and two neighbours never share a backend.
 */
import { FAMILIES } from "./model.js";
import type { LoweredProto, Shape } from "./model.js";
import { compileFunction } from "./compile.js";
import { encodeImage } from "./bytecode.js";
import type { RegBytecodeChunk } from "../bytecode.js";

const ARITH = new Set([10, 11, 12, 13, 14, 15, 16, 17, 19, 20]);
const CALL = new Set([27, 28, 36]);
const BRANCH = new Set([21, 22, 23, 24, 25, 26, 30, 31, 32]);

interface SelectCtx {
    seed: number;
    id: number;
    used: Set<string>;
    prev: string | null;
    names: string[];
}

export function protoShape(chunk: RegBytecodeChunk): Shape {
    let arith = 0;
    let calls = 0;
    let branches = 0;
    const code = chunk.code || [];
    for (let i = 0; i < code.length; i += 4) {
        const op = code[i] | 0;
        if (ARITH.has(op)) arith++;
        else if (CALL.has(op)) calls++;
        else if (BRANCH.has(op)) branches++;
    }
    return { arith, calls, branches, size: arith + calls + branches };
}

export function preferBackend(shape: Shape): string {
    if (shape.calls > 0 && shape.calls >= shape.arith && shape.calls >= shape.branches)
        return "stack";
    if (shape.arith > 0 && shape.arith >= shape.branches)
        return "accumulator";
    if (shape.branches > 0)
        return "hybrid";
    if (shape.calls > 0)
        return "custom";
    return "register";
}

export function selectBackend(shape: Shape, ctx: SelectCtx): string {
    const names = ctx.names || FAMILIES;
    const prefer = preferBackend(shape);
    const start = Math.max(0, names.indexOf(prefer));
    let choice: string | null = null;
    for (let i = 0; i < names.length; i++) {
        const name = names[(start + i) % names.length];
        if (!ctx.used.has(name)) {
            choice = name;
            break;
        }
    }
    if (choice === null) {
        const base = (start + (ctx.id | 0) + (ctx.seed >>> 0)) % names.length;
        choice = names[base];
    }
    if (choice === ctx.prev)
        choice = names[(names.indexOf(choice) + 1) % names.length];
    return choice;
}

export function compileProgram(chunk: RegBytecodeChunk, seed = 1, pool: string[] | null = null): LoweredProto {
    const names = pool || FAMILIES;
    let n = 0;
    const ctx: SelectCtx = { seed: seed >>> 0, id: 0, used: new Set<string>(), prev: null, names };
    function walk(node: RegBytecodeChunk): LoweredProto {
        ctx.id = n;
        const id = n++;
        const shape = protoShape(node);
        const backend = selectBackend(shape, ctx);
        ctx.used.add(backend);
        ctx.prev = backend;
        const body = compileFunction(node, backend);
        body.id = id;
        body.shape = shape;
        body.protos = (node.protos || []).map(walk);
        body.image = encodeImage(body, ctx.seed);
        return body;
    }
    return walk(chunk);
}
