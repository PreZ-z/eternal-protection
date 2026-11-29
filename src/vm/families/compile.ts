/**
 * Compile one prototype onto one backend.
 *
 * Stages, shared by every architecture:
 *   register IR  ->  profile  ->  family lowerer  ->  native ops
 * The driver assigns children, then bytecode.encodeImage seals the layout.
 * This file does not parse and does not recurse.
 */
import { isKnownFamily, profileOf } from "./model.js";
import type { BackendSpec, LoweredProto } from "./model.js";
import { lowerBody, lowerRegister } from "./lower.js";
import { extraBackend } from "./registry.js";
import type { RegBytecodeChunk } from "../bytecode.js";

const LOWER: Record<string, (chunk: RegBytecodeChunk) => LoweredProto> = {
    register: lowerRegister,
    stack: (chunk) => lowerBody(chunk, "stack"),
    accumulator: (chunk) => lowerBody(chunk, "accumulator"),
    hybrid: (chunk) => lowerBody(chunk, "hybrid"),
    custom: (chunk) => lowerBody(chunk, "custom"),
};

export function resolveBackend(name: string): BackendSpec {
    const extra = extraBackend(name);
    if (extra)
        return extra;
    const lower = LOWER[name];
    if (!isKnownFamily(name) || !lower)
        throw new Error(`no compiler backend ${name}`);
    return { name, profile: profileOf(name), lower: lower as BackendSpec["lower"], builtin: true };
}

export function compileFunction(chunk: RegBytecodeChunk, backend: string): LoweredProto {
    const spec = resolveBackend(backend);
    const body = spec.lower(chunk);
    body.family = spec.name;
    body.profile = spec.profile;
    body.protos = [];
    body.image = null;
    return body;
}
