/**
 * Extra backends plug in here. Built-in families stay in model.js.
 * A new architecture registers a profile, a lowerer, and optionally
 * an executor and a Lua runtime. It does not get its own parser.
 */
import { FAMILIES, profileOf } from "./model.js";
import type { BackendSpec } from "./model.js";

const extras = new Map<string, BackendSpec>();
let nextTag = 5;

export function registerBackend(spec: BackendSpec): BackendSpec {
    if (!spec || typeof spec.name !== "string" || typeof spec.lower !== "function")
        throw new Error("backend needs a name and a lowerer");
    if (!spec.profile || typeof spec.profile.fingerprint !== "string" || typeof spec.profile.axes !== "function")
        throw new Error(`backend ${spec.name || "?"} needs a profile from makeProfile`);
    if (spec.profile.axes().length < 8)
        throw new Error(`backend ${spec.name} profile is missing axes`);
    if (FAMILIES.includes(spec.name) || extras.has(spec.name))
        throw new Error(`backend ${spec.name} already registered`);
    const fp = spec.profile.fingerprint;
    for (const name of FAMILIES) {
        if (profileOf(name).fingerprint === fp)
            throw new Error(`backend ${spec.name} collides with ${name}`);
    }
    for (const [name, prev] of extras) {
        if (prev.profile.fingerprint === fp)
            throw new Error(`backend ${spec.name} collides with ${name}`);
    }
    const tag = nextTag++;
    const stored: BackendSpec = { ...spec, tag };
    extras.set(spec.name, stored);
    return stored;
}

export function unregisterBackend(name: string): void {
    extras.delete(name);
}

export function extraBackend(name: string): BackendSpec | null {
    return extras.get(name) || null;
}

export function extraBackends(): BackendSpec[] {
    return [...extras.values()];
}
