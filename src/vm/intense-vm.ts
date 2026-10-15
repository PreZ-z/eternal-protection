/**
 * Phase 67 — Intense VM Structure (Luraph premium analogue)
 *
 * VM init is not a linear list of probes. Stages become methods on a
 * scrambled table; a bit32-free CFF machine calls them. A dump of the
 * interpreter is a method table + state machine, not a checklist.
 */

import { emitCffMachine } from "./cff-state-machine.js";

export type IntenseRng = () => number;

function ident(rng: IntenseRng, n = 3): string {
  const a = "abcdefghjkmnpqrstuvwxyz";
  let s = "_";
  for (let i = 0; i < n; i++) s += a[Math.floor(rng() * a.length)]!;
  return s;
}

function dummy(rng: IntenseRng): string {
  const q = ident(rng, 2);
  const n = 1 + Math.floor(rng() * 9);
  const k = Math.floor(rng() * 4);
  if (k === 0) return `local ${q}=${n}`;
  if (k === 1) return `do local ${q}=${n};${q}=${q}+0 end`;
  if (k === 2) return `if ${n}>0 then local ${q}=1 end`;
  return `do local ${q}=${n}*1;${q}=${q}-0 end`;
}

/**
 * Factor `stages` into methods on a table, then CFF-dispatch the real calls.
 * Stages must not introduce locals that later code needs — they close over
 * existing upvalues (iat, env, …).
 */
export function emitIntenseVmStructure(rng: IntenseRng, stages: string[]): string {
  const cleaned = stages.map((s) => s.replace(/;+$/, "").trim()).filter((s) => s.length > 0);
  if (cleaned.length === 0) return "";
  const tbl = ident(rng, 3);
  const names = cleaned.map(() => ident(rng, 2 + Math.floor(rng() * 2)));
  const used = new Set(names);
  let lua = `local ${tbl}={};`;
  for (let i = 0; i < cleaned.length; i++) {
    lua += `${tbl}.${names[i]}=function() ${cleaned[i]!} end;`;
  }
  const nDecoy = 2 + Math.floor(rng() * 4);
  for (let d = 0; d < nDecoy; d++) {
    let dn = ident(rng, 2);
    while (used.has(dn)) dn = ident(rng, 3);
    used.add(dn);
    lua += `${tbl}.${dn}=function() ${dummy(rng)} end;`;
  }
  const calls = names.map((n) => `${tbl}.${n}()`);
  lua += emitCffMachine(rng, calls, {
    bit32Free: true,
    dead: 2 + Math.floor(rng() * 3),
    style: rng() < 0.5 ? 0 : 2,
    nops: 1 + Math.floor(rng() * 2),
  });
  lua += `;${tbl}=nil;`;
  return lua;
}
