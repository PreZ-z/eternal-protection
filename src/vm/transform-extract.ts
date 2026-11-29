/**
 * Phase 67 — TRANSFORM(CONTROL_FLOW, EXTRACT)
 *
 * Luraph v15 applies these to *non-virtualized* code (loader, AT, Invoke).
 * EXTRACT lifts each statement into its own local function so a matcher
 * looking for sequential probes misses. CONTROL_FLOW then flattens the
 * call sequence through a bit32-free state machine.
 */

import { emitCffMachine } from "./cff-state-machine.js";

export type XfRng = () => number;

function ident(rng: XfRng, n = 3): string {
  const a = "abcdefghjkmnpqrstuvwxyz";
  let s = "_";
  for (let i = 0; i < n; i++) s += a[Math.floor(rng() * a.length)]!;
  return s;
}

/** EXTRACT: each stmt → local function _e() stmt end. Returns decls + call names. */
export function emitExtract(stmts: string[], rng: XfRng): { decls: string; calls: string[] } {
  const cleaned = stmts.map((s) => s.replace(/;+$/, "").trim()).filter((s) => s.length > 0);
  if (cleaned.length === 0) return { decls: "", calls: [] };
  const names: string[] = [];
  let decls = "";
  for (const s of cleaned) {
    const n = ident(rng, 2 + Math.floor(rng() * 2));
    names.push(n);
    decls += `local function ${n}() ${s} end;`;
  }
  return { decls, calls: names.map((n) => `${n}()`) };
}

/** CONTROL_FLOW + EXTRACT. Empty input → empty string. */
export function emitTransformCfExtract(stmts: string[], rng: XfRng): string {
  const { decls, calls } = emitExtract(stmts, rng);
  if (calls.length === 0) return "";
  if (calls.length === 1) return decls + calls[0]! + ";";
  const cf = emitCffMachine(rng, calls, {
    bit32Free: true,
    dead: 1 + Math.floor(rng() * 3),
    style: rng() < 0.55 ? 0 : 2,
    nops: Math.floor(rng() * 2),
  });
  return decls + cf;
}
