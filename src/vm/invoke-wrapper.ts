/**
 * Phase 54/75 — outermost ship: polymorphic chaos hull.
 * Eternal shield / AT is NEVER here — wrapChaosHull is structure-only
 * (no setmetatable, no error(), no .char). AT stays inside the VIP.
 * Roblox stdlib is on `_ENV` (`_G.setmetatable` is nil).
 */
import { wrapChaosHull } from "./chaos-hull.js";
import {
  foldOuterKey16,
  type EnvlogAtPlan,
} from "./eternal-envlog-at.js";
import {
  type RbxAtPlan,
} from "./eternal-rbx-at.js";

export type InvokeRng = () => number;

export function foldOuterCryptoKey(plan: EnvlogAtPlan, rbx?: RbxAtPlan): number {
  let s = foldOuterKey16(plan.mix);
  if (rbx) s = (s + foldOuterKey16(rbx.mix)) >>> 0;
  return s === 0 ? 1 : s;
}

export function wrapInvokeSurface(
  inner: string,
  rng: InvokeRng,
  _plan: EnvlogAtPlan,
  _rbx?: RbxAtPlan,
  hullSkin?: number
): string {
  return wrapChaosHull(inner, rng, hullSkin);
}

export function looksLikeInvokeWrap(src: string): boolean {
  const t = src.trim();
  if (!/^return\b/.test(t)) return false;
  return /function\s*\(/.test(t);
}
