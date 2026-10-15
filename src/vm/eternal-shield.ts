/**
 * Eternal Shield — WynFuscate + IronBrew1 residue, baked into iat.
 *
 * Not a peelable init program (Prometheus `valid` block). Not handler
 * prefixes. Luraph v15 binds integrity into the decode key; we mix this
 * residue + mill/C15 seal into iat so skip-AT garbles Weave/Tide/K2.
 * ZERO error(), Kick, Heartbeat. No interned AT API names.
 */

import { derivePoison } from "./at-poison.js";

export type ShieldRng = () => number;

export type ShieldPlan = {
  mix: number[];
  poison: number[];
};

export function createShieldPlan(rng: ShieldRng): ShieldPlan {
  const mix: number[] = [];
  const poison: number[] = [];
  for (let i = 0; i < 10; i++) {
    mix.push((1 + Math.floor(rng() * 0xfffffffe)) >>> 0);
    poison.push(derivePoison(mix[i]!, mix[i]!, i));
  }
  return { mix, poison };
}

export function expectedShieldContrib(plan: ShieldPlan): number {
  let x = 0;
  for (const m of plan.mix) x = (x + (m >>> 0)) >>> 0;
  return x;
}

/**
 * Handler-fused live AT — retired as a layer (0.41).
 * Luraph v15 binds integrity into the decode key; Prometheus puts a
 * peelable `valid` block first. We do not ship either. Residue is baked
 * into iat; mill+C15 seal protects the encryption. This emitter is a
 * no-op so a stale fusedAt opt cannot reintroduce `(_ENV or _G)`.
 */
export function emitFusedAtLua(_o: {
  iatName: string;
  poison: number;
  onceName: string;
  lane?: number;
}): string {
  return "";
}

/** Loop tick removed — `type(type)` was an env-logger signature. */
export function emitFusedLoopTick(_iatName: string, _poison: number): string {
  return "";
}
