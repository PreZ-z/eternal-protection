/**
 * Elite CF — opaque predicates + handler mini-CFF
 * Phase 6: prefer runtime/loop opaques that survive trivial constant-folding.
 */
import {
  opaqueTrueLoop,
  opaqueFalseLoop,
  opaqueTrueSecret,
  opaqueFalseSecret,
  type OpaqueSecret,
} from "./opaque-pred.js";
import { emitCffMachine, type CffStyle } from "./cff-state-machine.js";

export type CFRng = () => number;

export type { OpaqueSecret };

/** Always-true: runtime loop accum (not `7*7==49`). */
export function opaqueTrue(rng: CFRng): string {
  return opaqueTrueLoop(rng);
}

export function opaqueFalse(rng: CFRng): string {
  return opaqueFalseLoop(rng);
}

/** Build-secret opaque when K-length / seed mix is known. */
export function opaqueTrueWithSecret(rng: CFRng, s: OpaqueSecret): string {
  return opaqueTrueSecret(rng, s);
}

export function opaqueFalseWithSecret(rng: CFRng, s: OpaqueSecret): string {
  return opaqueFalseSecret(rng, s);
}

export function deadSnippet(rng: CFRng, R: string, ip: string): string {
  const t = "_d" + Math.floor(rng() * 9999);
  return `do local ${t}=bit32.bxor(${ip} or 0,0) end`;
}

export function wrapHandlerEliteCFF(body: string, rng: CFRng, R: string, ip: string): string {
  if (!body || body.length < 2) return body;
  if (body.includes("return ")) return wrapVipHandlerCff(body, rng);
  const dummy = `do local _=${ip} or 0;_=_+(${R} and 0 or 0) end`;
  const nDead = 3 + Math.floor(rng() * 6);
  const nops = Math.floor(rng() * 3);
  const blocks = rng() < 0.55 ? [dummy, body] : rng() < 0.5 ? [body, dummy] : [body];
  const styles: CffStyle[] = body.includes("return ") ? [0, 2, 3, 4] : [0, 1, 2, 3, 4];
  return emitCffMachine(rng, blocks, {
    dead: nDead,
    style: styles[Math.floor(rng() * styles.length)]!,
    nops,
  });
}

/**
 * Phase 66/75 — VIP handler CFF. Handlers `return vip+1`; style-1 (function
 * table) would swallow that return. Styles 0/2/3/4 keep return as handler exit.
 */
export function wrapVipHandlerCff(body: string, rng: CFRng): string {
  if (!body || body.length < 8) return body;
  const n = 1 + Math.floor(rng() * 9);
  const dummy = `do local _c=${n};_c=_c+0 end`;
  const blocks = rng() < 0.75 ? [dummy, body] : [body];
  const styles: CffStyle[] = [0, 2, 3, 4];
  return emitCffMachine(rng, blocks, {
    bit32Free: true,
    dead: 4 + Math.floor(rng() * 6),
    style: styles[Math.floor(rng() * styles.length)]!,
    nops: 1 + Math.floor(rng() * 2),
  });
}

export function emitOpaqueGate(rng: CFRng): string {
  const ot = opaqueTrue(rng);
  return `if ${ot} then else end`;
}

export function emitOpaqueGateWithSecret(
  rng: CFRng,
  s: OpaqueSecret,
  failStmt: string
): string {
  return `if not(${opaqueTrueSecret(rng, s)}) then ${failStmt} end`;
}
