/**
 * Eternal Hearth — anti-agent-dump (P2)
 *
 * Runtime Lua probes (dump(pcall), load source, debug.info, game/Instance)
 * were an init checklist Radium L3 lifted even when names were interned.
 * Contrib is baked 0. Analysis-env defense is the sponge + iat bake: skip
 * or hook the mill and keys are wrong. No dump/load/debug/game probes.
 *
 * Allowlist: Roblox / CLI / fengari all get contrib 0.
 * ZERO error(), Kick, Heartbeat, load(), string.char.
 */

/** SHA-256 IV, not ASCII 'HEAR' / 0x0BADF00D. */
export const HEARTH_POISON = 0x6a09e667;

/**
 * Build-time expected contrib on clean CLI / Roblox allowlist.
 * Always 0 — no runtime probe.
 */
export function expectedHearthContrib(): number {
  return 0;
}

export function mixWithHearth(salt: number, hearth: number): number {
  return (salt ^ hearth) >>> 0;
}

/**
 * Emit Lua assigning `outName` to 0. No greppable dump/load/debug/game
 * checklist for env-loggers to peel as a layer.
 */
export function emitHearthContribLua(outName: string): string {
  return `local ${outName}=0;`;
}

/**
 * Envelope pre-load gate is a no-op. Hooked load is defeated by the VIP
 * mill (wrong iat → wrong keys), not by a dumpable init probe.
 */
export function emitHearthEnvelopeGateLua(
  _hearthName: string,
  _plaintextName: string,
  _failStmt: string
): string {
  return "";
}

/**
 * Loader-hook check is a no-op. `debug.info(loader)` was the intern leak
 * (`debug`/`info`/`[C]`) Radium walked as `_zbj`.
 */
export function emitHearthLoaderHookCheckLua(
  _hearthName: string,
  _loaderRef: string
): string {
  return "";
}
