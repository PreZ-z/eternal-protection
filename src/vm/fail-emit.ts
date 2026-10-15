/**
 * Polymorphic fail emission — no stable plaintext/hex fail string across builds.
 * Prefer silent / non-string fails on AT paths (harder to string-xref).
 * P0e: never emit self-recursive stack-overflow bombs (Roblox/Studio host safety).
 */

export type FailRng = () => number;

export type FailKind = "silent" | "loop" | "opaque-error" | "overflow" | "auto";

export type FailCtx = {
  kind?: FailKind;
  /** Prefer silent / non-string (AT paths) */
  at?: boolean;
  /** VIP index var — silent poison sets to huge */
  vip?: string;
  /** IP / PC var — silent poison sets to huge */
  ip?: string;
};

export type FailProfile = {
  /** Build-unique tag (not emitted as a message) */
  tag: number;
  preferSilent: boolean;
};

export function createFailProfile(rng: FailRng): FailProfile {
  return {
    tag: (Math.floor(rng() * 0xffffffff) >>> 0),
    preferSilent: rng() < 0.75,
  };
}

function pickKind(rng: FailRng, ctx?: FailCtx): Exclude<FailKind, "auto"> {
  if (ctx?.kind && ctx.kind !== "auto") {
    if (ctx.at && ctx.kind === "opaque-error") return "silent";
    return ctx.kind;
  }
  // AT / VIP poison: silent only. error() / error(nil) / string.char are the
  // env-logger nil + invalid-char hits on the live VIP.
  if (ctx?.at || ctx?.vip || ctx?.ip) return "silent";
  return "silent";
}

function emitSilent(rng: FailRng, ctx?: FailCtx): string {
  const huge = (0x20000000 + Math.floor(rng() * 0x1fffffff)) >>> 0;
  if (ctx?.vip) {
    return `${ctx.vip}=${huge};return`;
  }
  if (ctx?.ip) {
    return `${ctx.ip}=${huge};return`;
  }
  return `do return end`;
}

function emitLoop(rng: FailRng): string {
  void rng;
  return `do return end`;
}

/** Never error() / string.char — those are the env-logger nil + char hits. */
function emitOpaqueError(rng: FailRng): string {
  void rng;
  return `do return end`;
}


/**
 * P0e: former self-recursive \`local function f()f()end;f()\` retired —
 * Roblox/Studio reports \`stack overflow in '_gyk24'\` and is hostile to deep C/Luau stacks.
 * Keep kind for API compat; emit opaque error instead (finite, non-recursive).
 */
function emitOverflow(rng: FailRng): string {
  void rng;
  return emitOpaqueError(rng);
}

/**
 * Full Luau statement used at fail sites (`if … then ${emitFailStmt(rng)} end`).
 */
export function emitFailStmt(rng: FailRng, ctx?: FailCtx): string {
  const kind = pickKind(rng, ctx);
  switch (kind) {
    case "silent":
      return emitSilent(rng, ctx);
    case "loop":
      return emitLoop(rng);
    case "opaque-error":
      return emitOpaqueError(rng);
    case "overflow":
      return emitOverflow(rng);
  }
}

/**
 * Expression suitable for `error(${emitFailExpr(rng)})` — nil / number / opaque char.
 */
export function emitFailExpr(rng: FailRng): string {
  const style = Math.floor(rng() * 3);
  if (style === 0) return `nil`;
  if (style === 1) return String(1 + Math.floor(rng() * 99999));
  const x = 1 + Math.floor(rng() * 200);
  const y = 1 + Math.floor(rng() * 200);
  return `((${x}+${y})%65536)`;
}


/** Convenience: statement; optional kind overrides ctx.kind */
export function emitFail(rng: FailRng, kind?: FailKind, ctx?: FailCtx): string {
  return emitFailStmt(rng, { ...ctx, kind: kind ?? ctx?.kind });
}
