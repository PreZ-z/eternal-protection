/**
 * Eternal Protection V2 — ProtectionProfile API
 * See ARCHITECTURE_V2.md (locked).
 */

export type ProtectionTier = "lite" | "standard" | "hostile";

export interface ProtectionProfile {
  tier: ProtectionTier;
  seed?: number;
  /** Hostile — Eternal ARX+base85 runtime envelope (load). Default false: Roblox has no load(). */
  outerBlob?: boolean;
  /** Bytecode / VIP-handler CFF. Hostile default true (Phase 66 VIP handler CFF). */
  cff?: boolean;
  /** Hostile default true — unique-VM handler variants. */
  uniqueHandlers?: boolean;
  /** Default: lite 0, standard 0 (no Luraph wrap), hostile 4 */
  decoyCount?: number;
  /**
   * Experimental Hostile reentry: the shipped chunk is a coroutine.wrap
   * so a yield inside the VM can resume. Default off — closure/call
   * interaction is not the supported path.
   */
  reentrant?: boolean;
}

/** Fully expanded profile with all fields resolved. */
export interface ResolvedProfile {
  tier: ProtectionTier;
  seed: number;
  outerBlob: boolean;
  cff: boolean;
  uniqueHandlers: boolean;
  decoyCount: number;
  /** Constants encryption: xor | lattice2 | lattice4 */
  stringCipher: "xor" | "lattice2" | "lattice4";
  /** Elite Special Bytecode pack (Hostile). */
  esb: boolean;
  /** Opcode fusion superops. */
  fusion: boolean;
  /** Prefer VIP+=1 SoA interpreter (Hostile max path). */
  vipSoa: boolean;
  /**
   * VIP SoA dispatch preference.
   * Hostile+uniqueHandlers: ignored for selection — pickHostileVipDispatch(seed)
   * chooses binary-tree | dual-bank | xor-masked per-build (default/doc: binary-tree).
   */
  vipDispatch: "binary-tree" | "table" | "dual-bank" | "xor-masked";
  /** Hostile only. Default false. */
  reentrant: boolean;
}

const TIER_DEFAULTS: Record<
  ProtectionTier,
  Omit<ResolvedProfile, "tier" | "seed">
> = {
  lite: {
    outerBlob: false,
    cff: false,
    uniqueHandlers: false,
    decoyCount: 0,
    stringCipher: "lattice2",
    esb: false,
    fusion: false,
    vipSoa: false,
    vipDispatch: "table",
    reentrant: false,
  },
  standard: {
    outerBlob: false,
    cff: false,
    uniqueHandlers: false,
    decoyCount: 0,
    stringCipher: "lattice4",
    esb: false,
    fusion: true,
    vipSoa: false,
    vipDispatch: "table",
    reentrant: false,
  },
  hostile: {
    outerBlob: false,
    cff: true,
    uniqueHandlers: true,
    decoyCount: 8,
    stringCipher: "lattice4",
    esb: true,
    fusion: true,
    vipSoa: true,
    vipDispatch: "binary-tree",
    reentrant: false,
  },
};

function isTier(v: unknown): v is ProtectionTier {
  return v === "lite" || v === "standard" || v === "hostile";
}

/**
 * Expand a tier name or partial profile into a fully resolved profile.
 */
export function resolveProfile(
  input?: Partial<ProtectionProfile> | ProtectionTier
): ResolvedProfile {
  let tier: ProtectionTier = "standard";
  let partial: Partial<ProtectionProfile> = {};

  if (input === undefined) {
    tier = "standard";
  } else if (typeof input === "string") {
    if (!isTier(input)) {
      throw new Error(`Unknown protection tier: ${String(input)}`);
    }
    tier = input;
  } else {
    partial = input;
    tier = isTier(partial.tier) ? partial.tier : "standard";
  }

  const base = TIER_DEFAULTS[tier];
  // Auto seed: time ^ random (protect() then mixes source hash — not Date.now-only)
  const seed =
    typeof partial.seed === "number" && Number.isFinite(partial.seed)
      ? partial.seed >>> 0
      : (Date.now() ^
          (Math.floor(Math.random() * 0xffffffff) >>> 0) ^
          ((typeof process !== "undefined" && process.hrtime
            ? process.hrtime()[1]
            : 0) >>> 0)) >>> 0;

  // Hostile-only gates
  const outerBlob =
    tier === "hostile"
      ? partial.outerBlob !== undefined
        ? !!partial.outerBlob
        : base.outerBlob
      : false;

  const uniqueHandlers =
    partial.uniqueHandlers !== undefined
      ? !!partial.uniqueHandlers
      : base.uniqueHandlers;

  const decoyCount =
    typeof partial.decoyCount === "number" && partial.decoyCount >= 0
      ? Math.floor(partial.decoyCount)
      : base.decoyCount;

  const cff = partial.cff !== undefined ? !!partial.cff : base.cff;

  return {
    tier,
    seed,
    outerBlob,
    cff,
    uniqueHandlers: tier === "hostile" ? uniqueHandlers : false,
    decoyCount,
    stringCipher: base.stringCipher,
    esb: tier === "hostile" ? base.esb : false,
    fusion: base.fusion,
    vipSoa: tier === "hostile" ? base.vipSoa : false,
    vipDispatch: base.vipDispatch,
    reentrant: tier === "hostile" ? !!partial.reentrant : false,
  };
}
