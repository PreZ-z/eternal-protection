/**
 * PC/VIP mac — Phase 16 anti-tamper mid-run
 *
 * Running keyed checksum over the executed op stream; periodic verify against
 * a build-time SoA integrity mac (post-shuffle plaintext columns). Mismatch →
 * polymorphic fail. Catches mid-run bytecode table patches.
 *
 * Phase 18: expected-mac / seed / oddMul / salt can be Coil-hidden so static
 * CF/MAC constants are not plaintext in the shipped Hostile one-liner.
 * Phase 29: optional Spark seal on expect (arc-flash over Coil ciphertext).
 * Phase 38: macFoldStyle poly — surface MBA/fold-order variants, same final mac.
 * CHUNK #2 (2026-09-16): Hostile expect = sponge keyed tag over
 *   cipherDigest ∥ layoutId ∥ envFp ∥ blobLen (fail-closed; no soft Adler fallback).
 *
 * ZERO fixed fail strings (caller supplies emitFailStmt).
 */

import {
  emitCoilMacTagPreludeLua,
  type CoilMacTagBlob,
} from "./eternal-coil.js";
import { emitLuaImulU32 as emitImulU32 } from "./lua-imul.js";
import {
  emitSpongeAbsorbTagLua,
  type SpongeTagProfile,
} from "./eternal-sponge-tag.js";
import { depthWord } from "./eternal-depth.js";

export type VipMacRng = () => number;

export interface VipMacProfile {
  seed: number;
  oddMul: number;
  rot: number;
  salt: number;
  /** Verify every N executed ops (8..32) */
  period: number;
  /** Build-time mac of plaintext SoA (after shuffle, before field-protect) */
  expect: number;
  /** Main-chunk instruction count — nested protos skip full verify */
  expectLen: number;
}

/** Phase 38: per-build VIP mac fold surface (same final mac; changes Lua shape). */
export type MacFoldStyle = 0 | 1 | 2 | 3;

export function pickMacFoldStyle(seed: number): MacFoldStyle {
  return ((seed >>> 18) % 4) as MacFoldStyle;
}

function u32(x: number): number {
  return x >>> 0;
}

function rotl32(x: number, r: number): number {
  r &= 31;
  if (r === 0) return u32(x);
  return u32((x << r) | (x >>> (32 - r)));
}


function oddU32(rng: VipMacRng): number {
  return (1 + Math.floor(rng() * 0x7ffffffe) * 2) >>> 0;
}

export function createVipMacProfile(rng: VipMacRng): Omit<VipMacProfile, "expect" | "expectLen"> {
  return {
    seed: ((1 + Math.floor(rng() * 0xfffffffe)) ^ depthWord(28)) >>> 0,
    oddMul: (oddU32(rng) ^ (depthWord(34) & 0xfffffffe)) | 1,
    rot: 1 + Math.floor(rng() * 31),
    salt: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    period: 8 + Math.floor(rng() * 25),
  };
}

/** Keyed integrity mac over SoA columns (must match Lua recompute). */
export function macSoaColumns(
  soa: { O: number[]; A: number[]; B: number[]; C: number[] },
  seed: number,
  oddMul: number,
  rot: number,
  salt: number
): number {
  let h = u32(seed ^ salt);
  const n = soa.O.length;
  for (let i = 0; i < n; i++) {
    const vip = i + 1;
    h = u32(h + (soa.O[i]! & 0xff));
    h = rotl32(h, rot);
    h = u32(h ^ Math.imul(soa.A[i]! | 0, oddMul));
    h = u32(h + (soa.B[i]! | 0) + vip);
    h = rotl32(h, (rot + 3) & 31 || 1);
    h = u32(h ^ (soa.C[i]! | 0) ^ salt);
  }
  h = u32(h ^ n);
  if (h === 0) h = 1;
  return h >>> 0;
}

export function finalizeVipMacProfile(
  base: Omit<VipMacProfile, "expect" | "expectLen">,
  soa: { O: number[]; A: number[]; B: number[]; C: number[] }
): VipMacProfile {
  return {
    ...base,
    expect: macSoaColumns(soa, base.seed, base.oddMul, base.rot, base.salt),
    expectLen: soa.O.length,
  };
}

/**
 * Emit rotl surface for mac fold — all styles compute identical rotl32.
 * style 0: identity (current)
 * style 1: temp-assign (XOR-then surface naming)
 * style 2: bor operand swap (rotate-mix)
 * style 3: nested do + identity XOR 0 (mul-mix wrap)
 */
function emitMacRotl(v: string, rInit: string, style: MacFoldStyle): string {
  if (style === 0) {
    return (
      `do local _rr=${rInit};local _sh=bit32.band(32-_rr,31);` +
      `if _sh==0 then ${v}=bit32.band(bit32.lshift(${v},_rr),0xFFFFFFFF) ` +
      `else ${v}=bit32.band(bit32.bor(bit32.lshift(${v},_rr),bit32.rshift(${v},_sh)),0xFFFFFFFF) end end;`
    );
  }
  if (style === 1) {
    return (
      `do local _rr=${rInit};local _sh=bit32.band(32-_rr,31);local _t;` +
      `if _sh==0 then _t=bit32.band(bit32.lshift(${v},_rr),0xFFFFFFFF) ` +
      `else _t=bit32.band(bit32.bor(bit32.lshift(${v},_rr),bit32.rshift(${v},_sh)),0xFFFFFFFF) end;` +
      `${v}=_t;_t=nil;end;`
    );
  }
  if (style === 2) {
    return (
      `do local _sh,_rr;_rr=${rInit};_sh=bit32.band(32-_rr,31);` +
      `if _sh==0 then ${v}=bit32.band(bit32.lshift(${v},_rr),0xFFFFFFFF) ` +
      `else ${v}=bit32.band(bit32.bor(bit32.rshift(${v},_sh),bit32.lshift(${v},_rr)),0xFFFFFFFF) end end;`
    );
  }
  return (
    `do do local _rr=${rInit};local _sh=bit32.band(32-_rr,31);` +
    `if _sh==0 then ${v}=bit32.bxor(bit32.band(bit32.lshift(${v},_rr),0xFFFFFFFF),0) ` +
    `else ${v}=bit32.bxor(bit32.band(bit32.bor(bit32.lshift(${v},_rr),bit32.rshift(${v},_sh)),0xFFFFFFFF),0) end end end;`
  );
}

/**
 * Emit Lua snippets for VIP loop:
 * - prelude locals (_pm running, _pc step counter)
 * - per-op update (after op/A/B/C fetched)
 * - periodic verify vs expect (recompute full SoA mac)
 *
 * When coilBlob is set (Hostile Phase 18), mac-tag words are Coil-opened
 * instead of emitting plaintext expect/seed/oddMul/salt literals.
 */
/** Hostile sponge AAD — fail-closed keyed tag (CHUNK #2 / #2b). */
export interface VipMacSpongeOpts {
  profile: SpongeTagProfile;
  /**
   * Cipher digest input to mid-run sponge.
   * Prefer Lua expr of live pre-decrypt gate digest (e.g. "_spCdGate");
   * number = baked build digest (weaker; avoid claiming full live bind).
   */
  cipherDigest: number | string;
  layoutId: number;
  blobLen: number;
  /** Runtime env fingerprint local name (e.g. _EFP) — must be in scope at verify */
  envFpName: string;
}

export function emitVipMacLoopParts(
  profile: VipMacProfile,
  names: { O: string; A: string; B: string; C: string; vip: string; op: string },
  failStmt: string,
  coilBlob?: CoilMacTagBlob,
  /** Phase 23: outer-scope inner-AT accumulator; XOR into seed/salt after Coil open */
  innerAtName?: string,
  /** P1: Eternal Manifold contrib — XOR into seed/salt with IAT */
  manifoldName?: string,
  /** Phase 29: Spark-open expect Lua (writes Coil-ct into _spEx) before Coil */
  sparkExpectOpenLua?: string,
  /** Phase 31: Ash-open seed/oddMul/salt Lua (writes Coil-ct into _as*) before Coil */
  ashSeedOpenLua?: string,
  /** Phase 38: mac fold surface style (default 0) */
  macFoldStyle?: MacFoldStyle,
  /** CHUNK #2: Hostile sponge keyed tag (replaces soft Adler expect compare) */
  sponge?: VipMacSpongeOpts
): { prelude: string; update: string; verify: string } {
  const { O, A, B, C, vip, op } = names;
  const fold: MacFoldStyle = macFoldStyle ?? 0;

  let prelude = coilBlob
    ? emitCoilMacTagPreludeLua(
        coilBlob,
        profile.rot,
        profile.period,
        sparkExpectOpenLua,
        ashSeedOpenLua
      )
    : `local _pmSeed=${profile.seed >>> 0};local _pm=${profile.seed >>> 0};local _pc=0;` +
      `local _pmEx=${profile.expect >>> 0};` +
      `local _pmMul=${profile.oddMul >>> 0};` +
      `local _pmRot=${profile.rot};` +
      `local _pmSalt=${profile.salt >>> 0};` +
      `local _pmPer=${profile.period};`;

  // Coil (and plaintext path) store UNMIXED seed/salt; fold inner AT at runtime so
  // NOP of probes leaves seed/salt wrong → mac expect mismatch.
  if (innerAtName) {
    prelude +=
      `_pmSeed=bit32.bxor(_pmSeed,${innerAtName});` +
      `_pmSalt=bit32.bxor(_pmSalt,${innerAtName});` +
      `_pm=_pmSeed;`;
  }
  if (manifoldName) {
    prelude +=
      `_pmSeed=bit32.bxor(_pmSeed,${manifoldName});` +
      `_pmSalt=bit32.bxor(_pmSalt,${manifoldName});` +
      `_pm=_pmSeed;`;
  }

  // Surface variants — all semantically identical to style 0.
  let add1: string;
  let xorMul: string;
  let add2: string;
  let xorC: string;
  let add1H: string;
  let xorMulH: string;
  let add2H: string;
  let xorCH: string;

  if (fold === 0) {
    add1 = `_pm=bit32.band(_pm+${op},0xFFFFFFFF);`;
    xorMul = `_pm=bit32.bxor(_pm,${emitImulU32(`${A}[${vip}]`, "_pmMul")});`;
    add2 = `_pm=bit32.band(_pm+${B}[${vip}]+${vip},0xFFFFFFFF);`;
    xorC = `_pm=bit32.bxor(_pm,${C}[${vip}],_pmSalt);`;
    add1H = `_h=bit32.band(_h+bit32.band(${O}[_i],0xFF),0xFFFFFFFF);`;
    xorMulH = `_h=bit32.bxor(_h,${emitImulU32(`${A}[_i]`, "_pmMul")});`;
    add2H = `_h=bit32.band(_h+${B}[_i]+_i,0xFFFFFFFF);`;
    xorCH = `_h=bit32.bxor(_h,${C}[_i],_pmSalt);`;
  } else if (fold === 1) {
    // XOR-then-ADD surface: commutative operand swaps
    add1 = `_pm=bit32.band(${op}+_pm,0xFFFFFFFF);`;
    xorMul = `_pm=bit32.bxor(${emitImulU32("_pmMul", `${A}[${vip}]`)},_pm);`;
    add2 = `_pm=bit32.band(${vip}+${B}[${vip}]+_pm,0xFFFFFFFF);`;
    xorC = `_pm=bit32.bxor(_pm,_pmSalt,${C}[${vip}]);`;
    add1H = `_h=bit32.band(bit32.band(${O}[_i],0xFF)+_h,0xFFFFFFFF);`;
    xorMulH = `_h=bit32.bxor(${emitImulU32("_pmMul", `${A}[_i]`)},_h);`;
    add2H = `_h=bit32.band(_i+${B}[_i]+_h,0xFFFFFFFF);`;
    xorCH = `_h=bit32.bxor(_h,_pmSalt,${C}[_i]);`;
  } else if (fold === 2) {
    // rotate-mix: identity XOR 0 / nested bxor on C/salt
    add1 = `_pm=bit32.band(bit32.bxor(0,_pm+${op}),0xFFFFFFFF);`;
    xorMul = `do local _m=${emitImulU32(`${A}[${vip}]`, "_pmMul")};_pm=bit32.bxor(_pm,_m);_m=nil;end;`;
    add2 = `_pm=bit32.band(bit32.bxor(0,_pm+${B}[${vip}]+${vip}),0xFFFFFFFF);`;
    xorC = `_pm=bit32.bxor(bit32.bxor(_pm,${C}[${vip}]),_pmSalt);`;
    add1H = `_h=bit32.band(bit32.bxor(0,_h+bit32.band(${O}[_i],0xFF)),0xFFFFFFFF);`;
    xorMulH = `do local _m=${emitImulU32(`${A}[_i]`, "_pmMul")};_h=bit32.bxor(_h,_m);_m=nil;end;`;
    add2H = `_h=bit32.band(bit32.bxor(0,_h+${B}[_i]+_i),0xFFFFFFFF);`;
    xorCH = `_h=bit32.bxor(bit32.bxor(_h,${C}[_i]),_pmSalt);`;
  } else {
    // mul-mix: temp locals + bor(0,…) identity
    add1 = `do local _a=${op};_pm=bit32.band(_pm+_a,0xFFFFFFFF);_a=nil;end;`;
    xorMul = `_pm=bit32.bxor(_pm,${emitImulU32(`${A}[${vip}]`, "_pmMul")});`;
    add2 = `do local _a=${B}[${vip}]+${vip};_pm=bit32.band(_pm+_a,0xFFFFFFFF);_a=nil;end;`;
    xorC = `_pm=bit32.bxor(${C}[${vip}],_pm,_pmSalt);`;
    add1H = `do local _a=bit32.band(${O}[_i],0xFF);_h=bit32.band(_h+_a,0xFFFFFFFF);_a=nil;end;`;
    xorMulH = `_h=bit32.bxor(_h,${emitImulU32(`${A}[_i]`, "_pmMul")});`;
    add2H = `do local _a=${B}[_i]+_i;_h=bit32.band(_h+_a,0xFFFFFFFF);_a=nil;end;`;
    xorCH = `_h=bit32.bxor(${C}[_i],_h,_pmSalt);`;
  }

  const rot2Pm = emitMacRotlPeriod("_pm", fold);
  const rot2H = emitMacRotlPeriod("_h", fold);

  const updateFixed =
    add1 +
    emitMacRotl("_pm", "_pmRot", fold) +
    xorMul +
    add2 +
    rot2Pm +
    xorC +
    `_pc=_pc+1;`;

  let verify: string;
  if (sponge) {
    // #2b: mid-run re-verifies sponge(liveGateDigest ∥ layout ∥ env ∥ blobLen) vs Coil-opened expect.
    // Cipher columns are live-folded at pre-decrypt into _spCdGate (passed as cipherDigest expr).
    // Fail-closed — no soft Adler / plaintext SoA mac compare on Hostile.
    const cdExpr =
      typeof sponge.cipherDigest === "string"
        ? sponge.cipherDigest
        : String(sponge.cipherDigest >>> 0);
    const absorb = emitSpongeAbsorbTagLua(
      {
        cipherDigest: cdExpr,
        layoutId: String(sponge.layoutId >>> 0),
        envFp: sponge.envFpName,
        blobLen: String(sponge.blobLen >>> 0),
        out: "_spTg",
      },
      sponge.profile
    );
    verify =
      `if _pc%_pmPer==0 and #${O}==${profile.expectLen} then ` +
      `do local _spTg=0;${absorb}if _spTg~=_pmEx then ${failStmt} end;_spTg=nil;end;` +
      `if _pm==0 then ${failStmt} end;` +
      `end`;
  } else {
    verify =
      `if _pc%_pmPer==0 and #${O}==${profile.expectLen} then ` +
      `local _h=bit32.bxor(_pmSeed,_pmSalt);` +
      `for _i=1,#${O} do ` +
      add1H +
      emitMacRotl("_h", "_pmRot", fold) +
      xorMulH +
      add2H +
      rot2H +
      xorCH +
      `end;` +
      `_h=bit32.bxor(_h,#${O});if _h==0 then _h=1 end;` +
      `if _h~=_pmEx then ${failStmt} end;` +
      `if _pm==0 then ${failStmt} end;` +
      `end`;
  }

  return { prelude, update: updateFixed, verify };
}

/** Second rotl in mac fold: rot = (pmRot+3)&31 || 1 — style-surface variants. */
function emitMacRotlPeriod(v: string, style: MacFoldStyle): string {
  if (style === 0) {
    return (
      `do local _rr=bit32.band(_pmRot+3,31);if _rr==0 then _rr=1 end;local _sh=bit32.band(32-_rr,31);` +
      `if _sh==0 then ${v}=bit32.band(bit32.lshift(${v},_rr),0xFFFFFFFF) ` +
      `else ${v}=bit32.band(bit32.bor(bit32.lshift(${v},_rr),bit32.rshift(${v},_sh)),0xFFFFFFFF) end end;`
    );
  }
  if (style === 1) {
    return (
      `do local _rr=bit32.band(_pmRot+3,31);if _rr==0 then _rr=1 end;local _sh=bit32.band(32-_rr,31);local _t;` +
      `if _sh==0 then _t=bit32.band(bit32.lshift(${v},_rr),0xFFFFFFFF) ` +
      `else _t=bit32.band(bit32.bor(bit32.lshift(${v},_rr),bit32.rshift(${v},_sh)),0xFFFFFFFF) end;` +
      `${v}=_t;_t=nil;end;`
    );
  }
  if (style === 2) {
    return (
      `do local _sh,_rr;_rr=bit32.band(_pmRot+3,31);if _rr==0 then _rr=1 end;_sh=bit32.band(32-_rr,31);` +
      `if _sh==0 then ${v}=bit32.band(bit32.lshift(${v},_rr),0xFFFFFFFF) ` +
      `else ${v}=bit32.band(bit32.bor(bit32.rshift(${v},_sh),bit32.lshift(${v},_rr)),0xFFFFFFFF) end end;`
    );
  }
  return (
    `do do local _rr=bit32.band(_pmRot+3,31);if _rr==0 then _rr=1 end;local _sh=bit32.band(32-_rr,31);` +
    `if _sh==0 then ${v}=bit32.bxor(bit32.band(bit32.lshift(${v},_rr),0xFFFFFFFF),0) ` +
    `else ${v}=bit32.bxor(bit32.band(bit32.bor(bit32.lshift(${v},_rr),bit32.rshift(${v},_sh)),0xFFFFFFFF),0) end end end;`
  );
}
