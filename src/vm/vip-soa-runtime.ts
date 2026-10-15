/**
 * Eternal Protection V2 — VIP SoA runtime emitter
 *
 * Interprets parallel arrays O[], A[], B[], C[] with vip as instruction index.
 * CHUNK #4 / Move A: optional non-linear physical VIP via next[] (+ JMP rewrite).
 * Does NOT rematerialize to flat AoS for the main loop.
 *
 * Phase 3: closures/upvalues + TFORLOOP/ITERPREP; nested protos via recursive run.
 * Phase 6: unique handler body variants (hot ops); polymorphic stubs (no brand strings).
 * Phase 7: per-build dispatch polymorphism (binary-tree | dual-bank | xor-masked).
 * Phase 14: CF state key on JMP/FOR*; split handler fragments (weave-reconstituted).
 * Phase 16: PC/VIP mac (running keyed checksum + periodic SoA integrity).
 * Phase 18: Eternal Coil hides mac-tag / CFK plaintext constants.
 * Phase 28: VIP register naming schemes (poly dimension) + anti-dump LOADK.
 * Phase 29: handler nesting style poly + wire-salt-aware opts passthrough.
 * Phase 36: handlerOrderStyle poly (decl order/group independent of vipChunk).
 * Phase 37: dispatchNestStyle poly (dispatch shape wrap independent of handlerOrder).
 * Phase 38: macFoldStyle poly (VIP mac accumulate surface independent of dispatchNest).
 * Phase 39: saltMixStyle poly (Weave/Tide salt mix surface independent of macFold).
 * Phase 40: iatOrderStyle poly (IAT consecutive-XOR site emit order independent of saltMix).
 * Phase 41: laneOrderStyle poly (Horn mac-lane decrypt order independent of iatOrd).
 * Phase 42: tuskIdxStyle poly (Tusk lane-index bias independent of laneOrderStyle).
 * Phase 43: ivoryIdxStyle poly (Ivory lane-index bias independent of tuskIdxStyle/laneOrderStyle).
 * Phase 44: pearlIdxStyle poly (Pearl lane-index bias independent of ivoryIdxStyle/tuskIdxStyle).
 */

import { RegOp, REG_OPCODE_COUNT, RK_OFFSET } from "./bytecode.js";
import { emitFailStmt } from "./fail-emit.js";
import { applyVipPermAdvances } from "./vip-perm.js";
import { rewriteCursorAdvances, emitCursorPrelude } from "./cursor-split.js";
import { emitHelperPrelude } from "./handler-families.js";
import {
  SIMPLE_SECURE,
  emitSecurePrelude,
  emitSecureTrampoline,
} from "./secure-trampoline.js";
import type { Micro } from "./superop-compiler.js";
import {
  emitVipMacLoopParts,
  type VipMacSpongeOpts,
  type VipMacProfile,
  pickMacFoldStyle,
  type MacFoldStyle,
} from "./vip-mac.js";
import type { CoilMacTagBlob } from "./eternal-coil.js";
import {
  createUniqueVmProfile,
  pickVipHotVariant,
  type UniqueVmProfile,
} from "./unique-vm.js";
import type { OpaqueSecret } from "./opaque-pred.js";
import type { ChainProfile } from "./execution-chain.js";
import { emitChainWrapLua } from "./execution-chain.js";
import type { ProductProfile } from "./product-automaton.js";
import { emitProductXorLua } from "./product-automaton.js";
import type { DataCfProfile } from "./data-driven-cf.js";
import { emitDataCfUnmaskLua } from "./data-driven-cf.js";
import type { DriftProfile } from "./semantic-drift.js";
import { emitDriftModeUpdate, emitDriftAddLua } from "./semantic-drift.js";
import { emitMbaLutLua, MBA_LUT_NAME } from "./hard-mba.js";
import { planDistanceSplit, interleaveFragments } from "./distance-split.js";
import { emitJtLit } from "./hostile-semantic-stack.js";
import type { LiveAtProfile } from "./eternal-live-at.js";
import {
  emitKChainPrelude,
  emitK2Dispatchers,
  emitK1K3Step,
  emitK3ResultMix,
  emitK5Epilogue,
  type KChainNames,
} from "./k-chain.js";
import type { AsasaProfile } from "./whitebox-asasa.js";
import { emitLiveAtUnxorLua } from "./eternal-live-at.js";
import type { ResultChainProfile } from "./eternal-result-chain.js";
import {
  emitResultChainUnxorLua,
  emitResultChainCommitLua,
} from "./eternal-result-chain.js";
import type { OnyxProfile } from "./vm-family.js";
import { emitOnyxPeelLua, emitOnyxPrelude } from "./vm-family.js";
import { wrapVipHandlerCff } from "./control-flow-elite.js";
import { emitFusedAtLua } from "./eternal-shield.js";

export type VipRng = () => number;

export type VipSoaNames = {
  run: string;
  R: string;
  K: string;
  env: string;
  vip: string;
  O: string;
  A: string;
  B: string;
  C: string;
  op: string;
  RK: string;
  /** Phase 65: encrypt-until-use opener (K slot → string) */
  openK: string;
  /** nested proto table (passed into run) */
  protos: string;
  /** closed/open upvalue boxes for this activation */
  upvalues: string;
  /** open upvalue list for CLOSEUPVAL / CLOSURE capture */
  openUVs: string;
  /** multi-ret top (1-based last register index), like flat RegVM */
  top: string;
};

/** Hostile VIP dispatch modes (Phase 7). Default / seed%3==0: binary-tree. */
export type VipDispatchKind =
  | "binary-tree"
  | "table"
  | "dual-bank"
  | "xor-masked";

/** Documented Hostile default when uniqueHandlers picks per-build. */
export const VIP_DISPATCH_DEFAULT: VipDispatchKind = "binary-tree";

/** Per-build pick among the three Hostile modes (stable for a seed). */
export function pickHostileVipDispatch(seed: number): VipDispatchKind {
  const modes: VipDispatchKind[] = ["binary-tree", "dual-bank", "xor-masked"];
  return modes[(seed >>> 0) % 3]!;
}

export type VipSoaEmitOpts = {
  rng: VipRng;
  /** semantic opcode → wire opcode */
  encode: number[];
  usedSemantic: Set<number>;
  maxRegs: number;
  /**
   * Dispatch kind. Hostile uniqueHandlers picks per-build among
   * binary-tree | dual-bank | xor-masked (documented default: binary-tree).
   * "table" remains available for non-polymorphic / lite paths.
   */
  dispatch?: VipDispatchKind;
  /** optional fixed names (testing); otherwise randomized */
  names?: Partial<VipSoaNames>;
  /** per-semantic arg perm [pA,pB,pC] with values in {1,2,3}; default identity */
  argPerm?: number[][];
  /** Hostile: per-build MBA/algebraic body variants for hot ops */
  uniqueHandlers?: boolean;
  /** Optional unique-vm profile (created if uniqueHandlers and omitted) */
  uniqueVm?: UniqueVmProfile;
  /** Build-secret opaque for light handler gates (expr must be in run scope) */
  opaqueSecret?: OpaqueSecret;
  /**
   * Phase 14: outer-scope name of CF state key (additive subtracted from JMP/FOR* B).
   * Declared before run(); assigned after envelope/Lattice open. Handlers close over it.
   */
  cfKeyName?: string;
  /**
   * Phase 14: split handler bodies — outer table name; odd wires store body as
   * weave-encrypted fragments reconstituted to functions(a,b,c,R,K,env,RK,top,P,U,OU,run,vip)->vip|rets
   */
  splitTableName?: string;
  /**
   * Phase 15: instruction fusion noise — fake superop wire ids that alias real
   * handlers, plus optional decoy FUSED semantic handlers so static handler sets differ.
   */
  superopNoise?: {
    /** Extra wire bytes that dispatch to the same handler as aliasOfWire */
    aliases: { wire: number; aliasOfWire: number }[];
    /** Unused FUSED semantic ops to emit as decoy handlers (alias a live semantic) */
    decoyFused: { semantic: number; aliasSemantic: number }[];
  };
  /**
   * Phase 16: PC/VIP mac — running keyed checksum + periodic SoA integrity verify.
   */
  vipMac?: VipMacProfile;
  /**
   * Phase 18: Eternal Coil blob — hide mac-tag expect/seed/oddMul/salt (and CFK open elsewhere).
   */
  coilMacBlob?: CoilMacTagBlob;
  /** CHUNK #2: Hostile sponge keyed tag opts (fail-closed VIP-MAC). */
  vipMacSponge?: VipMacSpongeOpts;
  /**
   * CHUNK #4 / Move A: non-linear VIP→SoA.
   * nextLit = Lua table literal for next[]; entry = physical start index.
   */
  vipPerm?: { nextName: string; nextLit: string; entry: number };
  /** Numeric CF key — baked into JMP fragments (load() cannot see _CFK local). */
  cfKeyValue?: number;
  /**
   * Phase 23: inner-AT accumulator name (VIP body scope) mixed into mac seed/salt.
   */
  innerAtName?: string;
  /** P1 Eternal Manifold contrib local */
  manifoldName?: string;
  /**
   * Phase 28: VIP register naming scheme (per-build polymorphic dimension).
   */
  namingScheme?: VipNamingScheme;
  /**
   * Phase 29: handler function nesting style (per-build polymorphic dimension).
   * 0 = local function h()…end
   * 1 = local h;h=function()…end
   * 2 = local h=(function() local function _i()…end;return _i end)()
   */
  handlerNestStyle?: VipHandlerNestStyle;
  /**
   * Phase 29: Spark-open expect Lua for VIP mac prelude (Coil-over-Spark).
   */
  sparkExpectOpenLua?: string;
  /**
   * Phase 31: Ash-open seed/oddMul/salt Lua for VIP mac prelude (Coil-over-Ash).
   */
  ashSeedOpenLua?: string;
  /**
   * Phase 31: VIP main loop structure variant.
   */
  loopStyle?: VipLoopStyle;
  /**
   * Phase 36: handler declaration order/group style (per-build polymorphic).
   */
  handlerOrderStyle?: HandlerOrderStyle;
  /**
   * Phase 37: dispatch nest/wrap style (per-build polymorphic; independent of handlerOrder).
   */
  dispatchNestStyle?: DispatchNestStyle;
  /** Phase 38: VIP mac fold surface style */
  macFoldStyle?: MacFoldStyle;
  /** Phase 39: Weave/Tide salt mix surface style */
  saltMixStyle?: SaltMixStyle;
  /** Hostile semantic stack: execution-chain (lazy per-row). */
  chain?: ChainProfile;
  /** Hostile semantic stack: product-automaton opcode xor. */
  product?: ProductProfile;
  /** Hostile semantic stack: data-driven JMP/FOR B mask. */
  dataCf?: DataCfProfile;
  /** Hostile semantic stack: ADD semantic drift. */
  drift?: DriftProfile;
  /** Main-chunk jump-target lit (1-based physical). Nested uses _jt arg. */
  chainJtLit?: string;
  /**
   * Phase 53: live decode-bound AT. Peel after product unxor, keyed by vip
   * + inner-AT acc + a re-evaluated identity. innerAtName must be in scope.
   */
  liveAt?: LiveAtProfile;
  /**
   * Phase 55: register-result chain. Peel after live-at, sample dest after
   * dispatch using the saved vip (JMP may rewrite pc).
   */
  resultChain?: ResultChainProfile;
  /** Main-chunk dest lit (1-based vip → 0-based dest). Nested uses proto[14]. */
  resultDestLit?: string;
  /** Phase 66: flatten each VIP handler through a bit32-free CFF machine. */
  handlerCff?: boolean;
  /** Phase 67: ONYX additive opcode mask (Hostile). Peel after chain, before product. */
  onyx?: OnyxProfile;
  /** Phase 76: ASASA K1–K5 chain (Hostile). */
  kChain?: { profile: AsasaProfile; iatExpected: number; iridium?: import("./eternal-iridium.js").IridiumProfile; velum?: import("./eternal-velum.js").VelumProfile; twelve?: import("./eternal-twelve.js").TwelveProfile; vault?: import("./eternal-ciphers15.js").Ciphers15Profile };
  /** Per-build mixer function names (must match emitCiphers15Lua / emitVelumLua / emitTwelveLua). */
  kFn?: {
    velum: string;
    twelve: string;
    vault: string;
    asasa?: string;
    ird?: string;
    mix?: string;
    hist?: string;
    shadow?: string;
    ds?: string;
    tick?: string;
  };
  /** Handler-fused live AT. Rides GETGLOBAL/CALL/LOADK — not an init method table. */
  fusedAt?: { iatName: string; poison: number; onceName: string };
  /** v0.49: per-proto operand salt/perm/dialect are activation parameters. */
  dynOperands?: boolean;
  /** v0.49: logical/physical/exec cursor instead of `vip=next[vip]`. */
  cursorSplit?: boolean;
  invLit?: string;
  cursorMask?: number;
  cursorStride?: number;
  /** v0.49: decrypt-on-call stepper. Payloads are SUPER micros. */
  secureCall?: boolean;
  superPayloads?: Micro[][];
  addFamily?: number;
  /** State-vector slot order (1-based). */
  stateLayout?: { reg: number; k: number; uv: number; top: number };
  /**
   * User-instruction yield. Direct task.wait(0), not inside pcall.
   * 0 / omitted = no extra yield (Aether still yields the outer stepper).
   */
  yieldStride?: number;
};

/** Human names for stub errors (const-enum safe). */
export const VIP_OP_NAME: Record<number, string> = {
  [RegOp.NOP]: "NOP",
  [RegOp.LOADK]: "LOADK",
  [RegOp.LOADNIL]: "LOADNIL",
  [RegOp.LOADBOOL]: "LOADBOOL",
  [RegOp.MOVE]: "MOVE",
  [RegOp.GETGLOBAL]: "GETGLOBAL",
  [RegOp.SETGLOBAL]: "SETGLOBAL",
  [RegOp.GETTABLE]: "GETTABLE",
  [RegOp.SETTABLE]: "SETTABLE",
  [RegOp.NEWTABLE]: "NEWTABLE",
  [RegOp.ADD]: "ADD",
  [RegOp.SUB]: "SUB",
  [RegOp.MUL]: "MUL",
  [RegOp.DIV]: "DIV",
  [RegOp.MOD]: "MOD",
  [RegOp.POW]: "POW",
  [RegOp.IDIV]: "IDIV",
  [RegOp.UNM]: "UNM",
  [RegOp.NOT]: "NOT",
  [RegOp.LEN]: "LEN",
  [RegOp.CONCAT]: "CONCAT",
  [RegOp.JMP]: "JMP",
  [RegOp.EQ]: "EQ",
  [RegOp.LT]: "LT",
  [RegOp.LE]: "LE",
  [RegOp.TEST]: "TEST",
  [RegOp.TESTSET]: "TESTSET",
  [RegOp.CALL]: "CALL",
  [RegOp.TAILCALL]: "TAILCALL",
  [RegOp.RETURN]: "RETURN",
  [RegOp.FORPREP]: "FORPREP",
  [RegOp.FORLOOP]: "FORLOOP",
  [RegOp.TFORLOOP]: "TFORLOOP",
  [RegOp.SETLIST]: "SETLIST",
  [RegOp.CLOSURE]: "CLOSURE",
  [RegOp.VARARG]: "VARARG",
  [RegOp.SELF]: "SELF",
  [RegOp.GETUPVAL]: "GETUPVAL",
  [RegOp.SETUPVAL]: "SETUPVAL",
  [RegOp.CLOSEUPVAL]: "CLOSEUPVAL",
  [RegOp.PCALL]: "PCALL",
  [RegOp.XPCALL]: "XPCALL",
  [RegOp.ITERPREP]: "ITERPREP",
  [RegOp.LOADKX]: "LOADKX",
  [RegOp.EXTRAARG]: "EXTRAARG",
  [RegOp.FUSED_TEST_JMP]: "FUSED_TEST_JMP",
  [RegOp.FUSED_EQ_JMP]: "FUSED_EQ_JMP",
  [RegOp.FUSED_LT_JMP]: "FUSED_LT_JMP",
  [RegOp.FUSED_LE_JMP]: "FUSED_LE_JMP",
  [RegOp.FUSED_TESTSET_JMP]: "FUSED_TESTSET_JMP",
  [RegOp.FUSED_GGET]: "FUSED_GGET",
  [RegOp.FUSED_LOADKK]: "FUSED_LOADKK",
  [RegOp.FUSED_MOVE_MOVE]: "FUSED_MOVE_MOVE",
  [RegOp.FUSED_SELF_CALL]: "FUSED_SELF_CALL",
  [RegOp.FUSED_GGET_CALL]: "FUSED_GGET_CALL",
  [RegOp.FUSED_LOADK_RET]: "FUSED_LOADK_RET",
  [RegOp.FUSED_MOVE_RET]: "FUSED_MOVE_RET",
  [RegOp.FUSED_GLOADK_CALL]: "FUSED_GLOADK_CALL",
  [RegOp.FUSED_LOADK_MOVE]: "FUSED_LOADK_MOVE",
  [RegOp.FUSED_LOADNIL2]: "FUSED_LOADNIL2",
  [RegOp.FUSED_MOVE_LOADK]: "FUSED_MOVE_LOADK",
  [RegOp.FUSED_ADD_MOVE]: "FUSED_ADD_MOVE",
  [RegOp.FUSED_GETTABLE_CALL]: "FUSED_GETTABLE_CALL",
  [RegOp.SUPER]: "SUPER",
};

/** Polymorphic stub — no fixed brand / opcode name string. */
function stub(_sem: number, rng: VipRng): string {
  return emitFailStmt(rng, { at: true });
}

/** Phase 28: per-build VIP register naming scheme (polymorphic dimension). */
export type VipNamingScheme = 0 | 1 | 2 | 3;

export function pickVipNamingScheme(seed: number): VipNamingScheme {
  return ((seed >>> 8) % 4) as VipNamingScheme;
}

/** Phase 29: per-build handler nesting style (polymorphic dimension). */
export type VipHandlerNestStyle = 0 | 1 | 2;

export function pickVipHandlerNestStyle(seed: number): VipHandlerNestStyle {
  return ((seed >>> 12) % 3) as VipHandlerNestStyle;
}

/** Phase 31: VIP main loop structure variants (polymorphic dimension). */
export type VipLoopStyle = 0 | 1 | 2 | 3;

export function pickVipLoopStyle(seed: number): VipLoopStyle {
  return ((seed >>> 16) % 4) as VipLoopStyle;
}

/**
 * Remap standalone handler a/b/c tokens to per-build polymorphic names.
 * Bodies / unique-vm variants emit classic a,b,c; loadArgs + this remap amplify.
 */
function remapHandlerAbc(body: string, a: string, b: string, c: string): string {
  return body
    .replace(/\ba\b/g, "")
    .replace(/\bb\b/g, "")
    .replace(/\bc\b/g, "")
    .split("").join(a)
    .split("").join(b)
    .split("").join(c);
}

/** Wrap VIP while-body under a loop structure variant. */
function emitVipLoop(
  style: VipLoopStyle,
  vip: string,
  O: string,
  body: string,
  /** Move A: physical VIP; 0 = halt */
  vipPerm?: boolean
): string {
  const diag = process.env.EP_VIP_DIAG === "1";
  // Numeric-only assert payload — opaque-str must not swallow the abort.
  const body2 = diag
    ? `_epDi=_epDi+1;if _epDi>200 then assert(false,_epDi+${vip}*1e6+(_kw or 0)*1e-0) end;` + body
    : body;
  const pre = diag ? `local _epDi=0;` : "";
  if (vipPerm) {
    if (style === 1) {
      return pre + `while true do if ${vip}==0 or ${vip}>#${O} then break end;${body2};end`;
    }
    if (style === 2) {
      return pre + `do local _vl=#${O};while ${vip}~=0 and ${vip}<=_vl do ${body2};end end`;
    }
    if (style === 3) {
      return pre + `while ${vip}~=0 and ${vip}<=#${O} do do ${body2} end end`;
    }
    return pre + `while ${vip}~=0 and ${vip}<=#${O} do ${body2};end`;
  }
  if (style === 1) {
    return pre + `while true do if ${vip}>#${O} then break end;${body2};end`;
  }
  if (style === 2) {
    return pre + `do local _vl=#${O};while ${vip}<=_vl do ${body2};end end`;
  }
  if (style === 3) {
    return pre + `while ${vip}<=#${O} do do ${body2} end end`;
  }
  return pre + `while ${vip}<=#${O} do ${body2};end`;
}

/** Emit a local handler under the chosen nesting style. */
function emitHandlerDecl(
  hName: string,
  body: string,
  style: VipHandlerNestStyle,
  rng?: VipRng,
  cff?: boolean
): string {
  const inner = cff && rng ? wrapVipHandlerCff(body, rng) : body;
  if (style === 1) {
    return `local ${hName};${hName}=function() ${inner} end`;
  }
  if (style === 2) {
    return (
      `local ${hName}=(function() local function _i() ${inner} end;return _i end)()`
    );
  }
  return `local function ${hName}() ${inner} end`;
}

function rn(
  rng: VipRng,
  n: number,
  used: Set<string>,
  scheme: VipNamingScheme = 0
): string {
  const letters = "abcdefghjkmnpqrstuvwxyz";
  const hex = "abcdef";
  let s = "";
  for (let t = 0; t < 400; t++) {
    if (scheme === 1) {
      // underscore + letters
      s = "_";
      for (let i = 0; i < n; i++) s += letters[Math.floor(rng() * letters.length)]!;
    } else if (scheme === 2) {
      // x-hex style: x + hex digits / letters
      s = "x";
      for (let i = 0; i < Math.max(2, n); i++) s += hex[Math.floor(rng() * hex.length)]!;
    } else if (scheme === 3) {
      // double-underscore + longer stem
      s = "__";
      for (let i = 0; i < n + 1; i++) s += letters[Math.floor(rng() * letters.length)]!;
    } else {
      // classic letter-only (legacy)
      s = letters[Math.floor(rng() * letters.length)]!;
      for (let i = 1; i < n; i++) s += letters[Math.floor(rng() * letters.length)]!;
    }
    if (!used.has(s) && !/^[0-9]/.test(s)) break;
    if (t > 200) n++;
  }
  used.add(s);
  return s;
}

/** Binary-tree dispatch over sorted wire opcodes → handler call */
export function emitBinaryTreeDispatch(
  wireOps: number[],
  handlerOf: Map<number, string>,
  opVar: string,
  rng: VipRng = Math.random,
  failCtx?: { vip?: string; ip?: string }
): string {
  if (wireOps.length === 0) return emitFailStmt(rng, { at: true, ...failCtx });
  if (wireOps.length === 1) {
    const w = wireOps[0]!;
    return `${handlerOf.get(w)!}()`;
  }
  const mid = Math.floor(wireOps.length / 2);
  const pivot = wireOps[mid]!;
  const left = wireOps.slice(0, mid);
  const right = wireOps.slice(mid);
  return (
    `if ${opVar}<${pivot} then ` +
    emitBinaryTreeDispatch(left.length ? left : [wireOps[0]!], handlerOf, opVar, rng, failCtx) +
    ` else ` +
    emitBinaryTreeDispatch(right, handlerOf, opVar, rng, failCtx) +
    ` end`
  );
}

function emitTableDispatch(
  wireOps: number[],
  handlerOf: Map<number, string>,
  opVar: string,
  _tableName: string,
  rng: VipRng,
  failCtx?: { vip?: string; ip?: string }
): { prelude: string; call: string } {
  // Luraph v15 wrap surface: a live function table is wrap-able via
  // setmetatable before the driver copies fields. Binary tree has no table.
  return {
    prelude: "",
    call: emitBinaryTreeDispatch(wireOps, handlerOf, opVar, rng, failCtx),
  };
}

/** XOR-masked op index then binary-tree on masked wire keys. */
function emitXorMaskedDispatch(
  wireOps: number[],
  handlerOf: Map<number, string>,
  opVar: string,
  mask: number,
  mopVar: string,
  rng: VipRng,
  failCtx?: { vip?: string; ip?: string }
): { prelude: string; call: string } {
  const maskedHandler = new Map<number, string>();
  const maskedWires: number[] = [];
  for (const w of wireOps) {
    const m = (w ^ mask) & 0xff;
    maskedHandler.set(m, handlerOf.get(w)!);
    maskedWires.push(m);
  }
  maskedWires.sort((a, b) => a - b);
  const tree = emitBinaryTreeDispatch(maskedWires, maskedHandler, mopVar, rng, failCtx);
  return {
    prelude: "",
    call: `do local ${mopVar}=bit32.bxor(${opVar},${mask & 0xff});${tree} end`,
  };
}

/**
 * Dual-bank: two binary trees selected by (vip+salt)&1.
 * Bank 0 uses wire keys; bank 1 uses salt-xored keys. No live function
 * table — Luraph v15's setmetatable wrap of the handler table does not apply.
 * Decoy-in-table retired (fail path already silent).
 */
function emitDualBankVipDispatch(
  wireOps: number[],
  handlerOf: Map<number, string>,
  opVar: string,
  vipVar: string,
  salt: number,
  rng: VipRng,
  failCtx?: { vip?: string; ip?: string }
): { prelude: string; call: string } {
  const tree0 = emitBinaryTreeDispatch(wireOps, handlerOf, opVar, rng, failCtx);
  const maskedHandler = new Map<number, string>();
  const maskedWires: number[] = [];
  for (const w of wireOps) {
    const m = (w ^ (salt & 0xff)) & 0xff;
    maskedHandler.set(m, handlerOf.get(w)!);
    maskedWires.push(m);
  }
  maskedWires.sort((a, b) => a - b);
  const mopVar = `_mb${(salt & 255).toString(16)}`;
  const tree1 = emitBinaryTreeDispatch(maskedWires, maskedHandler, mopVar, rng, failCtx);
  return {
    prelude: "",
    call:
      `do local _bk=bit32.band(${vipVar}+${salt & 0xff},1);` +
      `if _bk==0 then ${tree0} else local ${mopVar}=bit32.bxor(${opVar},${salt & 0xff});${tree1} end end`,
  };
}

/**
 * Emit one semantic handler body. Locals a,b,c already loaded (after argPerm unpermute).
 * RK(x) resolves register-or-constant (RK_OFFSET=256).
 */

/**
 * Phase 14: emit handler logic as a fragment function body.
 * Signature params: a,b,c,R,K,env,RK,top,P,U,OU,run,vip
 * Returns new vip (number) or uses `return unpack(...)` for RETURN/TAILCALL.
 */

function emitFragmentBody(
  semantic: number,
  rng: VipRng,
  cfKeyName?: string,
  /** Prefer numeric bake — load() fragments cannot see _CFK local */
  cfKeyValue?: number,
  dataCf?: DataCfProfile
): string | null {
  const _cf =
    cfKeyValue !== undefined
      ? `-${cfKeyValue | 0}`
      : cfKeyName && cfKeyName.length > 0
        ? `-${cfKeyName}`
        : "";
  // Only split substantial / common handlers (keep stubs & fused out)
  switch (semantic) {
    case RegOp.LOADK:
      return `do local _k=RK(b+${RK_OFFSET});R[a+1]=_k;_k=nil;return vip+1 end`;
    case RegOp.LOADNIL:
      return `R[a+1]=nil;return vip+1`;
    case RegOp.MOVE:
      return `R[a+1]=R[b+1];return vip+1`;
    case RegOp.GETGLOBAL:
      return `R[a+1]=env[RK(b+${RK_OFFSET})];return vip+1`;
    case RegOp.SETGLOBAL:
      return `env[RK(b+${RK_OFFSET})]=R[a+1];return vip+1`;
    case RegOp.GETTABLE:
      return `R[a+1]=R[b+1][RK(c)];return vip+1`;
    case RegOp.SETTABLE:
      return `R[a+1][RK(b)]=RK(c);return vip+1`;
    case RegOp.NEWTABLE:
      return `R[a+1]={};return vip+1`;
    case RegOp.ADD:
      return `R[a+1]=(RK(b) or 0)+(RK(c) or 0);return vip+1`;
    case RegOp.SUB:
      return `R[a+1]=(RK(b) or 0)-(RK(c) or 0);return vip+1`;
    case RegOp.MUL:
      return `R[a+1]=(RK(b) or 0)*(RK(c) or 0);return vip+1`;
    case RegOp.DIV:
      return `R[a+1]=(RK(b) or 0)/(RK(c) or 0);return vip+1`;
    case RegOp.CONCAT:
      return `do local _t={};for _i=b,c do _t[#_t+1]=tostring(R[_i+1]) end;R[a+1]=table.concat(_t);return vip+1 end`;
    case RegOp.JMP: {
      const jmp = `return vip+1+b${_cf}`;
      return dataCf ? emitDataCfUnmaskLua("b", "vip", "a", dataCf) + jmp : jmp;
    }
    case RegOp.EQ:
      return `if (RK(b)==RK(c))~=(a==0) then return vip+1 else return vip+2 end`;
    case RegOp.LT:
      return `if ((RK(b) or 0)<(RK(c) or 0))~=(a==0) then return vip+1 else return vip+2 end`;
    case RegOp.LE:
      return `if ((RK(b) or 0)<=(RK(c) or 0))~=(a==0) then return vip+1 else return vip+2 end`;
    case RegOp.TEST:
      return `if (not R[a+1])~=(c~=0) then return vip+1 else return vip+2 end`;
    case RegOp.CALL:
      return null; // mutates top — keep inline
    case RegOp.RETURN:
    case RegOp.TAILCALL:
      // Never fragment: vip is a by-value param, so `vip=1e9` would not update
      // the outer interpreter pc. xor-masked/binary-tree dispatch call handlers
      // without `return`, so only inline `${vip}=#${O}+1` exits the loop.
      return null;
    default:
      void rng;
      return null; // keep inline for rare/closure/upvalue
  }
}

function fuseHandler(sem: number, body: string, opts: VipSoaEmitOpts, _names: VipSoaNames): string {
  if (!opts.fusedAt) return body;
  let lane: number;
  if (sem === RegOp.LOADK) lane = 0;
  else if (sem === RegOp.GETGLOBAL) lane = 1;
  else if (sem === RegOp.CALL) lane = 2;
  else if (sem === RegOp.GETTABLE || sem === RegOp.SETTABLE) lane = 3;
  else return body;
  const at = emitFusedAtLua({ ...opts.fusedAt, lane });
  if (!at) return body;
  return `do ${at} ${body} end`;
}

function emitHandlerBody(
  semantic: number,
  n: VipSoaNames,
  rng: VipRng,
  uniqueVm?: UniqueVmProfile,
  cfKeyName?: string,
  extra?: { dataCf?: DataCfProfile; drift?: DriftProfile }
): string {
  const _cf = cfKeyName && cfKeyName.length > 0 ? cfKeyName : null;
  const { R, env, vip, RK } = n;
  // Phase 6: unique handler variants for hot ops
  if (uniqueVm) {
    const hot = pickVipHotVariant(semantic, n, uniqueVm, {
      ADD: RegOp.ADD as number,
      MOVE: RegOp.MOVE as number,
      LOADK: RegOp.LOADK as number,
      GETGLOBAL: RegOp.GETGLOBAL as number,
      CALL: RegOp.CALL as number,
      SUB: RegOp.SUB as number,
      MUL: RegOp.MUL as number,
      GETTABLE: RegOp.GETTABLE as number,
      SETTABLE: RegOp.SETTABLE as number,
      TEST: RegOp.TEST as number,
    });
    if (hot) return hot;
  }
  // n.protos / n.upvalues / n.openUVs / n.run used by CLOSURE & upvalue handlers
  switch (semantic) {
    case RegOp.NOP:
    case RegOp.EXTRAARG:
      return `${vip}=${vip}+1`;
    case RegOp.LOADK:
      // Phase 28: temp wipe after copy (K intact for RK; Pulse seals pool)
      return `do local _k=${RK}(b+${RK_OFFSET});${R}[a+1]=_k;_k=nil;${vip}=${vip}+1 end`;
    case RegOp.LOADNIL:
      return `${R}[a+1]=nil;${vip}=${vip}+1`;
    case RegOp.LOADBOOL:
      return `${R}[a+1]=(b~=0);if c~=0 then ${vip}=${vip}+2 else ${vip}=${vip}+1 end`;
    case RegOp.MOVE:
      return `${R}[a+1]=${R}[b+1];${vip}=${vip}+1`;
    case RegOp.GETGLOBAL:
      return `${R}[a+1]=${env}[${RK}(b+${RK_OFFSET})];${vip}=${vip}+1`;
    case RegOp.SETGLOBAL:
      return `${env}[${RK}(b+${RK_OFFSET})]=${R}[a+1];${vip}=${vip}+1`;
    case RegOp.GETTABLE:
      return `${R}[a+1]=${R}[b+1][${RK}(c)];${vip}=${vip}+1`;
    case RegOp.SETTABLE:
      return `${R}[a+1][${RK}(b)]=${RK}(c);${vip}=${vip}+1`;
    case RegOp.NEWTABLE:
      return `${R}[a+1]={};${vip}=${vip}+1`;
    case RegOp.ADD:
      if (extra?.drift) {
        return `${emitDriftAddLua(`${R}[a+1]`, `(${RK}(b) or 0)`, `(${RK}(c) or 0)`, extra.drift)};${vip}=${vip}+1`;
      }
      return `${R}[a+1]=(${RK}(b) or 0)+(${RK}(c) or 0);${vip}=${vip}+1`;
    case RegOp.SUB:
      return `${R}[a+1]=(${RK}(b) or 0)-(${RK}(c) or 0);${vip}=${vip}+1`;
    case RegOp.MUL:
      return `${R}[a+1]=(${RK}(b) or 0)*(${RK}(c) or 0);${vip}=${vip}+1`;
    case RegOp.DIV:
      return `${R}[a+1]=(${RK}(b) or 0)/(${RK}(c) or 0);${vip}=${vip}+1`;
    case RegOp.MOD:
      return `${R}[a+1]=(${RK}(b) or 0)%(${RK}(c) or 0);${vip}=${vip}+1`;
    case RegOp.POW:
      return `${R}[a+1]=(${RK}(b) or 0)^(${RK}(c) or 0);${vip}=${vip}+1`;
    case RegOp.IDIV:
      return `${R}[a+1]=math.floor((${RK}(b) or 0)/(${RK}(c) or 1));${vip}=${vip}+1`;
    case RegOp.UNM:
      return `${R}[a+1]=-(${R}[b+1] or 0);${vip}=${vip}+1`;
    case RegOp.NOT:
      return `${R}[a+1]=not ${R}[b+1];${vip}=${vip}+1`;
    case RegOp.LEN:
      return `${R}[a+1]=#(${R}[b+1]);${vip}=${vip}+1`;
    case RegOp.CONCAT:
      // Lua/RegOp: R(A) := R(B).. ... ..R(C) (inclusive range). Pairwise-only
      // dropped middle operands for a..b..c (Phase 10 misattributed to RegCompiler).
      return (
        `do local _t={};for _i=b,c do _t[#_t+1]=tostring(${R}[_i+1]) end;` +
        `${R}[a+1]=table.concat(_t);${vip}=${vip}+1 end`
      );
    case RegOp.JMP: {
      const jmp = _cf
        ? `${vip}=${vip}+1+b-${_cf}`
        : `${vip}=${vip}+1+b`;
      const unmask = extra?.dataCf
        ? emitDataCfUnmaskLua("b", vip, "a", extra.dataCf)
        : "";
      return unmask + jmp;
    }
    case RegOp.EQ:
      return `if (${RK}(b)==${RK}(c))~=(a==0) then ${vip}=${vip}+1 else ${vip}=${vip}+2 end`;
    case RegOp.LT:
      return `if ((${RK}(b) or 0)<(${RK}(c) or 0))~=(a==0) then ${vip}=${vip}+1 else ${vip}=${vip}+2 end`;
    case RegOp.LE:
      return `if ((${RK}(b) or 0)<=(${RK}(c) or 0))~=(a==0) then ${vip}=${vip}+1 else ${vip}=${vip}+2 end`;
    case RegOp.TEST:
      return `if (not ${R}[a+1])~=(c~=0) then ${vip}=${vip}+1 else ${vip}=${vip}+2 end`;
    case RegOp.TESTSET:
      return `if (not ${R}[b+1])~=(c~=0) then ${vip}=${vip}+1 else ${R}[a+1]=${R}[b+1];${vip}=${vip}+2 end`;
    case RegOp.CALL: {
      // B=0 / C=0 use top (multi-ret). Returns land at R[a+1..] (reg A), matching flat RegVM.
      return (
        `do local _cfn=${R}[a+1];local _nargs=(b==0) and (((function(_x)return (_x<0 and 0)or _x end)((${n.top} or #${R})-a-1))) or (b-1);` +
        `local _cargs={};for _i=1,_nargs do _cargs[_i]=${R}[a+1+_i] end;` +
        `local _crets={_cfn(unpack(_cargs,1,_nargs))};` +
        `local _cnr=(c==0) and #_crets or (c-1);` +
        `for _i=1,_cnr do ${R}[a+_i]=_crets[_i] end;` +
        `if c==0 then ${n.top}=a+_cnr end;` +
        `${vip}=${vip}+1 end`
      );
    }
    case RegOp.TAILCALL:
      return (
        `do local _cfn=${R}[a+1];local _nargs=(b==0) and (((function(_x)return (_x<0 and 0)or _x end)((${n.top} or #${R})-a-1))) or (b-1);` +
        `local _cargs={};for _i=1,_nargs do _cargs[_i]=${R}[a+1+_i] end;` +
        `return _cfn(unpack(_cargs,1,_nargs)) end`
      );
    case RegOp.RETURN:
      // Stash rets + halt VIP. run() unpacks after loop (dispatch is `_h()` not `return _h()`).
      return (
        `do local _rn=(b==0) and (((${n.top} or #${R})-a)) or (b-1);` +
        `_VR={};_VN=_rn;` +
        `for _i=1,_rn do _VR[_i]=${R}[a+_i] end;` +
        `${n.vip}=#${n.O}+1 end`
      );
    case RegOp.FORPREP: {
      const core = _cf
        ? `do local _i=(${R}[a+1] or 0);local _l=(${R}[a+2] or 0);local _s=(${R}[a+3] or 1);${R}[a+1]=_i-_s;${vip}=${vip}+1+b-${_cf} end`
        : `do local _i=(${R}[a+1] or 0);local _l=(${R}[a+2] or 0);local _s=(${R}[a+3] or 1);${R}[a+1]=_i-_s;${vip}=${vip}+1+b end`;
      const unmask = extra?.dataCf
        ? emitDataCfUnmaskLua("b", vip, "a", extra.dataCf)
        : "";
      return unmask + core;
    }
    case RegOp.FORLOOP: {
      const core = _cf
        ? `do local _i=(${R}[a+1] or 0)+(${R}[a+3] or 1);${R}[a+1]=_i;local _l=${R}[a+2] or 0;local _s=${R}[a+3] or 1;if (_s>=0 and _i<=_l)or(_s<0 and _i>=_l) then ${R}[a+4]=_i;${vip}=${vip}+1+b-${_cf} else ${vip}=${vip}+1 end end`
        : `do local _i=(${R}[a+1] or 0)+(${R}[a+3] or 1);${R}[a+1]=_i;local _l=${R}[a+2] or 0;local _s=${R}[a+3] or 1;if (_s>=0 and _i<=_l)or(_s<0 and _i>=_l) then ${R}[a+4]=_i;${vip}=${vip}+1+b else ${vip}=${vip}+1 end end`;
      const unmask = extra?.dataCf
        ? emitDataCfUnmaskLua("b", vip, "a", extra.dataCf)
        : "";
      return unmask + core;
    }
    case RegOp.SELF:
      return `do local _o=${R}[b+1];${R}[a+2]=_o;${R}[a+1]=_o[${RK}(c)];${vip}=${vip}+1 end`;
    case RegOp.VARARG:
      return (
        `do local _n=(b==0) and _epVac or (b-1);` +
        `for _i=1,_n do ${R}[a+_i]=_epVa[_i] end;` +
        `if b==0 then ${n.top}=a+_n end;${vip}=${vip}+1 end`
      );
    case RegOp.PCALL: {
      return (
        `do local _cfn=${R}[a+1];local _nargs=(b==0) and (((function(_x)return (_x<0 and 0)or _x end)((${n.top} or #${R})-a-1))) or (b-1);` +
        `local _cargs={};for _i=1,_nargs do _cargs[_i]=${R}[a+1+_i] end;` +
        `local _r=_epCap(pcall(_cfn,unpack(_cargs,1,_nargs)));` +
        `local _cn=(c==0) and _r.n or (c-1);` +
        `for _i=1,_cn do ${R}[a+_i]=_r[_i] end;` +
        `if c==0 then ${n.top}=a+_cn end;${vip}=${vip}+1 end`
      );
    }
    case RegOp.SETLIST:
      return `do local _t=${R}[a+1];local _n=(b==0) and (#${R}-a) or b;for _i=1,_n do _t[((c-1)*50)+_i]=${R}[a+_i] end;${vip}=${vip}+1 end`;
    case RegOp.FUSED_GLOADK_CALL:
      return `do local _cfn=${env}[${RK}(b+${RK_OFFSET})];local _carg=${RK}(c+${RK_OFFSET});_cfn(_carg);${vip}=${vip}+1 end`;
    case RegOp.FUSED_GGET_CALL:
      return `do local _cfn=${env}[${RK}(b+${RK_OFFSET})];_cfn();${vip}=${vip}+1 end`;
    case RegOp.FUSED_LOADK_RET:
      return `return ${RK}(b+${RK_OFFSET})`;
    case RegOp.FUSED_MOVE_RET:
      return `return ${R}[b+1]`;
    case RegOp.FUSED_GGET:
      return `${R}[a+1]=${env}[${RK}(b+${RK_OFFSET})];${vip}=${vip}+1`;
    case RegOp.FUSED_LOADKK:
      return `${R}[a+1]=${RK}(b+${RK_OFFSET});${R}[a+2]=${RK}(c+${RK_OFFSET});${vip}=${vip}+1`;
    case RegOp.FUSED_MOVE_MOVE:
      return `${R}[a+1]=${R}[b+1];${R}[a+2]=${R}[c+1];${vip}=${vip}+1`;
    case RegOp.FUSED_LOADK_MOVE:
      return `${R}[a+1]=${RK}(b+${RK_OFFSET});${R}[a+2]=${R}[c+1];${vip}=${vip}+1`;
    case RegOp.FUSED_MOVE_LOADK:
      return `${R}[a+1]=${R}[b+1];${R}[a+2]=${RK}(c+${RK_OFFSET});${vip}=${vip}+1`;
    case RegOp.FUSED_LOADNIL2:
      return `${R}[a+1]=nil;${R}[a+2]=nil;${vip}=${vip}+1`;
    case RegOp.FUSED_ADD_MOVE:
      return `${R}[a+1]=(${RK}(b) or 0)+(${RK}(c) or 0);${R}[a+2]=${R}[a+1];${vip}=${vip}+1`;
    // --- Closures / upvalues (Phase 3) ---
    // Proto layout (positional): {K,O,A,B,C,P,U,nParams,maxRegs,isVararg,next,entry,jt,dest}
    case RegOp.GETUPVAL:
      return (
        `do local _b=${n.upvalues}[b+1];` +
        `if _b[2] then ${R}[a+1]=_b[1][_b[2]] else ${R}[a+1]=_b[1] end;` +
        `${vip}=${vip}+1 end`
      );
    case RegOp.SETUPVAL:
      return (
        `do local _b=${n.upvalues}[b+1];` +
        `if _b[2] then _b[1][_b[2]]=${R}[a+1] else _b[1]=${R}[a+1] end;` +
        `${vip}=${vip}+1 end`
      );
    case RegOp.CLOSEUPVAL:
      return (
        `do local _n=0;for _i=1,#${n.openUVs} do local _b=${n.openUVs}[_i];` +
        `if _b[2] and _b[2]>=a+1 then _b[1]=_b[1][_b[2]];_b[2]=nil ` +
        `else _n=_n+1;${n.openUVs}[_n]=_b end end;` +
        `for _i=_n+1,#${n.openUVs} do ${n.openUVs}[_i]=nil end;` +
        `${vip}=${vip}+1 end`
      );
    case RegOp.CLOSURE: {
      // B = proto index; capture open upvalues from parent R / chain parent UV boxes
      return (
        `do local proto=${n.protos}[b+1];if proto then ` +
        `local nU={};local _pu=proto[7];` +
        `if _pu then for _ui,_ud in ipairs(_pu) do ` +
        `if _ud[1]==1 then local _b;for _oi=1,#${n.openUVs} do ` +
        `if ${n.openUVs}[_oi][2]==_ud[2]+1 then _b=${n.openUVs}[_oi];break end end;` +
        `if not _b then _b={${R},_ud[2]+1};${n.openUVs}[#${n.openUVs}+1]=_b end;nU[_ui]=_b ` +
        `else nU[_ui]=${n.upvalues}[_ud[2]+1] end end end;` +
        `${R}[a+1]=function(...) return ${n.run}(proto[1],proto[2],proto[3],proto[4],proto[5],proto[6],nU,proto[8],proto[9],proto[10],${env},...) end ` +
        `else ${R}[a+1]=nil end;${vip}=${vip}+1 end`
      );
    }
    // --- Generic for ---
    case RegOp.ITERPREP:
      return (
        `do local it=${R}[a+1];local _ty=type(it);` +
        `if _ty=="function" then ` +
        `elseif _ty=="table" or _ty=="userdata" then ` +
        `local _ok,_mt=pcall(getmetatable,it);` +
        `local _iter=(_ok and type(_mt)=="table") and _mt.__iter or nil;` +
        `if type(_iter)=="function" then local _f,_s,_v=_iter(it);${R}[a+1]=_f;${R}[a+2]=_s;${R}[a+3]=_v ` +
        `elseif _ty=="table" then ${R}[a+1]=next;${R}[a+2]=it;${R}[a+3]=nil end end;` +
        `${vip}=${vip}+1 end`
      );
    case RegOp.TFORLOOP:
      // After TFORLOOP comes JMP-to-end. Continue → skip JMP (vip+2); done → fall into JMP (vip+1).
      return (
        `do local _cfn=${R}[a+1];local _cstate=${R}[a+2];local _cvar=${R}[a+3];` +
        `local _cr={_cfn(_cstate,_cvar)};for _i=1,c do ${R}[a+3+_i]=_cr[_i] end;` +
        `if _cr[1]~=nil then ${R}[a+3]=_cr[1];${vip}=${vip}+2 else ${vip}=${vip}+1 end end`
      );
    // Remaining fused / rare — honest stubs
    case RegOp.XPCALL: {
      return (
        `do local _cfn=${R}[a+1];local _eh=${R}[a+2];` +
        `local _nargs=(b<=2) and 0 or (b-2);` +
        `local _cargs={};for _i=1,_nargs do _cargs[_i]=${R}[a+2+_i] end;` +
        `local _r=_epCap(xpcall(_cfn,_eh,unpack(_cargs,1,_nargs)));` +
        `local _cn=(c==0) and _r.n or (c-1);` +
        `for _i=1,_cn do ${R}[a+_i]=_r[_i] end;` +
        `if c==0 then ${n.top}=a+_cn end;${vip}=${vip}+1 end`
      );
    }
    case RegOp.LOADKX:
    case RegOp.FUSED_TEST_JMP:
    case RegOp.FUSED_EQ_JMP:
    case RegOp.FUSED_LT_JMP:
    case RegOp.FUSED_LE_JMP:
    case RegOp.FUSED_TESTSET_JMP:
    case RegOp.FUSED_SELF_CALL:
    case RegOp.FUSED_GETTABLE_CALL:
      return stub(semantic, rng);
    default:
      return stub(semantic, rng);
  }
}

/**
 * Emit a VIP+=1 SoA interpreter function.
 * Signature: run(K,O,A,B,C,protos,upvalues,nParams,maxRegs,isVararg,env,...) — SoA, no flat rematerialize.
 */
export function emitVipSoaRuntime(opts: VipSoaEmitOpts): {
  code: string;
  names: VipSoaNames;
  /** Phase 14 plaintext fragment sources (function body using param names) */
  splitFrags: { id: number; src: string }[];
} {
  const { rng, encode, usedSemantic, maxRegs } = opts;
  const dispatch = opts.dispatch ?? "binary-tree";
  const handlerCff = !!opts.handlerCff;
  const uniqueVm =
    opts.uniqueHandlers === false
      ? undefined
      : opts.uniqueVm ?? (opts.uniqueHandlers ? createUniqueVmProfile(rng) : undefined);
  // Cap unique-vm decoyCount noise — VIP only emits used opcodes (no unused fused stubs)
  if (uniqueVm) uniqueVm.decoyCount = Math.min(uniqueVm.decoyCount, 4);
  const used = new Set<string>([
    "bit32",
    "type",
    "pcall",
    "error",
    "select",
    "unpack",
    "table",
    "string",
    "pairs",
    "ipairs",
    "next",
    "tostring",
    "math",
    "getmetatable",
    MBA_LUT_NAME,
    // Phase 31: reserve classic handler arg tokens so VIP names never collide
    // with remapHandlerAbc (bodies emit a/b/c then remap to argA/B/C).
    "a",
    "b",
    "c",
    "_epVa",
    "_epVac",
    "_epCap",
    "_hAdd",
    "_rget",
    "_rset",
    "_adv",
    "_jmp",
    "_bind",
    "_sec",
    "_arm",
    "_disarm",
    "_supOpen",
    "_supClose",
    "_supRun",
    "_hot",
    "_pSeal",
    "_supSeal",
    "_pk",
    "_suk",
    "_dial",
    "_salt",
    "_ap",
    "_sa",
    "_sb",
    "_sc",
    "_e1",
    "_e2",
    "_lg",
    "_inv",
  ]);

  const ns: VipNamingScheme = opts.namingScheme ?? pickVipNamingScheme(Math.floor(rng() * 0xffffffff));
  const nestStyle: VipHandlerNestStyle =
    opts.handlerNestStyle ?? pickVipHandlerNestStyle(Math.floor(rng() * 0xffffffff));
  const loopStyle: VipLoopStyle =
    opts.loopStyle ?? pickVipLoopStyle(Math.floor(rng() * 0xffffffff));
  const hOrderStyle: HandlerOrderStyle =
    opts.handlerOrderStyle ?? pickHandlerOrderStyle(Math.floor(rng() * 0xffffffff));
  const dNestStyle: DispatchNestStyle =
    opts.dispatchNestStyle ?? pickDispatchNestStyle(Math.floor(rng() * 0xffffffff));
  // Phase 31: amplify handler body a/b/c token naming (per-build)
  const argA = rn(rng, 1 + Math.floor(rng() * 2), used, ns);
  const argB = rn(rng, 1 + Math.floor(rng() * 2), used, ns);
  const argC = rn(rng, 1 + Math.floor(rng() * 2), used, ns);
  const names: VipSoaNames = {
    run: opts.names?.run ?? rn(rng, 2, used, ns),
    R: opts.names?.R ?? rn(rng, 1, used, ns),
    K: opts.names?.K ?? rn(rng, 1, used, ns),
    env: opts.names?.env ?? rn(rng, 2, used, ns),
    vip: opts.names?.vip ?? rn(rng, 2, used, ns),
    O: opts.names?.O ?? rn(rng, 1, used, ns),
    A: opts.names?.A ?? rn(rng, 1, used, ns),
    B: opts.names?.B ?? rn(rng, 1, used, ns),
    C: opts.names?.C ?? rn(rng, 1, used, ns),
    op: opts.names?.op ?? rn(rng, 2, used, ns),
    RK: opts.names?.RK ?? rn(rng, 2, used, ns),
    openK: opts.names?.openK ?? rn(rng, 2, used, ns),
    protos: opts.names?.protos ?? rn(rng, 2, used, ns),
    upvalues: opts.names?.upvalues ?? rn(rng, 2, used, ns),
    openUVs: opts.names?.openUVs ?? rn(rng, 2, used, ns),
    top: opts.names?.top ?? rn(rng, 2, used, ns),
  };

  const vipPerm = opts.vipPerm;
  const nextName = vipPerm?.nextName;
  const permAdvance = (body: string): string => {
    if (!vipPerm || !nextName) return body;
    return applyVipPermAdvances(
      body,
      names.vip,
      nextName,
      names.O,
      opts.cfKeyName
    );
  };

  const handlerOf = new Map<number, string>();
  const wireList: number[] = [];
  const handlerDefs: string[] = [];

  const splitFrags: { id: number; src: string }[] = [];
  let splitSeq = 0;
  const splitTbl = opts.splitTableName;
  for (const sem of usedSemantic) {
    if (sem < 0 || sem >= REG_OPCODE_COUNT) continue;
    const wire = encode[sem] ?? sem;
    if (handlerOf.has(wire)) continue;
    const hName = rn(rng, 3, used, ns);
    handlerOf.set(wire, hName);
    wireList.push(wire);
    void opts.opaqueSecret;
    const p = opts.argPerm?.[sem] ?? [1, 2, 3];
    const slots = [
      `${names.A}[${names.vip}]`,
      `${names.B}[${names.vip}]`,
      `${names.C}[${names.vip}]`,
    ];
    const loadArgs = opts.dynOperands
      ? `local _q1=_ap[${sem * 3 + 1}] or 1;local _q2=_ap[${sem * 3 + 2}] or 2;local _q3=_ap[${sem * 3 + 3}] or 3;local _x1=${names.A}[${names.vip}]-_sa;local _x2=${names.B}[${names.vip}]-_sb;local _x3=${names.C}[${names.vip}]-_sc;` +
        `local ${argA}=(_q1==1 and _x1) or (_q1==2 and _x2) or _x3;` +
        `local ${argB}=(_q2==1 and _x1) or (_q2==2 and _x2) or _x3;` +
        `local ${argC}=(_q3==1 and _x1) or (_q3==2 and _x2) or _x3;`
      : `local ${argA},${argB},${argC}=${slots[p[0]! - 1]},${slots[p[1]! - 1]},${slots[p[2]! - 1]};`;
    // Phase 14: split ~half (odd wire) of eligible handlers into weave fragments.
    // Secure-call keeps the body in the stepper instead of a fragment proto.
    const fragBodyRaw =
      splitTbl && !opts.secureCall && (wire & 3) === 1
        ? (() => {
            const _fb = emitFragmentBody(sem, rng, opts.cfKeyName, opts.cfKeyValue, opts.dataCf);
            return _fb ? fuseHandler(sem, _fb, opts, names) : null;
          })()
        : null;
    let fragBody = fragBodyRaw
      ? (vipPerm && nextName
          ? applyVipPermAdvances(fragBodyRaw, "vip", nextName, "O", opts.cfKeyName)
          : fragBodyRaw)
      : null;
    // Bake CF key numeric into fragments — load() cannot capture _CFK local
    if (fragBody && opts.cfKeyName && opts.cfKeyValue !== undefined) {
      fragBody = fragBody
        .split(`-${opts.cfKeyName}`)
        .join(`-${opts.cfKeyValue | 0}`);
    }
    if (fragBody) {
      splitSeq += 1;
      const fid = splitSeq;
      const nxtArg = vipPerm && nextName ? `,${nextName}` : "";
      const src =
        `return function(a,b,c,R,K,env,RK,top,P,U,OU,run,vip${nxtArg}) ${fragBody} end`;
      splitFrags.push({ id: fid, src });
      // Fragments return new vip; assign into outer pc. RETURN/TAILCALL are never fragmented.
      handlerDefs.push(
        emitHandlerDecl(
          hName,
          `${loadArgs}${names.vip}=${splitTbl}[${fid}](${argA},${argB},${argC},${names.R},${names.K},${names.env},${names.RK},${names.top},${names.protos},${names.upvalues},${names.openUVs},${names.run},${names.vip}${nxtArg})`,
          nestStyle,
          rng,
          handlerCff
        )
      );
    } else {
      // Move A: rewrite vip+1 / vip+1+b while operands still named a,b,c
      let raw = permAdvance(
        fuseHandler(
          sem,
          emitHandlerBody(sem, names, rng, uniqueVm, opts.cfKeyName, {
            dataCf: opts.dataCf,
            drift: opts.drift ?? uniqueVm?.drift,
          }),
          opts,
          names
        )
      );
      if (opts.cursorSplit && vipPerm && nextName) {
        raw = rewriteCursorAdvances(raw, names.vip, nextName, opts.cfKeyName);
      }
      if (opts.secureCall && SIMPLE_SECURE.has(sem)) {
        raw = emitSecureTrampoline(sem, "a", "b", "c");
        // Data-cf xors JMP B. The sealed stepper jumps with b as an absolute
        // target, so the mask has to come off before _sec sees it.
        if (sem === RegOp.JMP && opts.dataCf) {
          raw = emitDataCfUnmaskLua("b", names.vip, "a", opts.dataCf) + raw;
        }
      }
      let body = remapHandlerAbc(raw, argA, argB, argC);
      const archTail = opts.dynOperands ? ",proto[15],proto[16],proto[17]" : "";
      // Move A: nested run gets proto next/entry before varargs
      if (vipPerm) {
        body = body
          .split(`,${names.env},...)`)
          .join(`,${names.env},proto[11],proto[12],proto[13],proto[14]${archTail},...)`);
      }
      const cffThis = handlerCff && !(opts.secureCall && SIMPLE_SECURE.has(sem));
      handlerDefs.push(emitHandlerDecl(hName, `${loadArgs}${body}`, nestStyle, rng, cffThis));
    }
  }
  wireList.sort((a, b) => a - b);

  // Phase 15: fake superop / fusion noise — expand static handler set per-build
  if (opts.superopNoise) {
    const usedWires = new Set(wireList);
    for (const al of opts.superopNoise.aliases) {
      const w = al.wire & 0xff;
      if (usedWires.has(w)) continue;
      const target = handlerOf.get(al.aliasOfWire & 0xff);
      if (!target) continue;
      const hName = rn(rng, 3, used, ns);
      // Thin alias wrapper — identical call, different function identity
      // Thin alias — `return target()` must not be CFF'd: CFF appends
      // `st=next` after the body, and Lua/Luau require return to be last
      // in a `then` block (`Expected 'end' … got '_wwy'`).
      const poly = Math.floor(rng() * 4);
      const aliasBody =
        poly === 0
          ? `do return ${target}() end`
          : poly === 1
            ? `if true then return ${target}() end`
            : poly === 2
              ? `do local _zk=0;return ${target}() end`
              : `do local _zk,_zq=1,0;_zk=_zq;return ${target}() end`;
      handlerDefs.push(emitHandlerDecl(hName, aliasBody, nestStyle, rng, false));
      handlerOf.set(w, hName);
      wireList.push(w);
      usedWires.add(w);
    }
    for (const d of opts.superopNoise.decoyFused) {
      const sem = d.semantic;
      if (sem < 0 || sem >= REG_OPCODE_COUNT) continue;
      const wire = encode[sem] ?? sem;
      if (handlerOf.has(wire)) continue;
      // Emit a real fused body (or alias of another live op) so ISA surface differs
      const hName = rn(rng, 3, used, ns);
      handlerOf.set(wire, hName);
      wireList.push(wire);
      const p = opts.argPerm?.[sem] ?? [1, 2, 3];
      const slots = [
        `${names.A}[${names.vip}]`,
        `${names.B}[${names.vip}]`,
        `${names.C}[${names.vip}]`,
      ];
      const loadArgs = `local ${argA},${argB},${argC}=${slots[p[0]! - 1]},${slots[p[1]! - 1]},${slots[p[2]! - 1]};`;
      let body = remapHandlerAbc(
        permAdvance(
          emitHandlerBody(d.aliasSemantic, names, rng, uniqueVm, opts.cfKeyName, {
            dataCf: opts.dataCf,
            drift: opts.drift ?? uniqueVm?.drift,
          })
        ),
        argA,
        argB,
        argC
      );
      if (vipPerm) {
        body = body
          .split(`,${names.env},...)`)
          .join(`,${names.env},proto[11],proto[12],proto[13],proto[14]${opts.dynOperands ? ",proto[15],proto[16],proto[17]" : ""},...)`);
      }
      handlerDefs.push(emitHandlerDecl(hName, `${loadArgs}${body}`, nestStyle, rng, handlerCff));
    }
    wireList.sort((a, b) => a - b);
  }

  // Context-window saturation: decoy fragments between real split handlers.
  if (splitFrags.length > 0 && splitTbl) {
    const plan = planDistanceSplit(
      splitFrags.length,
      rng,
      Math.floor(rng() * 0xffffffff)
    );
    const interleaved = interleaveFragments(splitFrags, plan);
    const srcToNew = new Map<string, number>();
    const newFrags = interleaved.map((fr, i) => {
      const id = i + 1;
      srcToNew.set(fr.src, id);
      return { id, src: fr.src };
    });
    const idMap = new Map<number, number>();
    for (const old of splitFrags) {
      const nid = srcToNew.get(old.src);
      if (nid !== undefined) idMap.set(old.id, nid);
    }
    splitFrags.length = 0;
    splitFrags.push(...newFrags);
    const refs = [...idMap.entries()].sort((a, b) => b[0] - a[0]);
    for (const [oldId, newId] of refs) {
      if (oldId === newId) continue;
      const from = `${splitTbl}[${oldId}]`;
      const to = `${splitTbl}[${newId}]`;
      for (let i = 0; i < handlerDefs.length; i++) {
        handlerDefs[i] = handlerDefs[i]!.split(from).join(to);
      }
    }
  }

  let dispatchPrelude = "";
  let dispatchBody: string;
  const failCtx = { vip: names.vip };
  if (dispatch === "table") {
    const tbl = rn(rng, 2, used, ns);
    const t = emitTableDispatch(wireList, handlerOf, names.op, tbl, rng, failCtx);
    dispatchPrelude = t.prelude;
    dispatchBody = t.call;
  } else if (dispatch === "xor-masked") {
    const mask = 1 + Math.floor(rng() * 254);
    const mop = rn(rng, 2, used, ns);
    const t = emitXorMaskedDispatch(wireList, handlerOf, names.op, mask, mop, rng, failCtx);
    dispatchPrelude = t.prelude;
    dispatchBody = t.call;
  } else if (dispatch === "dual-bank") {
    const salt = 1 + Math.floor(rng() * 0xffffff);
    const t = emitDualBankVipDispatch(
      wireList, handlerOf, names.op, names.vip, salt, rng, failCtx
    );
    dispatchPrelude = t.prelude;
    dispatchBody = t.call;
  } else {
    // binary-tree (documented Hostile default)
    dispatchBody = emitBinaryTreeDispatch(wireList, handlerOf, names.op, rng, failCtx);
  }
  // Phase 37: polymorphic dispatch nest/wrap (semantic-preserving)
  dispatchBody = applyDispatchNestStyle(
    dispatchBody,
    dNestStyle,
    wireList,
    handlerOf,
    names.op,
    rng,
    failCtx,
    dispatch
  );

  const kNames: KChainNames = {
    hist: opts.kFn?.hist ?? "_kh",
    shadow: opts.kFn?.shadow ?? "_ks",
    ds: opts.kFn?.ds ?? "_kd",
    asasa: opts.kFn?.asasa ?? "_asasa",
    ird: opts.kFn?.ird ?? "_ird",
    velum: opts.kFn?.velum ?? "_vlm",
    twelve: opts.kFn?.twelve ?? "_tw",
    vault: opts.kFn?.vault ?? "_c15",
    mix: opts.kFn?.mix ?? "_kxm",
    tick: opts.kFn?.tick ?? "_kt",
  };
  let kPrelude = opts.onyx ? emitOnyxPrelude(opts.onyx) : "";
  let k2Prelude = "";
  let kEpilogue = "";
  if (opts.kChain && opts.innerAtName) {
    const kc = emitKChainPrelude(opts.kChain.profile, opts.kChain.iatExpected, kNames, opts.kChain.iridium, opts.kChain.velum, opts.kChain.twelve, opts.kChain.vault);
    kPrelude += kc.prelude;
    const k1k3 = emitK1K3Step(names.op, names.vip, names.A, kNames);
    // skin1 is a redundant dispatch over the SAME op→handler map. The tree
    // builder assumes an ascending-sorted wire list (`if op<pivot`); passing a
    // reversed list routes every comparison the wrong way and maps ops to the
    // wrong handlers. Use the sorted list so both skins dispatch identically.
    const skin1 = emitBinaryTreeDispatch(
      [...wireList].sort((a, b) => a - b),
      handlerOf,
      names.op,
      rng,
      failCtx
    );
    const vipAdvance = opts.vipPerm
      ? `${names.vip}=(${opts.vipPerm.nextName}[${names.vip}] or 0)`
      : `${names.vip}=${names.vip}+1`;
    const k2 = emitK2Dispatchers(
      dispatchBody,
      skin1,
      opts.kChain.profile,
      opts.innerAtName,
      names.op,
      vipAdvance,
      kNames,
      kc.realIdx
    );
    k2Prelude = k2.prelude;
    dispatchBody = k1k3 + k2.call + emitK3ResultMix(names.A, names.vip, names.R, kNames);
    kEpilogue = emitK5Epilogue(kNames);
  }

  // RK: K is 1-based; constants go through encrypt-until-use opener (Phase 65).
  // Cache is per-activation so dump of K stays ciphertext.
  const rkDef =
    `local _kc={};` +
    `local function ${names.RK}(x) if x>=${RK_OFFSET} then local i=x-${RK_OFFSET - 1};local c=_kc[i];if c~=nil then return c end;c=${names.openK}(${names.K},i);_kc[i]=c;return c else return ${names.R}[x+1] end end;`;

  // Phase 16: PC/VIP mac (running + periodic SoA verify)
  const macParts = opts.vipMac
    ? emitVipMacLoopParts(
        opts.vipMac,
        {
          O: names.O,
          A: names.A,
          B: names.B,
          C: names.C,
          vip: names.vip,
          op: names.op,
        },
        emitFailStmt(rng, { at: true, vip: names.vip }),
        opts.coilMacBlob,
        opts.innerAtName,
        opts.manifoldName,
        opts.sparkExpectOpenLua,
        opts.ashSeedOpenLua,
        opts.macFoldStyle,
        opts.vipMacSponge
      )
    : null;

  // Recursive run: nested CLOSURE re-enters with proto SoA + captured upvalue boxes.
  // Signature: run(K,O,A,B,C,protos,upvalues,nParams,maxRegs,isVararg,env[,_nxt,_ventry,_jt,_rcDIn],...)
  // Move A: when vipPerm, _nxt/_ventry/_jt/_rcDIn sit before varargs; nil → identity next + vip=1.
  const runParams = vipPerm
    ? `${names.K},${names.O},${names.A},${names.B},${names.C},${names.protos},${names.upvalues},_np,_mr,_va,${names.env},_nxt,_ventry,_jt,_rcDIn${opts.dynOperands ? ",_dial,_salt,_ap" : ""},...`
    : `${names.K},${names.O},${names.A},${names.B},${names.C},${names.protos},${names.upvalues},_np,_mr,_va,${names.env},...`;
  const chainJtLit = opts.chainJtLit ?? emitJtLit(opts.chain?.jumpTargets ?? []);
  const destLit = opts.resultDestLit ?? "{}";
  const rcInit = opts.resultChain
    ? vipPerm
      ? `local _rcD=_rcDIn;if not _rcD then _rcD=${destLit};end;local _rk=0;local _rkOn=false;`
      : `local _rcD=${destLit};local _rk=0;local _rkOn=false;`
    : "";
  const vipNextInit = vipPerm && nextName
    ? (
        `local ${nextName}=_nxt;` +
        `if not ${nextName} then ${nextName}={};` +
        `for _i=1,#${names.O} do ${nextName}[_i]=_i+1 end;` +
        `${nextName}[#${names.O}]=0;end;` +
        `local ${names.vip}=_ventry or 1;` +
        `local _chJT=_jt;if not _chJT then _chJT=${chainJtLit};end;` +
        `local _drM=0;local _drN=0;` +
        rcInit
      )
    : `local ${names.vip}=1;local _chJT=${chainJtLit};local _drM=0;local _drN=0;` + rcInit;

  // Product reads the *decoded* (operand-salt-removed) A/B, the same level the
  // build applied applyProductXorToOpcode at (pre-applyOperandSalt). When
  // dynOperands is on, operand salt is still present on A/B at loop head
  // (handlers subtract it), so peel it here too or the product xor mismatches.
  const prodA = opts.dynOperands ? `(${names.A}[${names.vip}]-_sa)` : `${names.A}[${names.vip}]`;
  const prodB = opts.dynOperands ? `(${names.B}[${names.vip}]-_sb)` : `${names.B}[${names.vip}]`;
  const productLua = opts.product
    ? emitProductXorLua(
        opts.product,
        names.vip,
        prodA,
        prodB
      )
    : null;
  const chainLua = opts.chain
    ? emitChainWrapLua(
        { O: names.O, A: names.A, B: names.B, C: names.C, vip: names.vip },
        opts.chain,
        "", // filled below — prelude only from this call
        opts.dynOperands ? { a: "_sa", b: "_sb", c: "_sc" } : undefined
      )
    : null;

  // Op must be an outer local: k2 dual-bank dispatchers (_kd*) are declared
  // before the VIP loop and close over names.op. A loop-scoped `local op=...`
  // would shadow that binding so handlers always see nil/stale op.
  let loopInner =
    `${names.op}=${names.O}[${names.vip}];` +
    (opts.onyx
      ? emitOnyxPeelLua(
          names.op,
          names.vip,
          opts.onyx,
          `(${opts.innerAtName ?? "0"} or 0)`
        )
      : "") +
    (productLua ? `${names.op}=bit32.bxor(${names.op},${productLua.xorExpr});` : "") +
    (opts.liveAt && opts.innerAtName
      ? emitLiveAtUnxorLua(names.op, names.vip, opts.innerAtName, opts.liveAt)
      : "") +
    (opts.resultChain
      ? emitResultChainUnxorLua(names.op, "_rk", opts.resultChain)
      : "") +
    (opts.dynOperands
      ? `do local _cw=_dial[${names.op}+1];if _cw~=nil then ${names.op}=_cw end end;`
      : "") +
    (opts.drift
      ? emitDriftModeUpdate(names.vip, `${names.A}[${names.vip}]`, opts.drift.modeSalt)
      : "") +
    (macParts ? macParts.update + macParts.verify : "") +
    (opts.resultChain ? `local _rcVip=${names.vip};` : "") +
    dispatchBody +
    (opts.resultChain
      ? emitResultChainCommitLua("_rcVip", names.R, "_rcD")
      : "");

  const chainOperandSalt = opts.dynOperands
    ? { a: "_sa", b: "_sb", c: "_sc" }
    : undefined;
  if (opts.chain) {
    const wrap = emitChainWrapLua(
      { O: names.O, A: names.A, B: names.B, C: names.C, vip: names.vip },
      opts.chain,
      loopInner,
      chainOperandSalt
    );
    loopInner = wrap.body;
  }

  const layerPrelude =
    (chainLua ? chainLua.prelude : "") +
    (productLua ? productLua.prelude : "");

  const mbaLut = opts.drift?.lut ?? uniqueVm?.drift?.lut ?? uniqueVm?.mbaLut;
  const mbaOpen = mbaLut ? emitMbaLutLua(mbaLut, MBA_LUT_NAME) : "";

  const cursorPrelude =
    opts.cursorSplit && vipPerm && nextName
      ? emitCursorPrelude(
          names.vip,
          nextName,
          opts.invLit ?? "{}",
          opts.cursorMask ?? 0x5a5a,
          opts.cursorStride ?? 3
        )
      : "";
  const helperPrelude = emitHelperPrelude(names.R, names.RK, RK_OFFSET);
  const securePrelude = opts.secureCall
    ? emitSecurePrelude(
        { R: names.R, env: names.env, RK: names.RK, vip: names.vip, top: names.top },
        opts.superPayloads ?? [],
        Math.floor(rng() * 0xffffffff),
        opts.addFamily ?? 0,
        opts.cfKeyName,
        opts.usedSemantic
      )
    : "";
  const archLocals = opts.dynOperands
    ? `local _sa=(_salt and _salt[1]) or 0;local _sb=(_salt and _salt[2]) or 0;local _sc=(_salt and _salt[3]) or 0;if not _dial then _dial={} end;if not _ap then _ap={} end;`
    : "";
  const stateOpen = opts.stateLayout
    ? `local _ST={};_ST[${opts.stateLayout.reg}]={};_ST[${opts.stateLayout.k}]=${names.K};_ST[${opts.stateLayout.uv}]={};_ST[${opts.stateLayout.top}]=0;` +
      `local ${names.R}=_ST[${opts.stateLayout.reg}];local ${names.openUVs}=_ST[${opts.stateLayout.uv}];`
    : `local ${names.R}={};`;

  const code =
    `local function ${names.run}(${runParams})` +
    `${names.protos}=${names.protos} or {};${names.upvalues}=${names.upvalues} or {};` +
    archLocals +
    (opts.stateLayout ? stateOpen : `local ${names.R}={};`) +
    `local function _epCap(...) return {n=select("#",...),...} end;` +
    `local _epVa={};local _epVac=0;` +
    `do local _args={...};local _ac=select("#",...);local _n=_np or 0;` +
    `local _lim=(_ac<_n) and _ac or _n;` +
    `for _i=1,_lim do ${names.R}[_i]=_args[_i] end;` +
    `if _va then _epVac=_ac-_n;if _epVac<0 then _epVac=0 end;` +
    `for _i=1,_epVac do _epVa[_i]=_args[_n+_i] end end end;` +
    (opts.stateLayout ? "" : `local ${names.openUVs}={};`) +
    `local ${names.top}=0;` +
    (opts.yieldStride && opts.yieldStride > 0 ? `local _vy=0;` : "") +
    `local _VR,_VN;` +
    (opts.fusedAt ? `local ${opts.fusedAt.onceName}=0;` : "") +
    vipNextInit +
    cursorPrelude +
    layerPrelude +
    mbaOpen +
    rkDef +
    helperPrelude +
    securePrelude +
    kPrelude +
    // Op local must exist BEFORE handler decls and k2 dispatchers — both close
    // over names.op. Declaring it after handlers made every handler see nil op.
    `;local ${names.op}=0;` +
    hoistHandlerDecls(
      applyHandlerOrderStyle(handlerDefs, hOrderStyle, rng)
        .map((s) => s.replace(/;+$/, ""))
        .filter((s) => s.length > 0)
    ) +
    (dispatchPrelude ? `;${dispatchPrelude.replace(/^;+/,"")}` : "") +
    (k2Prelude ? `;${k2Prelude}` : "") +
    (macParts ? `;${macParts.prelude.replace(/^;+/,"").replace(/;+$/,"")}` : "") +
    `;` +
    emitVipLoop(
      loopStyle,
      names.vip,
      names.O,
      (opts.yieldStride && opts.yieldStride > 0
        ? `_vy=_vy+1;if _vy>=${opts.yieldStride | 0} then _vy=0;local _yd=false;if task~=nil then local _tw=task.wait;if _tw~=nil then _tw(0);_yd=true end end;if not _yd and wait~=nil then wait(0) end end;`
        : "") + loopInner,
      !!vipPerm
    ) +
    kEpilogue +
    `;if _VR then return unpack(_VR,1,_VN or 0) end;end`;

  return { code, names, splitFrags };
}

/** Split flat [op,a,b,c,...] into SoA. O masked to byte; A/B/C keep full width (RK + signed JMP). */
export function flatToSoa(flat: number[]): {
  O: number[];
  A: number[];
  B: number[];
  C: number[];
} {
  const O: number[] = [];
  const A: number[] = [];
  const B: number[] = [];
  const C: number[] = [];
  for (let i = 0; i + 3 < flat.length; i += 4) {
    O.push(flat[i]! & 0xff);
    A.push(flat[i + 1]! | 0);
    B.push(flat[i + 2]! | 0);
    C.push(flat[i + 3]! | 0);
  }
  return { O, A, B, C };
}

/**
 * Phase 33: per-build SoA literal emission style (polymorphic dimension).
 * 0 = decimal, 1 = hex (non-neg), 2 = mixed hex/dec, 3 = upper-hex for wide / dec small
 */
export type SoaLitStyle = 0 | 1 | 2 | 3;

export function pickSoaLitStyle(seed: number): SoaLitStyle {
  return ((seed >>> 8) % 4) as SoaLitStyle;
}

function formatSoaNum(n: number, style: SoaLitStyle, i: number): string {
  // Preserve signed negatives as decimal — Lua 0xffffffff ≠ -1 for VIP arithmetic
  if (n < 0) return String(n | 0);
  const u = n >>> 0;
  if (style === 1) return "(0x" + u.toString(16) + ")";
  if (style === 2) return (i + u) % 3 === 0 ? "(0x" + u.toString(16) + ")" : String(u);
  if (style === 3) {
    if (u > 255) return "(0X" + u.toString(16).toUpperCase() + ")";
    return String(u);
  }
  return String(u);
}

export function emitSoaLiteral(
  name: string,
  arr: number[],
  style: SoaLitStyle = 0,
  pack: SoaPackStyle = 0,
  packMask?: number
): string {
  const body = arr.map((n, i) => formatSoaNum(n, style, i)).join(",");
  const tbl = `{${body}}`;
  // Decimal columns. Aether UNPACK_NUM packs long integer arrays; do not
  // base85 them here (a second ASCII layer, and `;;` collapse can bite it).
  void packMask;
  if (pack === 1) return `local ${name};${name}=${tbl}`;
  if (pack === 2) return `local ${name}=((function(_t)return _t end)(${tbl}))`;
  if (pack === 3) return `local ${name};do local _=${tbl};${name}=_ end`;
  return `local ${name}=${tbl}`;
}

/**
 * Phase 34: per-build SoA table packing style (polymorphic dimension).
 * 0 = local N={...}, 1 = local N;N={...}, 2 = IIFE wrap, 3 = do-local assign
 */
export type SoaPackStyle = 0 | 1 | 2 | 3;

export function pickSoaPackStyle(seed: number): SoaPackStyle {
  return ((seed >>> 12) % 4) as SoaPackStyle;
}

/**
 * Phase 35: per-build VIP local-chunk grouping style (polymorphic dimension).
 * How K/O/A/B/C/protos decls are grouped in the VIP body — independent of soaPack/soaLit.
 * 0 = flat shuffled list (legacy)
 * 1 = pair do-blocks (consecutive pairs wrapped)
 * 2 = single do-block wrapping all decls
 * 3 = two chunks: stream cols (OABC) vs K+protos
 */
export type VipChunkStyle = 0 | 1 | 2 | 3;

export function pickVipChunkStyle(seed: number): VipChunkStyle {
  return ((seed >>> 16) % 4) as VipChunkStyle;
}

/**
 * Apply vipChunkStyle to already-built declaration statements.
 * `streamDecls` = O/A/B/C lit stmts; `metaDecls` = K + protos lit stmts.
 * Returns final ordered stmt list for VIP body splice.
 */
/**
 * Wrap decl stmts in a do-block WITHOUT capturing their locals.
 * `local N=…` / `local N;…` hoist `N` to the enclosing scope, then assign inside
 * `do…end`. Styles 1–3 used bare `do local N=… end`, which made K/SoA nil after
 * the block (Luau `#nil` at Tide/Lattice open).
 */
function wrapDeclsPreservingLocals(decls: string[]): string {
  const names: string[] = [];
  const body: string[] = [];
  for (const raw of decls) {
    const d = raw.trim();
    const eq = /^local\s+([A-Za-z_][\w]*)\s*=\s*([\s\S]*)$/.exec(d);
    if (eq) {
      names.push(eq[1]!);
      body.push(`${eq[1]}=${eq[2]}`);
      continue;
    }
    const split = /^local\s+([A-Za-z_][\w]*);([\s\S]*)$/.exec(d);
    if (split) {
      names.push(split[1]!);
      body.push(split[2]!);
      continue;
    }
    body.push(d);
  }
  if (names.length === 0) return `do ${body.join(";")};end`;
  return `local ${names.join(",")};do ${body.join(";")};end`;
}

export function emitVipChunkDecls(
  streamDecls: string[],
  metaDecls: string[],
  style: VipChunkStyle,
  rng: () => number
): string[] {
  const all = [...metaDecls, ...streamDecls];
  // shuffle for styles 0/1/2
  const shuffle = (arr: string[]) => {
    const a = arr.slice();
    for (let i = a.length - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1));
      const t = a[i]!;
      a[i] = a[j]!;
      a[j] = t;
    }
    return a;
  };
  if (style === 3) {
    const streams = shuffle(streamDecls);
    const metas = shuffle(metaDecls);
    return [
      wrapDeclsPreservingLocals(metas),
      wrapDeclsPreservingLocals(streams),
    ];
  }
  const flat = shuffle(all);
  if (style === 2) {
    return [wrapDeclsPreservingLocals(flat)];
  }
  if (style === 1) {
    const out: string[] = [];
    for (let i = 0; i < flat.length; i += 2) {
      if (i + 1 < flat.length) {
        out.push(wrapDeclsPreservingLocals([flat[i]!, flat[i + 1]!]));
      } else {
        out.push(flat[i]!);
      }
    }
    return out;
  }
  return flat;
}

/**
 * Phase 36: how VIP handler decls are ordered/grouped — independent of
 * vipChunkStyle / soaPack / soaLit / nestStyle.
 * 0 = identity shuffle (Fisher–Yates)
 * 1 = reverse-ish groups (reverse then pair-swap)
 * 2 = stride-interleave (odd/even banks)
 * 3 = nest-pair bundles (do-wrap consecutive pairs)
 */
export type HandlerOrderStyle = 0 | 1 | 2 | 3;

export function pickHandlerOrderStyle(seed: number): HandlerOrderStyle {
  return ((seed >>> 12) % 4) as HandlerOrderStyle;
}

export function applyHandlerOrderStyle(
  defs: string[],
  style: HandlerOrderStyle,
  rng: () => number
): string[] {
  const a = defs.slice();
  const n = a.length;
  if (n <= 1) return a;
  if (style === 0) {
    for (let i = n - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1));
      const tmp = a[i]!;
      a[i] = a[j]!;
      a[j] = tmp;
    }
    return a;
  }
  if (style === 1) {
    a.reverse();
    for (let i = 0; i + 1 < n; i += 2) {
      const tmp = a[i]!;
      a[i] = a[i + 1]!;
      a[i + 1] = tmp;
    }
    return a;
  }
  if (style === 2) {
    const odds: string[] = [];
    const evens: string[] = [];
    for (let i = 0; i < n; i++) {
      if (i & 1) odds.push(a[i]!);
      else evens.push(a[i]!);
    }
    return rng() < 0.5 ? [...odds, ...evens] : [...evens, ...odds];
  }
  const out: string[] = [];
  for (let i = n - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const tmp = a[i]!;
    a[i] = a[j]!;
    a[j] = tmp;
  }
  for (let i = 0; i < n; i += 2) {
    if (i + 1 < n) {
      // Hoist locals: bare `do local function/NAME=… end` scopes handlers
      // away from dispatch (binary-tree / xor-masked → call nil).
      out.push(wrapHandlerPairPreservingLocals(a[i]!, a[i + 1]!));
    } else {
      out.push(a[i]!);
    }
  }
  return out;
}

/** Split a handler decl into hoistable name + assign body (no leading local). */
function splitHandlerDeclForHoist(decl: string): { name: string; assign: string } | null {
  const d = decl.trim();
  let m = /^local function ([A-Za-z_][\w]*)\s*(\([\s\S]*)$/.exec(d);
  if (m) {
    return { name: m[1]!, assign: `${m[1]}=function${m[2]!}` };
  }
  m = /^local ([A-Za-z_][\w]*);([\s\S]*)$/.exec(d);
  if (m) {
    return { name: m[1]!, assign: m[2]! };
  }
  m = /^local ([A-Za-z_][\w]*)=([\s\S]*)$/.exec(d);
  if (m) {
    return { name: m[1]!, assign: `${m[1]}=${m[2]!}` };
  }
  return null;
}

function wrapHandlerPairPreservingLocals(d0: string, d1: string): string {
  const s0 = splitHandlerDeclForHoist(d0);
  const s1 = splitHandlerDeclForHoist(d1);
  if (s0 && s1) {
    return `local ${s0.name},${s1.name};do ${s0.assign};${s1.assign};end`;
  }
  // Fallback: no wrap (prefer visibility over nest surface)
  return `${d0};${d1}`;
}

/** Hoist every handler name before bodies so shuffled decoy trampolines can
 *  call callees defined later (Lua local-function forward-ref). */
function hoistHandlerDecls(defs: string[]): string {
  const names: string[] = [];
  const assigns: string[] = [];
  for (const d of defs) {
    const sp = splitHandlerDeclForHoist(d);
    if (sp) {
      names.push(sp.name);
      assigns.push(sp.assign.endsWith(";") ? sp.assign : sp.assign + ";");
    } else {
      assigns.push(d.endsWith(";") ? d : d + ";");
    }
  }
  if (names.length === 0) return assigns.join("");
  return `local ${names.join(",")};` + assigns.join("");
}



/**
 * Phase 37: per-build dispatch nest/wrap style (polymorphic dimension).
 * Independent of handlerOrderStyle / vipChunkStyle / soaPack / soaLit.
 * 0 = current dispatch shape
 * 1 = wrap binary-tree (or call body) in extra do/local alias layer
 * 2 = split into two nested local functions that call each other by half
 * 3 = stride-interleave / invert if-else emission order inside the tree (cosmetic)
 */
export type DispatchNestStyle = 0 | 1 | 2 | 3;

export function pickDispatchNestStyle(seed: number): DispatchNestStyle {
  return ((seed >>> 20) % 4) as DispatchNestStyle;
}


/**
 * Phase 39: per-build Weave/Tide salt-mix surface (polymorphic dimension).
 * Independent of macFoldStyle / dispatchNest / handlerOrder / vipChunk / soaPack.
 * All styles compute identical bxor(raw, efp, iat) final salt.
 * 0 = identity triple-bxor
 * 1 = operand reorder (commutative)
 * 2 = nested pairwise bxor
 * 3 = identity XOR-0 wrap + reorder
 */
export type SaltMixStyle = 0 | 1 | 2 | 3;

export function pickSaltMixStyle(seed: number): SaltMixStyle {
  return ((seed >>> 12) % 4) as SaltMixStyle;
}

/** Emit Lua expr for Weave/Tide salt = bxor(raw, efp, iat) with style-varying surface. */
export function emitSaltMixExpr(
  raw: number,
  efpName: string,
  iatName: string,
  style: SaltMixStyle,
  manName?: string
): string {
  const r = String(raw >>> 0);
  if (manName) {
    if (style === 0) return `bit32.bxor(${r},${efpName},${iatName},${manName})`;
    if (style === 1) return `bit32.bxor(${efpName},${iatName},${manName},${r})`;
    if (style === 2)
      return `bit32.bxor(bit32.bxor(${r},${efpName}),bit32.bxor(${iatName},${manName}))`;
    return `bit32.bxor(0,bit32.bxor(${manName},bit32.bxor(${iatName},bit32.bxor(${efpName},${r}))))`;
  }
  if (style === 0) return `bit32.bxor(${r},${efpName},${iatName})`;
  if (style === 1) return `bit32.bxor(${efpName},${iatName},${r})`;
  if (style === 2) return `bit32.bxor(bit32.bxor(${r},${efpName}),${iatName})`;
  return `bit32.bxor(0,bit32.bxor(${iatName},bit32.bxor(${efpName},${r})))`;
}

/**
 * Phase 40: per-build IAT site emit-order poly (independent of saltMixStyle/macFold/…).
 * Only permutes consecutive pure-XOR site pairs so final accumulator is unchanged:
 *   sites[8]=info XOR, sites[9]=upv XOR  (swap safe)
 *   sites[15]=setmeta XOR, sites[16]=traceback XOR  (swap safe)
 * 0 = identity
 * 1 = swap info↔upv
 * 2 = swap setmeta↔traceback
 * 3 = swap both pairs
 */
export type IatOrderStyle = 0 | 1 | 2 | 3;

export function pickIatOrderStyle(seed: number): IatOrderStyle {
  return ((seed >>> 8) % 4) as IatOrderStyle;
}

/** Apply value-preserving IAT site order permutation in-place / return copy. */
export function applyIatOrderStyle(
  sites: readonly string[],
  style: IatOrderStyle
): string[] {
  const out = sites.slice();
  const swap = (a: number, b: number) => {
    if (a < out.length && b < out.length) {
      const tmp = out[a]!;
      out[a] = out[b]!;
      out[b] = tmp;
    }
  };
  if (style === 1 || style === 3) swap(8, 9); // info ↔ upv (both XOR)
  // Phase 40/50: setmeta↔traceback (both XOR); sethook..debug.debug (idx 17..26) stay at end
  if (style === 2 || style === 3) swap(15, 16); // setmeta ↔ traceback (both XOR)
  return out;
}

/**
 * Phase 41: per-build Horn mac-lane decrypt-order poly (independent of iatOrd/sMix/…).
 * Permutes order of seed/oddMul/salt/expect lane opens inside Horn fused emit:
 * 0 = identity
 * 1 = swap seed↔oddMul
 * 2 = swap salt↔expect
 * 3 = swap both pairs
 * Same final plaintext lanes — only emission order differs.
 */
export type LaneOrderStyle = 0 | 1 | 2 | 3;

export function pickLaneOrderStyle(seed: number): LaneOrderStyle {
  return ((seed >>> 4) % 4) as LaneOrderStyle;
}

/** Apply value-preserving lane-order permutation to [seed,oddMul,salt,expect] stmts. */
export function applyLaneOrderStyle(
  lanes: readonly string[],
  style: LaneOrderStyle
): string[] {
  const out = lanes.slice();
  const swap = (a: number, b: number) => {
    if (a < out.length && b < out.length) {
      const tmp = out[a]!;
      out[a] = out[b]!;
      out[b] = tmp;
    }
  };
  if (style === 1 || style === 3) swap(0, 1); // seed ↔ oddMul
  if (style === 2 || style === 3) swap(2, 3); // salt ↔ expect
  return out;
}

/**
 * Phase 42: per-build Tusk lane-index bias/permutation (independent of laneOrderStyle/…).
 * Remaps base lanes 1..5 used at Tusk seal+emit (same style encrypt+decrypt):
 * 0 = 1,2,3,4,5
 * 1 = 6,7,8,9,10
 * 2 = 11,12,13,14,15
 * 3 = 4,1,5,2,3 (perm of 1..5)
 */
export type TuskIdxStyle = 0 | 1 | 2 | 3;

export function pickTuskIdxStyle(seed: number): TuskIdxStyle {
  return ((seed >>> 12) % 4) as TuskIdxStyle;
}

export function tuskLaneIndices(style: TuskIdxStyle): [number, number, number, number, number] {
  if (style === 1) return [6, 7, 8, 9, 10];
  if (style === 2) return [11, 12, 13, 14, 15];
  if (style === 3) return [4, 1, 5, 2, 3];
  return [1, 2, 3, 4, 5];
}

/**
 * Phase 43: per-build Ivory lane-index bias/permutation (independent of tuskIdxStyle/laneOrderStyle/…).
 * Remaps base lanes used at Ivory seal+emit (same style encrypt+decrypt):
 * 0 = 16,17,18,19,20
 * 1 = 21,22,23,24,25
 * 2 = 26,27,28,29,30
 * 3 = 3,5,1,4,2 (perm distinct from tusk style-3)
 */
export type IvoryIdxStyle = 0 | 1 | 2 | 3;

export function pickIvoryIdxStyle(seed: number): IvoryIdxStyle {
  return ((seed >>> 16) % 4) as IvoryIdxStyle;
}

export function ivoryLaneIndices(style: IvoryIdxStyle): [number, number, number, number, number] {
  if (style === 1) return [21, 22, 23, 24, 25];
  if (style === 2) return [26, 27, 28, 29, 30];
  if (style === 3) return [3, 5, 1, 4, 2];
  return [16, 17, 18, 19, 20];
}

/**
 * Phase 44: per-build Pearl lane-index bias/permutation (independent of ivoryIdxStyle/tuskIdxStyle/…).
 * Remaps base lanes used at Pearl seal+emit (same style encrypt+decrypt):
 * 0 = 31,32,33,34,35
 * 1 = 36,37,38,39,40
 * 2 = 41,42,43,44,45
 * 3 = 33,45,31,42,38 (perm distinct from ivory/tusk ranges)
 * Ranges MUST be distinct from ivory (16..30) and tusk (1..15).
 */
export type PearlIdxStyle = 0 | 1 | 2 | 3;

export function pickPearlIdxStyle(seed: number): PearlIdxStyle {
  return ((seed >>> 20) % 4) as PearlIdxStyle;
}

export function pearlLaneIndices(style: PearlIdxStyle): [number, number, number, number, number] {
  if (style === 1) return [36, 37, 38, 39, 40];
  if (style === 2) return [41, 42, 43, 44, 45];
  if (style === 3) return [33, 45, 31, 42, 38];
  return [31, 32, 33, 34, 35];
}

/**
 * Phase 45: per-build Coral lane-index bias/permutation (independent of pearlIdxStyle/ivoryIdxStyle/…).
 * Remaps base lanes used at Coral seal+emit (same style encrypt+decrypt):
 * 0 = 46,47,48,49,50
 * 1 = 51,52,53,54,55
 * 2 = 56,57,58,59,60
 * 3 = 48,60,46,57,53 (perm distinct from pearl/ivory/tusk ranges)
 * Ranges MUST be distinct from pearl (31..45), ivory (16..30), and tusk (1..15).
 */
export type CoralIdxStyle = 0 | 1 | 2 | 3;

export function pickCoralIdxStyle(seed: number): CoralIdxStyle {
  return ((seed >>> 24) % 4) as CoralIdxStyle;
}

export function coralLaneIndices(style: CoralIdxStyle): [number, number, number, number, number] {
  if (style === 1) return [51, 52, 53, 54, 55];
  if (style === 2) return [56, 57, 58, 59, 60];
  if (style === 3) return [48, 60, 46, 57, 53];
  return [46, 47, 48, 49, 50];
}


/**
 * Phase 46: per-build Shell lane-index bias/permutation (independent of coralIdxStyle/pearlIdxStyle/…).
 * Remaps base lanes used at Shell seal+emit (same style encrypt+decrypt):
 * 0 = 61,62,63,64,65
 * 1 = 66,67,68,69,70
 * 2 = 71,72,73,74,75
 * 3 = 63,75,61,72,68 (perm distinct from coral/pearl/ivory/tusk ranges)
 * Ranges MUST be distinct from coral (46..60), pearl (31..45), ivory (16..30), and tusk (1..15).
 */
export type ShellIdxStyle = 0 | 1 | 2 | 3;

export function pickShellIdxStyle(seed: number): ShellIdxStyle {
  return ((seed >>> 28) % 4) as ShellIdxStyle;
}

export function shellLaneIndices(style: ShellIdxStyle): [number, number, number, number, number] {
  if (style === 1) return [66, 67, 68, 69, 70];
  if (style === 2) return [71, 72, 73, 74, 75];
  if (style === 3) return [63, 75, 61, 72, 68];
  return [61, 62, 63, 64, 65];
}

/**
 * Phase 47: per-build Scale lane-index bias/permutation (independent of shellIdxStyle/coralIdxStyle/…).
 * Remaps base lanes used at Scale seal+emit (same style encrypt+decrypt):
 * 0 = 76,77,78,79,80
 * 1 = 81,82,83,84,85
 * 2 = 86,87,88,89,90
 * 3 = 78,90,76,87,83 (perm distinct from shell/coral/pearl/ivory/tusk ranges)
 * Ranges MUST be distinct from shell (61..75), coral (46..60), pearl (31..45), ivory (16..30), and tusk (1..15).
 */
export type ScaleIdxStyle = 0 | 1 | 2 | 3;

export function pickScaleIdxStyle(seed: number): ScaleIdxStyle {
  return ((seed >>> 20) % 4) as ScaleIdxStyle;
}

export function scaleLaneIndices(style: ScaleIdxStyle): [number, number, number, number, number] {
  if (style === 1) return [81, 82, 83, 84, 85];
  if (style === 2) return [86, 87, 88, 89, 90];
  if (style === 3) return [78, 90, 76, 87, 83];
  return [76, 77, 78, 79, 80];
}

/**
 * Phase 48: per-build Quill lane-index bias/permutation (independent of scaleIdxStyle/shellIdxStyle/…).
 * Remaps base lanes used at Quill seal+emit (same style encrypt+decrypt):
 * 0 = 91,92,93,94,95
 * 1 = 96,97,98,99,100
 * 2 = 101,102,103,104,105
 * 3 = 93,105,91,102,98 (perm distinct from scale/shell/coral/pearl/ivory/tusk ranges)
 * Ranges MUST be distinct from scale (76..90), shell (61..75), coral (46..60), pearl (31..45), ivory (16..30), and tusk (1..15).
 */
export type QuillIdxStyle = 0 | 1 | 2 | 3;

export function pickQuillIdxStyle(seed: number): QuillIdxStyle {
  return ((seed >>> 16) % 4) as QuillIdxStyle;
}

export function quillLaneIndices(style: QuillIdxStyle): [number, number, number, number, number] {
  if (style === 1) return [96, 97, 98, 99, 100];
  if (style === 2) return [101, 102, 103, 104, 105];
  if (style === 3) return [93, 105, 91, 102, 98];
  return [91, 92, 93, 94, 95];
}

/**
 * Phase 49: per-build Plume lane-index bias/permutation (independent of quillIdxStyle/scaleIdxStyle/…).
 * Remaps base lanes used at Plume seal+emit (same style encrypt+decrypt):
 * 0 = 106,107,108,109,110
 * 1 = 111,112,113,114,115
 * 2 = 116,117,118,119,120
 * 3 = 108,120,106,117,113 (perm distinct from quill/scale/shell/coral/pearl/ivory/tusk ranges)
 * Ranges MUST be distinct from quill (91..105), scale (76..90), shell (61..75), coral (46..60), pearl (31..45), ivory (16..30), and tusk (1..15).
 */
export type PlumeIdxStyle = 0 | 1 | 2 | 3;

export function pickPlumeIdxStyle(seed: number): PlumeIdxStyle {
  return ((seed >>> 16) % 4) as PlumeIdxStyle;
}

export function plumeLaneIndices(style: PlumeIdxStyle): [number, number, number, number, number] {
  if (style === 1) return [111, 112, 113, 114, 115];
  if (style === 2) return [116, 117, 118, 119, 120];
  if (style === 3) return [108, 120, 106, 117, 113];
  return [106, 107, 108, 109, 110];
}

/**
 * Phase 50: per-build Crest lane-index bias/permutation (independent of plumeIdxStyle/quillIdxStyle/…).
 * Remaps base lanes used at Crest seal+emit (same style encrypt+decrypt):
 * 0 = 121,122,123,124,125
 * 1 = 126,127,128,129,130
 * 2 = 131,132,133,134,135
 * 3 = 123,135,121,132,128 (perm distinct from plume/quill/scale/shell/coral/pearl/ivory/tusk ranges)
 * Ranges MUST be distinct from plume (106..120), quill (91..105), scale (76..90), shell (61..75), coral (46..60), pearl (31..45), ivory (16..30), and tusk (1..15).
 */
export type CrestIdxStyle = 0 | 1 | 2 | 3;

export function pickCrestIdxStyle(seed: number): CrestIdxStyle {
  return ((seed >>> 16) % 4) as CrestIdxStyle;
}

export function crestLaneIndices(style: CrestIdxStyle): [number, number, number, number, number] {
  if (style === 1) return [126, 127, 128, 129, 130];
  if (style === 2) return [131, 132, 133, 134, 135];
  if (style === 3) return [123, 135, 121, 132, 128];
  return [121, 122, 123, 124, 125];
}





export { pickMacFoldStyle };
export type { MacFoldStyle };

function emitBinaryTreeDispatchInverted(
  wireOps: number[],
  handlerOf: Map<number, string>,
  opVar: string,
  rng: VipRng,
  failCtx: { vip?: string; ip?: string } | undefined,
  depth: number
): string {
  if (wireOps.length === 0) return emitFailStmt(rng, { at: true, ...failCtx });
  if (wireOps.length === 1) {
    const w = wireOps[0]!;
    return `${handlerOf.get(w)!}()`;
  }
  const mid = Math.floor(wireOps.length / 2);
  const pivot = wireOps[mid]!;
  const left = wireOps.slice(0, mid);
  const right = wireOps.slice(mid);
  const L = emitBinaryTreeDispatchInverted(
    left.length ? left : [wireOps[0]!],
    handlerOf,
    opVar,
    rng,
    failCtx,
    depth + 1
  );
  const R = emitBinaryTreeDispatchInverted(right, handlerOf, opVar, rng, failCtx, depth + 1);
  // Odd depths: invert if/else emission order (op>=pivot then R else L) — semantics preserved
  if ((depth & 1) === 1) {
    return `if ${opVar}>=${pivot} then ${R} else ${L} end`;
  }
  return `if ${opVar}<${pivot} then ${L} else ${R} end`;
}

export function applyDispatchNestStyle(
  dispatchBody: string,
  style: DispatchNestStyle,
  wireList: number[],
  handlerOf: Map<number, string>,
  opVar: string,
  rng: VipRng,
  failCtx: { vip?: string; ip?: string } | undefined,
  dispatchKind: VipDispatchKind | "table"
): string {
  if (style === 0) return dispatchBody;

  if (style === 1) {
    // Extra do/local alias layer: alias op + local function wrapper (no substring rewrite)
    const alias = `_dn${(Math.floor(rng() * 0xffff) & 0xffff).toString(16)}`;
    const fn = `_df${(Math.floor(rng() * 0xffff) & 0xffff).toString(16)}`;
    if (dispatchKind === "binary-tree") {
      const sorted = wireList.slice().sort((a, b) => a - b);
      const tree = emitBinaryTreeDispatch(sorted, handlerOf, alias, rng, failCtx);
      return `do local ${alias}=${opVar};local function ${fn}() ${tree} end;${fn}() end`;
    }
    return `do local function ${fn}() ${dispatchBody} end;${fn}() end`;
  }

  if (style === 2) {
    // Two nested locals that call each other by half (binary-tree only; else trampoline)
    if (dispatchKind === "binary-tree") {
      const sorted = wireList.slice().sort((a, b) => a - b);
      if (sorted.length < 2) {
        return `do local function _dA() ${dispatchBody} end;_dA() end`;
      }
      const mid = Math.floor(sorted.length / 2);
      const pivot = sorted[mid]!;
      const left = sorted.slice(0, mid);
      const right = sorted.slice(mid);
      const L =
        left.length > 0
          ? emitBinaryTreeDispatch(left, handlerOf, opVar, rng, failCtx)
          : emitFailStmt(rng, { at: true, ...failCtx });
      const R = emitBinaryTreeDispatch(right, handlerOf, opVar, rng, failCtx);
      return (
        `do local _dLo,_dHi;` +
        `_dLo=function() if ${opVar}<${pivot} then ${L} else _dHi() end end;` +
        `_dHi=function() if ${opVar}<${pivot} then _dLo() else ${R} end end;` +
        `_dLo() end`
      );
    }
    return (
      `do local _dA,_dB;` +
      `_dA=function() ${dispatchBody} end;` +
      `_dB=function() _dA() end;` +
      `_dB() end`
    );
  }

  // style === 3: invert if/else emission order inside binary-tree; else cosmetic wrap
  if (dispatchKind === "binary-tree") {
    const sorted = wireList.slice().sort((a, b) => a - b);
    return emitBinaryTreeDispatchInverted(sorted, handlerOf, opVar, rng, failCtx, 0);
  }
  const tmp = `_ds${(Math.floor(rng() * 0xffff) & 0xffff).toString(16)}`;
  return `do local ${tmp}=0;${tmp}=bit32.band(${tmp}+1,0xFF);${dispatchBody} end`;
}
