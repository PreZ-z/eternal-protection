/**
 * Phase 73/74 — mill domain barrel
 *
 * One parametric ARX (`eternal-mill.ts`, style 0-5). Domain files keep
 * encode/decode of SoA / K / frags / UV / pool / surface; they do not
 * ship a second mixer. The Vein→Spur onion, Spark, Ash, and Ember were
 * the same ARX family and are gone (`millOnion=0`).
 * Hostile VIP (`reg-vm-v2.ts`) imports this barrel — not the 9 files one-by-one.
 * Knot / Aegis / hard-mba / Feistel / KSA / sponge / manifold are not here.
 */
export {
  pickMillStyle,
  millKeyFromKsa,
  createMillKey,
  millKeystream,
  millEncryptU32,
  millDecryptU32,
  millEncryptBytes,
  millDecryptBytes,
  emitMillFnLua,
  emitMillCall,
  MILL_FN,
  pickMillFnName,
  setMillFnName,
  getMillFnName,
  type MillKey,
  type MillStyle,
} from "./eternal-mill.js";
export {
  millToWeave,
  encodeWeaveSoa,
  emitWeaveSoaDecryptLua,
  emitWeaveSoaProtoDecryptLua,
  kFingerprint,
  buildOpcodeRemap,
  applyOpcodeRemap,
  emitKFingerprintLua,
  emitOpcodeUnmapLua,
  emitOpcodeUnmapProtoLua,
  weaveEncryptBytes,
  weaveByteChecksum,
} from "./eternal-weave.js";
export {
  millToTide,
  tideEncryptBytes,
  emitTideKDecryptLua,
  emitTideKProtoDecryptLua,
} from "./eternal-tide.js";
export {
  millToPrism,
  prismEncryptBytes,
  createMiniVmProgram,
  runMiniVm,
  emitFragPrismWeaveRehydrateLua,
} from "./eternal-prism.js";
export {
  millToShard,
  encodeShardSoa,
  emitShardSoaProtoDecryptLua,
} from "./eternal-shard.js";
export {
  millToCoil,
  coilHideMacAndCfk,
  emitCoilOpenCfkLua,
} from "./eternal-coil.js";
export {
  millToFrost,
  frostEncryptUv,
  frostTopBase,
  frostNestedBase,
  frostUvLane,
  emitFrostUvProtoDecryptLua,
} from "./eternal-frost.js";
export {
  millToDrift,
  driftSealSoaSalts,
  emitDriftOpenThenStreamLua,
  driftRoundtripU32,
} from "./eternal-drift.js";
export {
  millToPulse,
  emitPulseStringPoolLua,
  emitPulseAntiDumpReinforceLua,
} from "./eternal-pulse.js";
export { millToGlass } from "./eternal-glass.js";
