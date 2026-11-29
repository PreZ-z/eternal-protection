// @ts-nocheck
/**
 * Eternal Protection V2 — generateRegVMV2
 *
 * Register VM only. Hostile = ONYX VIP SoA + parametric mill (style 0–5,
 * 10 KSA domains) + Knot/Aegis/MBA/Feistel. Vein→Spur / Spark / Ash / Ember
 * onion is gone (millOnion=0). Outer AT is EXTRACT+decimal lock, not plaintext
 * probes. Inner dump mill replaced by anti-devirt (sethook/dump/stdlib).
 */
import { REG_OPCODE_COUNT, RK_OFFSET } from "./bytecode.js";
import { encodeTypedConst, emitPackedByteTable, } from "./typed-const.js";
import { generateRegVM } from "./reg-vm-gen.js";
import { emitVipSoaRuntime, flatToSoa, emitSoaLiteral, VIP_OP_NAME, pickHostileVipDispatch, pickVipNamingScheme, pickVipHandlerNestStyle, pickVipLoopStyle, pickSoaLitStyle, pickSoaPackStyle, pickVipChunkStyle, emitVipChunkDecls, pickHandlerOrderStyle, pickDispatchNestStyle, pickMacFoldStyle, pickSaltMixStyle, emitSaltMixExpr, pickIatOrderStyle, } from "./vip-soa-runtime.js";
import { pickMillStyle, emitMillFnLua, millKeyFromKsa, pickMillFnName, millToPulse, emitPulseStringPoolLua, emitPulseAntiDumpReinforceLua, millToDrift, driftSealSoaSalts, emitDriftOpenThenStreamLua, driftRoundtripU32, millToGlass, millToWeave, encodeWeaveSoa, emitWeaveSoaDecryptLua, emitWeaveSoaProtoDecryptLua, kFingerprint, buildOpcodeRemap, applyOpcodeRemap, emitKFingerprintLua, emitOpcodeUnmapLua, emitOpcodeUnmapProtoLua, millToTide, tideEncryptBytes, emitTideKDecryptLua, emitTideKProtoDecryptLua, millToPrism, createMiniVmProgram, runMiniVm, millToShard, encodeShardSoa, emitShardSoaProtoDecryptLua, millToCoil, coilHideMacAndCfk, emitCoilOpenCfkLua, millToFrost, frostEncryptUv, frostTopBase, frostNestedBase, frostUvLane, emitFrostUvProtoDecryptLua, } from "./mill-domains.js";
import { createSpongeTagProfile, foldSoaCipherDigest, spongeAbsorbTag, spongeVerifyTag, emitSpongePreDecryptVerifyLua, } from "./eternal-sponge-tag.js";
import { createKsaSeed, ksaExpand, } from "./eternal-ksa.js";
import { createFeistelKeyFromKsa, feistelEncryptSoa, feistelSoaRoundtrip, emitFeistelSoaDecryptLua, } from "./eternal-feistel.js";
import { deriveManifold, mixWithManifold, emitManifoldRuntimeLua, } from "./eternal-manifold.js";
import { emitHearthContribLua, mixWithHearth, expectedHearthContrib, } from "./eternal-hearth.js";
import { buildVipPermLayout, permuteSoaRows, rewriteBranchOffsetsForVipPerm, emitVipNextLit, emitVipInvLit, padVipJunkIslands, } from "./vip-perm.js";
import { compileSuperops } from "./superop-compiler.js";
import { buildUsedChain } from "./semantic-ir.js";
import { buildProtoDialect, remapSoaOpcodes, applyOperandSalt, decodeLocal, emitDialectLit, emitArgPermLit, emitSaltLit, } from "./vm-arch-gen.js";
import { emitBenignCover } from "./benign-cover.js";
import { emitSemanticDecoy } from "./semantic-decoy.js";
import { wrapLuraphSurface, pickNumRadixStyle } from "./luraph-surface.js";
import { createCustomBitops, densifyLuaOneLine, emitResilientLibFetch } from "./custom-bitops.js";
import { createCustomStrings, decimalEscLiteral, lockHostileSurface, setEnvBindName, emitEnvBindExpr } from "./custom-strings.js";
import { wrapHostileRuntimeEnvelope, collapseLuaToOneLine, stripLuaComments, } from "./eternal-envelope.js";
import { createMultiLayerKey, createMixers, multiEncrypt, emitMultiLayerDecoderLua, emitByteMap, sealStringBytes, mixIdent, } from "./eternal-cipher.js";
import { emitAegisStage0Lua, emitAegisOpenKLua, createStrhookAtPlan, expectedStrhookContrib, } from "./eternal-aegis.js";
import { emitVcpOpenKLua } from "./vcp-const-vm.js";
import { createOnyxProfile, applyOnyxMask, pickVmFamily, } from "./vm-family.js";
import { createAntiDevirtPlan, expectedAntiDevirtContrib, } from "./anti-devirt.js";
import { createOpaqueSecret, emitOpaqueGateSecret, opaqueTrueLoop, emitOpaqueGateArith, } from "./opaque-pred.js";
import { emitFailStmt } from "./fail-emit.js";
import { createUniqueVmProfile } from "./unique-vm.js";
import { createDriftProfile } from "./semantic-drift.js";
import { createChainProfile, chainRoundtrip } from "./execution-chain.js";
import { createProductProfile } from "./product-automaton.js";
import { createDataCfProfile } from "./data-driven-cf.js";
import { applyHostileSemanticStack, emitJtLit, } from "./hostile-semantic-stack.js";
import { createGeomAtPlan, } from "./eternal-geom-at.js";
import { createPolyAtPlan, foldPolyLattice, } from "./eternal-poly-at.js";
import { createExtraAtPlan, } from "./eternal-extra-at.js";
import { createLiveAtProfile, } from "./eternal-live-at.js";
import { createResultChainProfile, } from "./eternal-result-chain.js";
import { createEnvlogAtPlan, foldEnvlogLattice, } from "./eternal-envlog-at.js";
import { createRbxAtPlan, foldRbxLattice, } from "./eternal-rbx-at.js";
import { createAsasaProfile } from "./whitebox-asasa.js";
import { createIridiumProfile, iridiumRoundtripOk } from "./eternal-iridium.js";
import { createVelumProfile, velumRoundtripOk, velumMix, velumBindTag, emitVelumLua } from "./eternal-velum.js";
import { createTwelveProfile, twelveRoundtripOk, twelveMix, emitTwelveLua } from "./eternal-twelve.js";
import { createCiphers15Profile, ciphers15RoundtripOk, ciphers15Mix, emitCiphers15Lua, ciphers15EncodedBytes } from "./eternal-ciphers15.js";
import { compileCipherSeal, emitCipherSealLua } from "./eternal-cipher-seal.js";
import { beginSurfacePool, emitSurfacePrelude, endSurfacePool } from "./surface-pool.js";
import { createChaosProfile, emitChaosLua, sealAtLua } from "./chaos-field.js";
import { wrapInvokeSurface } from "./invoke-wrapper.js";
import { wrapChaosHull } from "./chaos-hull.js";
import { wrapAetherStack } from "./aether-stack.js";
import { createMorph15Profile, emitMorph15Lua, expectedMorphBuried, mixSaltWithMorph, } from "./eternal-morph.js";
import { createHydra15Profile, emitHydra15Lua, expectedHydraContrib, mixSaltWithHydra, } from "./eternal-hydra.js";
import { createShieldPlan, expectedShieldContrib } from "./eternal-shield.js";
import { createSoaStreamProfile, encodeSoaStreams, emitSoaStreamDecryptLua, emitSoaStreamProtoDecryptLua, } from "./elite-isa.js";
import { createVipMacProfile, } from "./vip-mac.js";
import { expectedEnvFingerprint, emitEnvFingerprintLua, mixSaltWithEnvFp, } from "./env-fingerprint.js";
import { createInnerAtPlan, emitInnerAtInit, mixWithInnerAt, } from "./inner-at.js";
import { emitHostileDecryptTraps } from "./hostile-decrypt-traps.js";
import { emitCfgMirage } from "./cfg-mirage.js";
/** Snapshot env keys we may mutate; restore after generateRegVM. */
const EP_KEYS = [
    "EP_ESB",
    "EP_BLOB",
    "EP_DOUBLE_BLOB",
    "EP_CFF",
    "EP_NO_FUSION",
    "EP_NO_JUNK",
    "EP_NO_ROT",
    "EP_PLAIN_STR",
    "EP_NATIVE_VM",
    "EP_POLY",
    "EP_AT",
    "EP_AD",
    "EP_DUAL",
    "EP_NO_WRAP",
    "EP_VIP_SOA",
];
function snapshotEnv() {
    const out = {};
    for (const k of EP_KEYS)
        out[k] = process.env[k];
    return out;
}
function restoreEnv(snap) {
    for (const k of EP_KEYS) {
        const v = snap[k];
        if (v === undefined)
            delete process.env[k];
        else
            process.env[k] = v;
    }
}
function applyProfileEnv(profile) {
    const vipOverride = process.env.EP_VIP_SOA;
    for (const k of EP_KEYS)
        delete process.env[k];
    if (!profile.fusion)
        process.env.EP_NO_FUSION = "1";
    if (profile.cff)
        process.env.EP_CFF = "1";
    // Phase 13: Lite+Standard skip bytecode junk islands + bootstrap junk fragments
    if (profile.tier === "lite" || profile.tier === "standard")
        process.env.EP_NO_JUNK = "1";
    if (profile.esb)
        process.env.EP_ESB = "1";
    if (profile.outerBlob)
        process.env.EP_BLOB = "1";
    if (profile.vipSoa)
        process.env.EP_NATIVE_VM = "1";
    // Lattice-2/4 selected via options.stringCrypto from profile.stringCipher (no EP_* customer API)
    if (profile.vipSoa && vipOverride !== "0") {
        process.env.EP_VIP_SOA = "1";
    }
    else if (vipOverride === "0") {
        process.env.EP_VIP_SOA = "0";
    }
}
function mapLevel(profile) {
    if (profile.tier === "hostile")
        return "max";
    return "normal";
}
function mapDisableFeatures(profile) {
    const disable = [];
    if (!profile.cff)
        disable.push("controlFlowFlattening");
    if (profile.tier === "lite") {
        disable.push("deadCodeInjection");
        disable.push("fakeHandlers");
    }
    if (!profile.fusion)
        disable.push("opcodeFusion");
    return disable;
}
function mapStringCrypto(profile) {
    return profile.stringCipher;
}
function makeRng(seed) {
    let s = seed >>> 0;
    return () => {
        s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
        return (s >>> 0) / 0x100000000;
    };
}
function shuffleOpcodes(rng) {
    const encode = [];
    const decode = [];
    for (let i = 0; i < REG_OPCODE_COUNT; i++) {
        encode[i] = i;
        decode[i] = i;
    }
    for (let i = REG_OPCODE_COUNT - 1; i > 0; i--) {
        const j = Math.floor(rng() * (i + 1));
        [encode[i], encode[j]] = [encode[j], encode[i]];
    }
    for (let i = 0; i < REG_OPCODE_COUNT; i++)
        decode[encode[i]] = i;
    return { encode, decode };
}
function generateArgPerms(rng, doRemap) {
    const ALL_PERMS = [
        [1, 2, 3],
        [1, 3, 2],
        [2, 1, 3],
        [2, 3, 1],
        [3, 1, 2],
        [3, 2, 1],
    ];
    const perms = [];
    for (let op = 0; op < REG_OPCODE_COUNT; op++) {
        if (!doRemap || op === 0 /* RegOp.NOP */ || op === 44 /* RegOp.EXTRAARG */) {
            perms[op] = [1, 2, 3];
        }
        else {
            perms[op] = ALL_PERMS[Math.floor(rng() * 6)];
        }
    }
    return perms;
}
function mapRegBytecode(code, encode, argPerm) {
    const out = [...code];
    for (let i = 0; i < out.length; i += 4) {
        const realOp = out[i];
        if (realOp >= 0 && realOp < encode.length) {
            const A = out[i + 1];
            const B = out[i + 2];
            const C = out[i + 3];
            out[i] = encode[realOp];
            const p = argPerm[realOp];
            out[i + p[0]] = A;
            out[i + p[1]] = B;
            out[i + p[2]] = C;
        }
    }
    return out;
}
function collectUsedOpsFromChunk(chunk, used) {
    for (let i = 0; i + 3 < chunk.code.length; i += 4) {
        used.add(chunk.code[i] & 0xff);
    }
    if (chunk.protos) {
        for (const p of chunk.protos)
            collectUsedOpsFromChunk(p, used);
    }
}
function usedSemanticOps(chunk) {
    const used = new Set();
    collectUsedOpsFromChunk(chunk, used);
    return used;
}
function luaStringLiteral(s) {
    let out = "";
    for (let i = 0; i < s.length; i++) {
        const c = s.charCodeAt(i);
        if (c === 0x5c)
            out += "\\\\";
        else if (c === 0x22)
            out += '\\"';
        else if (c === 0x0a)
            out += "\\n";
        else if (c === 0x0d)
            out += "\\r";
        else if (c === 0x09)
            out += "\\t";
        else if (c < 32 || c > 126)
            out += `\\${c.toString(10).padStart(3, "0")}`;
        else
            out += s[i];
    }
    return `"${out}"`;
}
function toUTF8Bytes(s) {
    const bytes = [];
    for (let i = 0; i < s.length; i++) {
        let c = s.charCodeAt(i);
        if (c < 0x80)
            bytes.push(c);
        else if (c < 0x800)
            bytes.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
        else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
            const lo = s.charCodeAt(++i);
            c = ((c - 0xd800) << 10) + (lo - 0xdc00) + 0x10000;
            bytes.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
        }
        else
            bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
    return bytes;
}
function serializeConstantPlain(v) {
    if (v === null || v === undefined)
        return "nil";
    if (typeof v === "boolean")
        return v ? "true" : "false";
    if (typeof v === "number") {
        if (Object.is(v, -0))
            return "-0";
        if (!Number.isFinite(v)) {
            if (v === Infinity)
                return "(1/0)";
            if (v === -Infinity)
                return "(-1/0)";
            return "(0/0)";
        }
        return String(v);
    }
    if (typeof v === "string")
        return luaStringLiteral(v);
    return "nil";
}
/** Lattice + mill + Aegis for every non-nil K slot (strings, numbers, bools). */
function serializeConstantLattice(v, multiKey, idx, tideKey, bind = 0, packMask) {
    if (v === null || v === undefined)
        return "nil";
    const tagged = encodeTypedConst(v);
    if (!tagged)
        return "nil";
    let enc = sealStringBytes(tagged, multiKey.arx.k0, idx, (b, s) => multiEncrypt(b, multiKey, s), multiKey.arx.k1, multiKey.mix, bind);
    if (tideKey)
        enc = tideEncryptBytes(enc, tideKey, 0x7100);
    return emitPackedByteTable(enc, idx, multiKey.arx.k0, true, packMask);
}
function serializeConstantsLattice(K, multiKey, tideKey, bind = 0, packMask) {
    return `{${K.map((v, i) => serializeConstantLattice(v, multiKey, i, tideKey, bind, packMask)).join(",")}}`;
}
/** Phase 65: slot decoder + encrypt-until-use opener. No bulk materialize. */
function emitVipLatticeBootstrap(multiKey, kName, protosName, hasProtos, iatName, aegis, openName, vcpRng) {
    const mix = multiKey.mix;
    const nDec = mixIdent(mix, 0xdec0);
    const nFin = mixIdent(mix, 0xf17);
    const nAll = mixIdent(mix, 0xa11);
    const nProtos = mixIdent(mix, 0x910);
    const nBm = mixIdent(mix, 0xb17);
    const bindExpr = iatName ? `((${iatName} or 0)%256)` : undefined;
    const decls = [
        emitByteMap(nBm),
        emitMultiLayerDecoderLua(multiKey, nDec, bindExpr, aegis),
        vcpRng
            ? emitVcpOpenKLua(openName, `${nDec}_slot`, nBm, vcpRng)
            : emitAegisOpenKLua(openName, `${nDec}_slot`, nBm),
        hasProtos
            ? `local function ${nProtos}(_0ps) end`
            : "",
    ]
        .filter(Boolean)
        .join("\n");
    return {
        decls,
        calls: "",
        decName: nDec,
        finName: nFin,
        allName: nAll,
        protoName: nProtos,
        bmName: nBm,
        openName,
    };
}
/**
 * Ops that use RK(B) and/or RK(C) -- B/C may be >= RK_OFFSET.
 * 8-bit packed ESB would truncate RK; VIP uses encodeSoaStreams (full-int) instead.
 */
const RK_OPS = new Set([
    10 /* RegOp.ADD */,
    11 /* RegOp.SUB */,
    12 /* RegOp.MUL */,
    13 /* RegOp.DIV */,
    14 /* RegOp.MOD */,
    15 /* RegOp.POW */,
    16 /* RegOp.IDIV */,
    22 /* RegOp.EQ */,
    23 /* RegOp.LT */,
    24 /* RegOp.LE */,
    7 /* RegOp.GETTABLE */,
    8 /* RegOp.SETTABLE */,
    36 /* RegOp.SELF */,
    61 /* RegOp.FUSED_ADD_MOVE */,
]);
/** Live opcodes implemented in emitVipSoaRuntime (not stubs). */
const VIP_LIVE = new Set([
    0 /* RegOp.NOP */,
    44 /* RegOp.EXTRAARG */,
    1 /* RegOp.LOADK */,
    2 /* RegOp.LOADNIL */,
    3 /* RegOp.LOADBOOL */,
    4 /* RegOp.MOVE */,
    5 /* RegOp.GETGLOBAL */,
    6 /* RegOp.SETGLOBAL */,
    7 /* RegOp.GETTABLE */,
    8 /* RegOp.SETTABLE */,
    9 /* RegOp.NEWTABLE */,
    10 /* RegOp.ADD */,
    11 /* RegOp.SUB */,
    12 /* RegOp.MUL */,
    13 /* RegOp.DIV */,
    14 /* RegOp.MOD */,
    15 /* RegOp.POW */,
    16 /* RegOp.IDIV */,
    17 /* RegOp.UNM */,
    18 /* RegOp.NOT */,
    19 /* RegOp.LEN */,
    20 /* RegOp.CONCAT */,
    21 /* RegOp.JMP */,
    22 /* RegOp.EQ */,
    23 /* RegOp.LT */,
    24 /* RegOp.LE */,
    25 /* RegOp.TEST */,
    26 /* RegOp.TESTSET */,
    27 /* RegOp.CALL */,
    28 /* RegOp.TAILCALL */,
    29 /* RegOp.RETURN */,
    30 /* RegOp.FORPREP */,
    31 /* RegOp.FORLOOP */,
    36 /* RegOp.SELF */,
    35 /* RegOp.VARARG */,
    40 /* RegOp.PCALL */,
    33 /* RegOp.SETLIST */,
    57 /* RegOp.FUSED_GLOADK_CALL */,
    54 /* RegOp.FUSED_GGET_CALL */,
    55 /* RegOp.FUSED_LOADK_RET */,
    56 /* RegOp.FUSED_MOVE_RET */,
    50 /* RegOp.FUSED_GGET */,
    51 /* RegOp.FUSED_LOADKK */,
    52 /* RegOp.FUSED_MOVE_MOVE */,
    58 /* RegOp.FUSED_LOADK_MOVE */,
    60 /* RegOp.FUSED_MOVE_LOADK */,
    59 /* RegOp.FUSED_LOADNIL2 */,
    61 /* RegOp.FUSED_ADD_MOVE */,
    // Phase 3 — closures / upvalues / generic-for
    34 /* RegOp.CLOSURE */,
    37 /* RegOp.GETUPVAL */,
    38 /* RegOp.SETUPVAL */,
    39 /* RegOp.CLOSEUPVAL */,
    32 /* RegOp.TFORLOOP */,
    42 /* RegOp.ITERPREP */,
    41 /* RegOp.XPCALL */,
    63 /* RegOp.SUPER */,
]);
function cloneChunk(ch) {
    return {
        K: [...ch.K],
        code: [...ch.code],
        nInstructions: ch.nInstructions,
        maxRegs: ch.maxRegs,
        nParams: ch.nParams,
        isVararg: ch.isVararg,
        upvalues: ch.upvalues ? ch.upvalues.map((u) => [...u]) : undefined,
        protos: ch.protos ? ch.protos.map(cloneChunk) : undefined,
    };
}
/**
 * Apply VIP-keyed field protection:
 *   O[i] ^= k1
 *   A/B/C[i] += k  (additive — preserves RK >255 and signed JMP)
 * Keyed by 1-based instruction index (vip).
 */
function applyVipFieldProtect(soa, rotSeed, rotStep, rotStep2) {
    for (let i = 0; i < soa.O.length; i++) {
        const vip = i + 1;
        const k1 = (rotSeed ^ ((vip * rotStep) & 0xff) ^ ((vip * vip * rotStep2) & 0xff)) & 0xff;
        const k2 = (k1 + 17 + rotStep2) & 0xff;
        const k3 = (k1 + 34 + rotSeed) & 0xff;
        soa.O[i] = (soa.O[i] ^ k1) & 0xff;
        soa.A[i] = (soa.A[i] + k1) | 0;
        soa.B[i] = (soa.B[i] + k2) | 0;
        soa.C[i] = (soa.C[i] + k3) | 0;
    }
}
/** Phase 14: add CF state key to semantic JMP/FOR* B before opcode shuffle. */
function applyCfKeyToChunk(code, cfKey) {
    const CF_OPS = new Set([
        21 /* RegOp.JMP */,
        30 /* RegOp.FORPREP */,
        31 /* RegOp.FORLOOP */,
    ]);
    for (let i = 0; i + 3 < code.length; i += 4) {
        const op = code[i] & 0xff;
        if (CF_OPS.has(op)) {
            code[i + 2] = (code[i + 2] + cfKey) | 0;
        }
    }
}
function applyCfKeyRecursive(chunk, cfKey) {
    applyCfKeyToChunk(chunk.code, cfKey);
    if (chunk.protos) {
        for (const p of chunk.protos)
            applyCfKeyRecursive(p, cfKey);
    }
}
function emitVipDecryptLoop(names, rotSeed, rotStep, rotStep2) {
    const { O, A, B, C } = names;
    return (`do local _i=1;while _i<=#${O} do ` +
        `local _k1=bit32.band(bit32.bxor(${rotSeed},bit32.bxor(bit32.band(_i*${rotStep},0xFF),bit32.band(_i*_i*${rotStep2},0xFF))),0xFF);` +
        `local _k2=bit32.band(_k1+17+${rotStep2},0xFF);` +
        `local _k3=bit32.band(_k1+34+${rotSeed},0xFF);` +
        `${O}[_i]=bit32.bxor(${O}[_i],_k1);` +
        `${A}[_i]=${A}[_i]-_k1;` +
        `${B}[_i]=${B}[_i]-_k2;` +
        `${C}[_i]=${C}[_i]-_k3;` +
        `_i=_i+1;end;end`);
}
/**
 * Serialize nested protos as VIP SoA positional tables:
 *   {K, O, A, B, C, P, U, nParams, maxRegs, isVararg}
 * Applies shuffle/argPerm/VIP field protect + encodeSoaStreams + Weave + Eternal Shard;
 * Lattice-4 on K strings. Shard is proto-table-only (Phase 17).
 */
function serializeVipProtos(protos, encode, decode, argPerm, rotSeed, rotStep, rotStep2, multiKey, stream, weave, opForward, cfKey, rng, layoutSalt, tideKey, shard, frost, 
/** Parent Frost base for nested protos; undefined = top-level */
parentFrostBase, semantic, onyx, dialectSeed, ordBox, packMask) {
    if (!protos || protos.length === 0)
        return "{}";
    if (!ordBox)
        ordBox = { n: 1 };
    const zdMask = ((packMask ?? dialectSeed ?? 1) & 255) || 1;
    const zdCol = (arr) => `{${arr.join(",")}}`;
    const items = [];
    const vipBranchSems = new Set([
        21 /* RegOp.JMP */,
        30 /* RegOp.FORPREP */,
        31 /* RegOp.FORLOOP */,
    ]);
    for (let pi = 0; pi < protos.length; pi++) {
        const p = protos[pi];
        const protoIdx1 = pi + 1;
        const frostBase = parentFrostBase === undefined
            ? frostTopBase(protoIdx1)
            : frostNestedBase(parentFrostBase, protoIdx1);
        const ordinal = ordBox.n++;
        const dialect = buildProtoDialect((dialectSeed ?? 0) >>> 0, ordinal, encode);
        const pPerm = dialect.argPerm;
        const nestDecode = decodeLocal(dialect, (wire) => decode[wire & 0xff] ?? (wire & 0xff));
        const mapped = mapRegBytecode(p.code, encode, pPerm);
        const soa = flatToSoa(mapped);
        remapSoaOpcodes(soa, dialect);
        // Move A: nested protos get own VIP perm + absolute JMP (handlers always absolute)
        const nestLayout = buildVipPermLayout(soa.O.length, rng, (layoutSalt ^ Math.imul(protoIdx1, 0x9e3779b9)) >>> 0);
        rewriteBranchOffsetsForVipPerm(soa, nestDecode, nestLayout, cfKey, vipBranchSems, pPerm);
        permuteSoaRows(soa, nestLayout);
        padVipJunkIslands(soa, rng, (layoutSalt ^ Math.imul(protoIdx1, 0x51ed)) >>> 0);
        const nestNext = emitVipNextLit(nestLayout);
        let nestJtLit = "{}";
        let nestDestLit = "{}";
        if (semantic) {
            const nestStacked = applyHostileSemanticStack(soa, {
                decode: nestDecode,
                jmpSems: semantic.jmpSems,
                cfKey,
                argPerm: pPerm,
                chain: semantic.chain,
                product: semantic.product,
                dataCf: semantic.dataCf,
                next: nestLayout.next,
                entry: nestLayout.entry,
                liveAt: semantic.liveAt,
                iatExpected: semantic.iatExpected,
                resultChain: semantic.resultChain,
                K: p.K,
                onyx,
            });
            nestJtLit = emitJtLit(nestStacked.jumpTargets);
            nestDestLit = nestStacked.destLit;
        }
        else if (onyx) {
            applyOnyxMask(soa.O, onyx.profile, onyx.bind);
        }
        applyOperandSalt(soa, dialect.salt);
        applyVipFieldProtect(soa, rotSeed, rotStep, rotStep2);
        encodeSoaStreams(soa, stream);
        encodeWeaveSoa(soa, weave);
        if (shard)
            encodeShardSoa(soa, shard);
        applyOpcodeRemap(soa, opForward);
        const kLit = serializeConstantsLattice(p.K, multiKey, tideKey, (semantic?.iatExpected ?? 0) & 0xff, zdMask);
        const nested = serializeVipProtos(p.protos, encode, decode, argPerm, rotSeed, rotStep, rotStep2, multiKey, stream, weave, opForward, cfKey, rng, layoutSalt, tideKey, shard, frost, frostBase, semantic, onyx, dialectSeed, ordBox, zdMask);
        let uLit = "nil";
        if (p.upvalues && p.upvalues.length > 0) {
            if (frost) {
                uLit = `{${p.upvalues
                    .map((uv, ui) => {
                    const [e0, e1] = frostEncryptUv(uv[0], uv[1], frost, frostUvLane(frostBase, ui + 1));
                    return `{${e0 >>> 0},${e1 >>> 0}}`;
                })
                    .join(",")}}`;
            }
            else {
                uLit = `{${p.upvalues.map((uv) => `{${uv[0]},${uv[1]}}`).join(",")}}`;
            }
        }
        const nP = p.nParams ?? 0;
        const mR = p.maxRegs ?? 0;
        const isVA = p.isVararg ? "true" : "false";
        const dialLit = emitDialectLit(dialect);
        const saltLit = emitSaltLit(dialect.salt);
        const apLit = emitArgPermLit(pPerm);
        items.push(`{${kLit},${zdCol(soa.O)},${zdCol(soa.A)},${zdCol(soa.B)},${zdCol(soa.C)},${nested},${uLit},${nP},${mR},${isVA},${nestNext},${nestLayout.entry},${nestJtLit},${nestDestLit},${dialLit},${saltLit},${apLit}}`);
    }
    return `{${items.join(",")}}`;
}
/** Emit recursive VIP field decrypt over nested VIP protos (in-place on O/A/B/C). */
function emitVipProtoDecrypt(protosName, rotSeed, rotStep, rotStep2) {
    return (`do local function _dp(_p) if not _p then return end ` +
        `local _O,_A,_B,_C=_p[2],_p[3],_p[4],_p[5];` +
        `local _i=1;while _i<=#_O do ` +
        `local _k1=bit32.band(bit32.bxor(${rotSeed},bit32.bxor(bit32.band(_i*${rotStep},0xFF),bit32.band(_i*_i*${rotStep2},0xFF))),0xFF);` +
        `local _k2=bit32.band(_k1+17+${rotStep2},0xFF);` +
        `local _k3=bit32.band(_k1+34+${rotSeed},0xFF);` +
        `_O[_i]=bit32.bxor(_O[_i],_k1);_A[_i]=_A[_i]-_k1;_B[_i]=_B[_i]-_k2;_C[_i]=_C[_i]-_k3;` +
        `_i=_i+1;end;` +
        `local _P=_p[6];if _P then for _j=1,#_P do _dp(_P[_j]) end end end;` +
        `for _j=1,#${protosName} do _dp(${protosName}[_j]) end end`);
}
/**
 * Dedicated Hostile VIP SoA generator — complete runnable script for supported subset.
 * Phase 4–17 crypto + harden + envelope:
 *   - Lattice-4 (multiEncrypt) on K strings + Eternal Tide on K byte tables
 *   - VIP field protect → encodeSoaStreams → Eternal Weave → runtime O-remap(fp(K))
 *   - Nested protos: + Eternal Shard after Weave (proto table serialization only)
 *   - CF state key additive on JMP/FOR* B (handlers subtract after envelope open)
 *   - Split handler fragments (Weave then Eternal Prism, load-reconstituted before run)
 *   - Inner order: envFP → innerAT(3+) → Tide K → Lattice K → fp/unmap O → string-pool → [Shard protos] → weave → SoA → VIP field → miniVM+Prism frags → Coil CFK → AT → run
 *   - Phase 8/15/16: one-line + Tide + Eternal ARX outer envelope + metamorphic bootstrap + decoys
 *   - Phase 16: Prism + PC/VIP mac + env fingerprint gate + mini-VM round key
 *   - Phase 17: Hostile decrypt traps (≥2 fake Lattice/Tide/Weave openers) + Eternal Shard
 *   - Phase 18: Eternal Coil hides mac-tag blob + CFK (helical Feistel; distinct ARX)
 *   - Phase 19: Eternal Frost on UV descriptors + CFG mirage + wider MBA + Tide frag skin
 *   - Crypto: Lattice / Weave / Tide / Prism / Shard / Coil / Frost / Pulse / Spark / ARX only (no AES/ChaCha)
 */
export function generateHostileVipSoa(chunk, profile) {
    const rng = makeRng(profile.seed);
    beginSurfacePool(rng);
    const usedIds = new Set(["end", "and", "or", "not", "do", "if", "function", "return", "local", "then", "else", "elseif", "bit32", "type", "pcall", "_epZd"]);
    const hid = (n) => {
        const a = "abcdefghjkmnpqrstuvwxyz";
        const len0 = n || 3;
        for (let t = 0; t < 80; t++) {
            let s = "_";
            const len = len0 + (t > 40 ? 1 : 0);
            for (let i = 0; i < len; i++)
                s += a[Math.floor(rng() * a.length)];
            if (!usedIds.has(s)) {
                usedIds.add(s);
                return s;
            }
        }
        const fb = "_" + Math.floor(rng() * 1e9).toString(36);
        usedIds.add(fb);
        return fb;
    };
    const mixers = createMixers(rng);
    const work = cloneChunk(chunk);
    const fusion = profile.fusion === false
        ? { fused: 0, payloads: [], components: [], band: [0, 0] }
        : compileSuperops(work, "hostile");
    // Phase 14: CF state key mixed into JMP offsets (before shuffle, after fusion)
    const cfKey = 1 + Math.floor(rng() * 0x0fff);
    applyCfKeyRecursive(work, cfKey);
    const cfKeyName = "_CFK";
    // Correctness: bytecode junk islands skipped; VIP physical junk is padded after perm.
    const { encode, decode } = shuffleOpcodes(rng);
    const mainDialect = buildProtoDialect(profile.seed >>> 0, 0, encode);
    const argPerm = mainDialect.argPerm;
    const usedChain = buildUsedChain(work, fusion.components);
    const semanticUsed = new Set(usedChain.semantic);
    const stubbedInChunk = [];
    for (const op of semanticUsed) {
        if (!VIP_LIVE.has(op)) {
            stubbedInChunk.push(VIP_OP_NAME[op] ?? `OP${op}`);
        }
    }
    if (stubbedInChunk.length > 0) {
        console.error(`[EP-V2] VIP SoA stubs present in chunk: ${stubbedInChunk.join(",")}`);
    }
    const mapped = mapRegBytecode(work.code, encode, argPerm);
    const soa = flatToSoa(mapped);
    remapSoaOpcodes(soa, mainDialect);
    const decodeFn = decodeLocal(mainDialect, (wire) => decode[wire & 0xff] ?? (wire & 0xff));
    // CHUNK #4 / Move A: dedicated RNG — do not perturb main profile stream
    const vipPermRng = makeRng((profile.seed ^ 0xa11ce001 ^ (soa.O.length * mixers.m0)) >>> 0);
    const vipPermLayout = buildVipPermLayout(soa.O.length, vipPermRng, (profile.seed ^ 0xa11ce001) >>> 0);
    const vipBranchSems = new Set([
        21 /* RegOp.JMP */,
        30 /* RegOp.FORPREP */,
        31 /* RegOp.FORLOOP */,
    ]);
    rewriteBranchOffsetsForVipPerm(soa, decodeFn, vipPermLayout, cfKey, vipBranchSems, argPerm);
    permuteSoaRows(soa, vipPermLayout);
    const vipJunk = padVipJunkIslands(soa, vipPermRng, (profile.seed ^ 0x4a11ce75) >>> 0);
    const vipNextLit = emitVipNextLit(vipPermLayout);
    const vipNextName = "_vpN";
    // Phase 23/52/53: inner AT plans BEFORE semantic stack so live-at can bind
    // compile-time expect into plaintext O (peeled in the VIP loop after product).
    const iatPlan = createInnerAtPlan(rng);
    const geomAt = createGeomAtPlan(rng);
    const envlogAt = createEnvlogAtPlan(rng);
    const rbxAt = createRbxAtPlan(rng);
    const strhookAt = createStrhookAtPlan(rng);
    const antiDevirt = createAntiDevirtPlan(rng);
    const polyAt = createPolyAtPlan(rng);
    const extraAt = createExtraAtPlan(rng);
    const liveAt = createLiveAtProfile(rng);
    const resultChain = createResultChainProfile(rng);
    const morph = createMorph15Profile(rng);
    const hydra = createHydra15Profile(rng);
    const shield = createShieldPlan(rng);
    const liveHydra = expectedHydraContrib(hydra);
    const liveMorph = expectedMorphBuried(morph);
    let bakedAt = 0;
    bakedAt = (bakedAt ^ geomAt.residue) >>> 0;
    bakedAt = foldEnvlogLattice(bakedAt, envlogAt);
    bakedAt = foldRbxLattice(bakedAt, rbxAt);
    bakedAt = (bakedAt + expectedStrhookContrib(strhookAt)) >>> 0;
    bakedAt = (bakedAt + expectedAntiDevirtContrib(antiDevirt)) >>> 0;
    bakedAt = foldPolyLattice(bakedAt, polyAt);
    bakedAt = (bakedAt ^ extraAt.residue) >>> 0;
    bakedAt = (bakedAt + expectedShieldContrib(shield)) >>> 0;
    const asasa = createAsasaProfile(rng);
    const iridium = createIridiumProfile(rng);
    if (!iridiumRoundtripOk(iridium)) {
        throw new Error("[EP-V2] Iridium trapdoor roundtrip failed");
    }
    const velum = createVelumProfile(rng);
    if (!velumRoundtripOk(velum)) {
        throw new Error("[EP-V2] Velum Chebyshev roundtrip failed");
    }
    const twelve = createTwelveProfile(rng);
    if (!twelveRoundtripOk(twelve)) {
        throw new Error("[EP-V2] Twelve constellation roundtrip failed");
    }
    const c15 = createCiphers15Profile(rng);
    if (!ciphers15RoundtripOk(c15)) {
        throw new Error("[EP-V2] Ciphers15 roundtrip failed");
    }
    // Luraph v15 PRECHECK: mill+C15 identity keys iat before live-at / salts.
    const millStyle = pickMillStyle(profile.seed);
    const cipherSeal = compileCipherSeal(millStyle, c15, { velum, twelve, iridium, asasa, liveAt });
    let iatExpected = (bakedAt + liveMorph + liveHydra + cipherSeal) >>> 0;
    if (iatExpected === 0)
        iatExpected = 1;
    iatPlan.expected = iatExpected;
    const onyx = createOnyxProfile(rng);
    // Hostile semantic stack: JT+data-cf on plaintext, then result-chain,
    // live-at, product xor, execution-chain. Live-at MUST follow JT (Phase 55).
    const dataCf = createDataCfProfile(kFingerprint(work.K), rng);
    const product = createProductProfile(rng);
    const chain = createChainProfile(rng, [vipPermLayout.entry], vipPermLayout.entry);
    const plainSnap = {
        O: soa.O.slice(),
        A: soa.A.slice(),
        B: soa.B.slice(),
        C: soa.C.slice(),
    };
    const stacked = applyHostileSemanticStack(soa, {
        decode: decodeFn,
        jmpSems: vipBranchSems,
        cfKey,
        argPerm,
        chain,
        product,
        dataCf,
        next: vipPermLayout.next,
        entry: vipPermLayout.entry,
        liveAt,
        iatExpected,
        resultChain,
        K: work.K,
        onyx: { profile: onyx, bind: iatExpected & 0xff },
    });
    const chainJt = stacked.jumpTargets;
    const destLit = stacked.destLit;
    chain.jumpTargets = chainJt;
    if (!chainRoundtrip({
        O: plainSnap.O.slice(),
        A: plainSnap.A.slice(),
        B: plainSnap.B.slice(),
        C: plainSnap.C.slice(),
    }, { ...chain, jumpTargets: chainJt }, vipPermLayout.next, vipPermLayout.entry)) {
        throw new Error("[EP-V2] Execution-chain roundtrip failed");
    }
    const chainJtLit = emitJtLit(chainJt);
    const semDrift = createDriftProfile(rng);
    const vipMacBase = createVipMacProfile(rng);
    // Operand salt is additive and sits on the post-stack columns so it
    // commutes with chain/field-protect adds. loadArgs subtracts it.
    applyOperandSalt(soa, mainDialect.salt);
    const rotSeed = 1 + Math.floor(rng() * 254);
    const rotStep = 1 + Math.floor(rng() * 254);
    const rotStep2 = 1 + Math.floor(rng() * 254);
    applyVipFieldProtect(soa, rotSeed, rotStep, rotStep2);
    // Full-integer SoA stream (ESB-inspired) — preserves RK / signed JMP
    const stream = createSoaStreamProfile(rng);
    encodeSoaStreams(soa, stream);
    if (process.env.EP_LOG_TIDE === "1") console.error("[STREAM]", stream.salt>>>0, stream.saltA|0, stream.saltB|0, stream.saltC|0, stream.aMix, stream.bMix, stream.cMix, stream.oMix, stream.deltaMix, "row0", soa.O[0]|0, soa.A[0]|0);
    // Phase 72: one mill, six shapes; KSA domain-separated subkeys
    const millName = pickMillFnName(rng);
    usedIds.add(millName);
    const envBind = hid();
    setEnvBindName(envBind);
    const c15n = hid();
    const vlmn = hid();
    const twn = hid();
    const kFn = {
        velum: vlmn,
        twelve: twn,
        vault: c15n,
        asasa: hid(),
        ird: hid(),
        mix: hid(),
        hist: hid(),
        shadow: hid(),
        ds: hid(),
        tick: hid(),
    };
    const millFnLua = emitMillFnLua(millStyle, millName);
    const chaos = createChaosProfile(rng);
    const chaosLua = emitChaosLua(chaos);
    const ksaSeed = createKsaSeed(rng);
    ksaSeed.buildSalt = ciphers15Mix(twelveMix(velumMix(ksaSeed.buildSalt, velumBindTag(iridium.mqC[0], chaos.seed, velum.n), velum), iatExpected, twelve), iatExpected, c15);
    asasa.iv = ciphers15Mix(twelveMix(velumMix(asasa.iv >>> 0, velum.n, velum), velum.n, twelve), velum.n, c15);
    const millGlass = millToGlass(millKeyFromKsa(millStyle, ksaSeed, "outer"));
    // Phase 30: Eternal Drift — mill domain salt
    const drift = millToDrift(millKeyFromKsa(millStyle, ksaSeed, "salt"));
    const driftSeal = driftSealSoaSalts({
        salt: stream.salt,
        saltA: stream.saltA >>> 0,
        saltB: stream.saltB >>> 0,
        saltC: stream.saltC >>> 0,
    }, drift);
    if (!driftRoundtripU32(stream.salt >>> 0, drift, driftSeal.laneSalt) ||
        !driftRoundtripU32(stream.saltA >>> 0, drift, driftSeal.laneA) ||
        !driftRoundtripU32(stream.saltB >>> 0, drift, driftSeal.laneB) ||
        !driftRoundtripU32(stream.saltC >>> 0, drift, driftSeal.laneC)) {
        throw new Error("[EP-V2] Eternal Drift roundtrip failed");
    }
    // Phase 16/23: env fingerprint + inner AT mixed into weave/tide salts
    const envFp = expectedEnvFingerprint();
    const envFpName = "_" + millName.slice(1) + "q";
    const iatName = iatPlan.outName;
    usedIds.add(iatName);
    const saltMixBase = mixWithInnerAt(envFp, iatExpected);
    // P1 Eternal Manifold — deep bind residue/pin into Weave/Tide/sponge/Feistel
    const manifoldRng = makeRng((profile.seed ^ 0x4d4e4644) >>> 0);
    const manifold = deriveManifold(profile.seed, manifoldRng);
    const manName = "_MF";
    const saltMixMan = mixWithManifold(saltMixBase, manifold.contrib);
    // P2 Eternal Hearth — build expect 0; runtime poison mixes into salts when analysis-shaped
    const hearthName = "_HR";
    const hearthExpect = expectedHearthContrib();
    const saltMix = mixSaltWithHydra(mixSaltWithMorph(mixWithHearth(saltMixMan, hearthExpect), morph), hydra);
    // Phase 14: Eternal Weave on SoA columns (after SoA stream)
    const weave = millToWeave(millKeyFromKsa(millStyle, ksaSeed, "soa"));
    const weaveSaltRaw = weave.salt;
    weave.salt = ciphers15Mix(twelveMix(velumMix(mixSaltWithEnvFp(weaveSaltRaw, saltMix), iatExpected, velum), iatExpected, twelve), iatExpected, c15);
    if (process.env.EP_LOG_TIDE === "1") console.error("[PRE_WV_ENC]", soa.O[0]|0, soa.A[0]|0, soa.B[0]|0, soa.C[0]|0);
    encodeWeaveSoa(soa, weave);
    if (process.env.EP_LOG_TIDE === "1") console.error("[POST_WV_ENC]", soa.O[0]|0, soa.A[0]|0, soa.B[0]|0, soa.C[0]|0);
    if (process.env.EP_LOG_TIDE === "1") console.error("[WEAVE_KEY]", weave.w0>>>0, weave.w1>>>0, weave.w2>>>0, weave.w3>>>0, weave.oddMul>>>0, weave.rA, weave.rB, weave.rounds, weave.style);
    if (process.env.EP_LOG_TIDE === "1") console.error("[WEAVE] salt", weave.salt >>> 0, "raw", weaveSaltRaw >>> 0, "iat", iatExpected >>> 0, "mf", manifold.contrib >>> 0);
    weave.salt = weaveSaltRaw;
    // Phase 15/16/23: Eternal Tide key (K tables); salt mixed with envFp^iat for encrypt
    const tide = millToTide(millKeyFromKsa(millStyle, ksaSeed, "K"));
    const tideSaltRaw = tide.salt;
    const tideEnc = { ...tide, salt: ciphers15Mix(twelveMix(velumMix(mixSaltWithEnvFp(tideSaltRaw, saltMix), iatExpected, velum), iatExpected, twelve), iatExpected, c15) };
    // Phase 16: Eternal Prism + mini-VM round key (handler fragments)
    const prism = millToPrism(millKeyFromKsa(millStyle, ksaSeed, "frags"));
    const miniProg = createMiniVmProgram(rng, profile.seed ^ saltMix);
    const prismRoundKey = runMiniVm(miniProg);
    // Phase 17: Eternal Shard (nested proto SoA only)
    const shard = millToShard(millKeyFromKsa(millStyle, ksaSeed, "payload"));
    // Phase 19: Eternal Frost (upvalue descriptor tables on nested protos)
    const frost = millToFrost(millKeyFromKsa(millStyle, ksaSeed, "uv"));
    // Lattice-4 for Hostile K strings (+ Tide on encrypted byte tables)
    const multiKey = createMultiLayerKey(rng, mixers);
    // Phase 14/29: runtime-bound opcode remap from K fingerprint + per-build wireSalt
    const fp = kFingerprint(work.K);
    const wireSalt = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
    const { forward: opForward } = buildOpcodeRemap(fp, (wireSalt ^ mixers.m1) >>> 0);
    if (process.env.EP_LOG_TIDE === "1") console.error("[REMAP] fp", fp>>>0, "wireSalt", wireSalt>>>0, "mix", (wireSalt^mixers.m1)>>>0, "fwd46", opForward[46], "inv62", (()=>{const inv=new Array(256); for(let i=0;i<256;i++) inv[opForward[i]!]=i; return inv[62];})());
    applyOpcodeRemap(soa, opForward);
    if (process.env.EP_LOG_TIDE === "1") console.error("[PRE_FE_ENC]", soa.O[0]|0, soa.A[0]|0, soa.B[0]|0, soa.C[0]|0);
    // CHUNK #3: ARX/T-fn KSA + unbalanced Feistel (1|3) payload wrap over SoA rows
    const feistelKey = createFeistelKeyFromKsa(ksaSeed, rng);
    // Deep bind: encrypt under rk^contrib; emit stores bare rk^blind; runtime bxor(_,blind,_MF)
    const feistelEmitKeys = Uint32Array.from(feistelKey.roundKeys);
    for (let _fi = 0; _fi < feistelKey.roundKeys.length; _fi++) {
        feistelKey.roundKeys[_fi] = (feistelKey.roundKeys[_fi] ^ manifold.contrib) >>> 0;
    }
    {
        const snap = {
            O: [...soa.O],
            A: [...soa.A],
            B: [...soa.B],
            C: [...soa.C],
        };
        if (!feistelSoaRoundtrip(snap, feistelKey)) {
            throw new Error("[EP-V2] Unbalanced Feistel SoA roundtrip failed");
        }
    }
    feistelEncryptSoa(soa, feistelKey);
    if (process.env.EP_LOG_TIDE === "1") {
        console.error("[FEISTEL] keys", [...feistelKey.roundKeys].map(k=>k>>>0).join(","));
        console.error("[FEISTEL] ct0", soa.O[0]|0, soa.A[0]|0, soa.B[0]|0, soa.C[0]|0);
        console.error("[FEISTEL] rot", feistelKey.rotA, feistelKey.rotB, "odd", feistelKey.oddMul>>>0, "rounds", feistelKey.rounds);
    }
    const feistelRkBlind = (profile.seed ^ 0xfe15be17) >>> 0;
    const feistelRkName = "_fkR";
    // Domain-separated mac material for sponge (KSA domain "mac")
    const ksaMac = ksaExpand(ksaSeed, "mac", 8);
    // CHUNK #2: sponge keyed tag over cipherDigest ∥ layoutId ∥ envFp ∥ blobLen
    // Replaces plaintext macSoaColumns Adler/soft expect on Hostile. Fail-closed.
    const spongeProfile = createSpongeTagProfile(rng);
    for (let i = 0; i < spongeProfile.macKey.length; i++) {
        spongeProfile.macKey[i] = ksaMac[i % ksaMac.length] >>> 0;
    }
    const cipherDigest = foldSoaCipherDigest(soa);
    // Move A: sponge AAD layoutId is VIP perm layout-id (bind cipher∥layout∥env)
    const layoutId = vipPermLayout.layoutId >>> 0;
    const spongeBlobLen = (soa.O.length * 16) >>> 0;
    const spongeEnvFp = ((envFp + manifold.contrib * 131 + hearthExpect * 17) % 16777213) >>> 0;
    const spongeTags = spongeAbsorbTag(cipherDigest, layoutId, spongeEnvFp, spongeBlobLen, spongeProfile);
    if (!spongeVerifyTag(spongeTags, spongeTags, spongeProfile) ||
        spongeTags.length < 1 ||
        (spongeTags[0] >>> 0) === 0) {
        throw new Error("[EP-V2] Eternal sponge tag failed");
    }
    const vipMac = {
        ...vipMacBase,
        seed: mixWithManifold(mixWithInnerAt(vipMacBase.seed, iatExpected), manifold.contrib),
        salt: mixWithManifold(mixWithInnerAt(vipMacBase.salt, iatExpected), manifold.contrib),
        expect: spongeTags[0] >>> 0,
        expectLen: soa.O.length,
    };
    const vipMacEmit = {
        ...vipMac,
        seed: vipMacBase.seed,
        salt: vipMacBase.salt,
    };
    // Phase 18/73: mill-seal MAC words (domain mac) + CFK (domain cfk). No Spark/Ash onion.
    const coil = millToCoil(millKeyFromKsa(millStyle, ksaSeed, "mac"));
    const cfkMill = millKeyFromKsa(millStyle, ksaSeed, "cfk");
    const coilBlob = coilHideMacAndCfk({
        expect: vipMac.expect,
        seed: vipMacBase.seed,
        oddMul: vipMac.oddMul,
        salt: vipMacBase.salt,
    }, cfKey, coil, cfkMill);
    const kLen = work.K.length;
    const uniqueVm = profile.uniqueHandlers ? createUniqueVmProfile(rng) : undefined;
    if (uniqueVm) {
        uniqueVm.decoyCount = Math.min(4, uniqueVm.decoyCount);
        uniqueVm.drift = semDrift;
        uniqueVm.mbaLut = semDrift.lut;
    }
    const opaqueMix = 1 + Math.floor(rng() * 0x7fffff);
    const vipDispatch = profile.uniqueHandlers
        ? pickHostileVipDispatch(profile.seed)
        : profile.vipDispatch === "table"
            ? "table"
            : "binary-tree";
    const splitTableName = (soa.O.length >= 16 || (work.protos?.length ?? 0) > 0) ? "_HS" : undefined;
    // Phase 15: build-unique fake superop wires + decoy FUSED handlers
    const usedWires = new Set();
    for (const sem of semanticUsed) {
        usedWires.add((encode[sem] ?? sem) & 0xff);
    }
    const freeWires = [];
    for (let w = 0; w < 256; w++)
        if (!usedWires.has(w))
            freeWires.push(w);
    // shuffle free wires lightly
    for (let i = freeWires.length - 1; i > 0; i--) {
        const j = Math.floor(rng() * (i + 1));
        const tmp = freeWires[i];
        freeWires[i] = freeWires[j];
        freeWires[j] = tmp;
    }
    const liveWires = [...usedWires];
    const aliases = [];
    const nAlias = Math.min(6 + Math.floor(rng() * 3), freeWires.length);
    for (let i = 0; i < nAlias; i++) {
        const wire = freeWires[i];
        const aliasOfWire = liveWires[Math.floor(rng() * liveWires.length)] & 0xff;
        aliases.push({ wire, aliasOfWire });
    }
    const fusedCandidates = [
        45 /* RegOp.FUSED_TEST_JMP */,
        46 /* RegOp.FUSED_EQ_JMP */,
        47 /* RegOp.FUSED_LT_JMP */,
        48 /* RegOp.FUSED_LE_JMP */,
        49 /* RegOp.FUSED_TESTSET_JMP */,
        53 /* RegOp.FUSED_SELF_CALL */,
        62 /* RegOp.FUSED_GETTABLE_CALL */,
        50 /* RegOp.FUSED_GGET */,
        51 /* RegOp.FUSED_LOADKK */,
        52 /* RegOp.FUSED_MOVE_MOVE */,
        58 /* RegOp.FUSED_LOADK_MOVE */,
        60 /* RegOp.FUSED_MOVE_LOADK */,
        59 /* RegOp.FUSED_LOADNIL2 */,
        61 /* RegOp.FUSED_ADD_MOVE */,
        54 /* RegOp.FUSED_GGET_CALL */,
        57 /* RegOp.FUSED_GLOADK_CALL */,
        55 /* RegOp.FUSED_LOADK_RET */,
        56 /* RegOp.FUSED_MOVE_RET */,
    ].filter((sem) => !semanticUsed.has(sem));
    const aliasSemPool = [
        1 /* RegOp.LOADK */,
        4 /* RegOp.MOVE */,
        10 /* RegOp.ADD */,
        5 /* RegOp.GETGLOBAL */,
        0 /* RegOp.NOP */,
    ].filter((s) => semanticUsed.has(s));
    const decoyFused = [];
    if (aliasSemPool.length > 0) {
        const nDecoy = Math.min(4 + Math.floor(rng() * 2), fusedCandidates.length);
        for (let i = fusedCandidates.length - 1; i > 0; i--) {
            const j = Math.floor(rng() * (i + 1));
            const tmp = fusedCandidates[i];
            fusedCandidates[i] = fusedCandidates[j];
            fusedCandidates[j] = tmp;
        }
        for (let i = 0; i < nDecoy; i++) {
            decoyFused.push({
                semantic: fusedCandidates[i],
                aliasSemantic: aliasSemPool[Math.floor(rng() * aliasSemPool.length)],
            });
        }
    }
    // Phase 28/29/31: VIP naming + nest style + loop structure
    const namingScheme = pickVipNamingScheme(profile.seed);
    const nestStyle = pickVipHandlerNestStyle(profile.seed);
    const loopStyle = pickVipLoopStyle(profile.seed);
    const soaLitStyle = pickSoaLitStyle(profile.seed ^ 0x33a11ce);
    const soaPackStyle = pickSoaPackStyle(profile.seed ^ 0x34a11ce);
    const vipChunkStyle = pickVipChunkStyle(profile.seed ^ 0x35a11ce);
    const handlerOrderStyle = pickHandlerOrderStyle(profile.seed ^ 0x36a11ce);
    const dispatchNestStyle = pickDispatchNestStyle(profile.seed ^ 0x37a11ce);
    const macFoldStyle = pickMacFoldStyle(profile.seed ^ 0x38a11ce);
    const saltMixStyle = pickSaltMixStyle(profile.seed ^ 0x39fa116);
    const iatOrderStyle = pickIatOrderStyle(profile.seed ^ 0x40c1a00);
    const { code: runtime, names, splitFrags } = emitVipSoaRuntime({
        rng,
        encode,
        usedSemantic: semanticUsed,
        maxRegs: work.maxRegs,
        dispatch: vipDispatch,
        argPerm,
        uniqueHandlers: profile.uniqueHandlers,
        uniqueVm,
        cfKeyName,
        splitTableName,
        superopNoise: { aliases, decoyFused },
        vipMac: vipMacEmit,
        coilMacBlob: coilBlob,
        vipMacSponge: {
            profile: spongeProfile,
            // #2b: mid-run uses live pre-decrypt gate digest (not baked constant)
            cipherDigest: "_spCdGate",
            layoutId,
            blobLen: spongeBlobLen,
            envFpName: "_spEfp",
        },
        innerAtName: iatName,
        manifoldName: manName,
        namingScheme,
        handlerNestStyle: nestStyle,
        loopStyle,
        handlerOrderStyle,
        dispatchNestStyle,
        macFoldStyle,
        vipPerm: {
            nextName: vipNextName,
            nextLit: vipNextLit,
            entry: vipPermLayout.entry,
        },
        cfKeyValue: cfKey,
        chain,
        product,
        dataCf,
        drift: semDrift,
        chainJtLit,
        liveAt,
        resultChain,
        resultDestLit: destLit,
        handlerCff: profile.cff !== false && soa.O.length >= 16,
        onyx,
        kChain: { profile: asasa, iatExpected, iridium, velum, twelve, vault: c15 },
        kFn,
        dynOperands: true,
        cursorSplit: true,
        secureCall: true,
        superPayloads: fusion.payloads,
        addFamily: mainDialect.addFamily,
        stateLayout: mainDialect.state,
        invLit: emitVipInvLit(vipPermLayout),
        cursorMask: (profile.seed >>> 4) & 0xffff,
        cursorStride: 1 + ((profile.seed >>> 0) % 5),
        yieldStride: 4096 + ((profile.seed >>> 4) % 8192),
    });
    const feistelRkDecl = `local ${feistelRkName};` +
        `do local _b=${feistelRkBlind};${feistelRkName}={` +
        Array.from(feistelEmitKeys)
            .map((rk) => `bit32.bxor(${(rk ^ feistelRkBlind) >>> 0},_b,${manName},${hearthName})`)
            .join(",") +
        `};_b=nil;end;`;
    if (process.env.EP_LOG_TIDE === "1") console.error("[FEISTEL] decl0", (feistelEmitKeys[0]! ^ feistelRkBlind) >>> 0, "blind", feistelRkBlind >>> 0, "declSample", feistelRkDecl.slice(0, 120));
    const feistelDecrypt = emitFeistelSoaDecryptLua({ O: names.O, A: names.A, B: names.B, C: names.C }, feistelKey, feistelRkName);
    const opaqueSecret = createOpaqueSecret(rng, `#${names.K}`, kLen);
    opaqueSecret.seedMix = opaqueMix;
    const packMask = (profile.seed & 255) || 1;
    const litO = emitSoaLiteral(names.O, soa.O, soaLitStyle, soaPackStyle, packMask);
    const litA = emitSoaLiteral(names.A, soa.A, soaLitStyle, soaPackStyle, packMask);
    const litB = emitSoaLiteral(names.B, soa.B, soaLitStyle, soaPackStyle, packMask);
    const litC = emitSoaLiteral(names.C, soa.C, soaLitStyle, soaPackStyle, packMask);
    const driftSaltNames = {
        salt: "_dsS",
        saltA: "_dsA",
        saltB: "_dsB",
        saltC: "_dsC",
    };
    const streamDecryptInner = emitSoaStreamDecryptLua({ O: names.O, A: names.A, B: names.B, C: names.C }, stream, driftSaltNames);
    // Bound salt: must match encrypt saltMix =
    //   hydraFold(morphXor(hearth(man(envFp^iat)))) then raw^saltMix → velum/twelve/c15.
    // Prior emitSaltMixExpr omitted morph/hydra folds → Tide peel garbage → openK fail.
    const morphSaltXor = (morph.avalanche ^ morph.mix[10]! ^ morph.mix[11]!) >>> 0;
    const hydraMixLits = hydra.mix.map((x) => (x >>> 0)).join(",");
    const emitBoundSaltExpr = (raw: number): string => {
        const r = String(raw >>> 0);
        return (`(function() local _sm=bit32.bxor(${envFpName},${iatName});` +
            `_sm=bit32.bxor(_sm,${manName});` +
            `_sm=bit32.bxor(_sm,${hearthName});` +
            `_sm=bit32.bxor(_sm,${morphSaltXor});` +
            `do local _hm={${hydraMixLits}}; for _hi=1,#_hm do _sm=bit32.band(_sm*33+_hm[_hi],0xFFFFFFFF) end;` +
            `if _sm==0 then _sm=1 end end;` +
            `return ${c15n}(${twn}(${vlmn}(bit32.bxor(${r},_sm),${iatName}),${iatName}),${iatName}) end)()`);
    };
    const weaveSaltExpr = emitBoundSaltExpr(weaveSaltRaw);
    const weaveDecrypt = emitWeaveSoaDecryptLua({ O: names.O, A: names.A, B: names.B, C: names.C }, weave, weaveSaltExpr);
    const decrypt = emitVipDecryptLoop({ O: names.O, A: names.A, B: names.B, C: names.C }, rotSeed, rotStep, rotStep2);
    const hasProtos = !!(work.protos && work.protos.length > 0);
    const weaveEnc = { ...weave, salt: ciphers15Mix(twelveMix(velumMix(mixSaltWithEnvFp(weaveSaltRaw, saltMix), iatExpected, velum), iatExpected, twelve), iatExpected, c15) };
    const bindByte = iatExpected & 0xff;
    if (process.env.EP_LOG_TIDE === "1") console.error("[TIDE] salt", tideEnc.salt >>> 0, "lo", tideEnc.salt & 0xff, "bind", bindByte, "iat", iatExpected >>> 0);
    const kLit = serializeConstantsLattice(work.K, multiKey, tideEnc, bindByte, packMask);
    const protosLit = serializeVipProtos(work.protos, encode, decode, argPerm, rotSeed, rotStep, rotStep2, multiKey, stream, weaveEnc, opForward, cfKey, makeRng((profile.seed ^ 0xb21ce002) >>> 0), (profile.seed ^ 0xa11ce001) >>> 0, tideEnc, shard, frost, undefined, {
        chain,
        product,
        dataCf,
        jmpSems: vipBranchSems,
        liveAt,
        iatExpected,
        resultChain,
    }, { profile: onyx, bind: bindByte }, profile.seed >>> 0, { n: 1 }, packMask);
    const lattice = emitVipLatticeBootstrap(multiKey, names.K, names.protos, hasProtos, iatName, {
        sName: "_aS",
        invName: "_aI",
        peelName: mixIdent(multiKey.mix, 0xa615),
        skipRebuild: true,
        bindExpr: `((${iatName} or 0)%256)`,
    }, names.openK, makeRng((profile.seed ^ 0x56435031) >>> 0));
    const stage0Lua = emitAegisStage0Lua(multiKey.arx.k0, multiKey.arx.k1, iatName, "_aS", "_aI");
    const streamProtoDecryptInner = hasProtos
        ? emitSoaStreamProtoDecryptLua(names.protos, stream, driftSaltNames)
        : "";
    // Phase 30: Drift-open salts once, run main+proto SoA stream decrypt, scrub salts
    const streamDecrypt = emitDriftOpenThenStreamLua(driftSaltNames, driftSeal, streamDecryptInner + (streamProtoDecryptInner || ""));
    const streamProtoDecrypt = ""; // folded into streamDecrypt under Drift open
    const weaveProtoDecrypt = hasProtos
        ? emitWeaveSoaProtoDecryptLua(names.protos, weave, weaveSaltExpr)
        : "";
    // Phase 17: Eternal Shard decrypt on nested protos (after O-unmap, before Weave inv)
    const shardProtoDecrypt = hasProtos
        ? emitShardSoaProtoDecryptLua(names.protos, shard)
        : "";
    const frostUvDecrypt = hasProtos
        ? emitFrostUvProtoDecryptLua(names.protos, frost)
        : "";
    const protoDecrypt = hasProtos
        ? emitVipProtoDecrypt(names.protos, rotSeed, rotStep, rotStep2)
        : "";
    // Split handler fragments as native IIFEs — no load/loadstring (Roblox).
    // Encrypting Lua source then compiling at runtime is the packer tell.
    let fragRehydrate = "";
    if (splitFrags.length > 0 && splitTableName) {
        fragRehydrate =
            `do ` +
                splitFrags
                    .map((fr) => `${splitTableName}[${fr.id}]=(function()${fr.src}end)();`)
                    .join("") +
                `end`;
    }
    const nP = work.nParams ?? 0;
    const mR = work.maxRegs ?? 0;
    const isVA = work.isVararg ? "true" : "false";
    const _tblLib = emitResilientLibFetch(decimalEscLiteral("table"), rng);
    const prelude = [
        `local unpack=unpack or (${_tblLib}).unpack;` +
            `if type(unpack)~="function" then function unpack(...) return ... end end`,
        `local ${names.env}=(function()local e=${envBind};if type(e)=="table" then return e end;return {} end)()`,
        `local ${cfKeyName}=0`,
        splitTableName ? `local ${splitTableName}={}` : "",
    ].join("\n");
    const failAt = emitFailStmt(rng, { at: true });
    // Phase 22: opaqueAt one-shot gates live ONLY inside encrypted VIP body (envelope).
    // Never emit equivalent cleartext probes on outer surface / Hostile bootstrap.
    const atGates = [
        emitOpaqueGateSecret(rng, opaqueSecret, failAt),
        `if not(${opaqueTrueLoop(rng)}) then ${emitFailStmt(rng, { at: true })} end`,
        emitOpaqueGateArith(rng, emitFailStmt(rng, { at: true })),
    ].join("\n");
    const tideSaltExpr = emitBoundSaltExpr(tideSaltRaw);
    const tideKDecrypt = emitTideKDecryptLua(names.K, tide, 0x7100, tideSaltExpr);
    const tideKProtoDecrypt = hasProtos
        ? emitTideKProtoDecryptLua(names.protos, tide, 0x7100, tideSaltExpr)
        : "";
    // Phase 28: Eternal Pulse seals string-pool side table (anti-dump)
    const poolSalt = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
    const pulse = millToPulse(millKeyFromKsa(millStyle, ksaSeed, "pool"));
    const stringPool = emitPulseStringPoolLua(names.K, poolSalt, pulse, hasProtos ? names.protos : undefined);
    // Phase 30: Pulse stays primary; reinforce nested K wipe + rawget/next poison posture
    const antiDumpReinforce = emitPulseAntiDumpReinforceLua(names.K, hasProtos ? names.protos : undefined);
    const fpName = "_" + millName.slice(1) + "k";
    // Must match buildOpcodeRemap(fp, wireSalt^mixers.m1). Bare wireSalt
    // desynced the inverse so Weave saw wrong O and left A/B/C ciphertext.
    const remapSalt = (wireSalt ^ mixers.m1) >>> 0;
    // Seal-time fp(K) must drive unmap. Runtime emitKFingerprintLua sees
    // Tide/Pulse-shaped K (not plaintext), so live fp diverges and Weave
    // peels with the wrong O. Use baked fp for the inverse shuffle.
    const unmapMain = [
        emitKFingerprintLua(names.K, fpName),
        emitOpcodeUnmapLua(names.O, String(fp >>> 0), remapSalt),
        hasProtos ? emitOpcodeUnmapProtoLua(names.protos, String(fp >>> 0), remapSalt) : "",
    ]
        .filter(Boolean)
        .join("\n");
    // Phase 17: hostile decrypt traps (never called by live path)
    const decryptTraps = emitHostileDecryptTraps(rng, {
        O: names.O,
        A: names.A,
        B: names.B,
        C: names.C,
        K: names.K,
        protos: names.protos,
    });
    // Phase 19: anti-lifter CFG mirage (data-only; never entered on live VIP)
    const cfgMirage = emitCfgMirage(rng, {
        O: names.O,
        A: names.A,
        B: names.B,
        C: names.C,
    });
    // Order: envFP → innerAT sites → decls → Tide K → Lattice K → … → Coil CFK → opaqueAt → run
    // Phase 23: inner AT sites run after envelope open, before Weave/Tide open (salts bind contrib).
    // Traps declared after data locals so they close over K/SoA; never invoked.
    const envFpDecl = `local ${envFpName}=0\n` + emitEnvFingerprintLua(envFpName, envFp);
    const iatInit = `${emitInnerAtInit(iatPlan)};${iatName}=(${bakedAt >>> 0})%4294967296;` +
        emitCipherSealLua({ millFn: millName, c15n, millStyle, iatName, velumFn: vlmn, twelveFn: twn, mix: { velum, twelve, iridium, asasa, liveAt } });
    // Phase 28: shuffle independent SoA/K local decl order (poly dimension)
    const soaDecls = emitVipChunkDecls([litO, litA, litB, litC], [`local ${names.K}=${kLit}`, `local ${names.protos}=${protosLit}`], vipChunkStyle, rng);
    // Phase 29 anti-logger: scrub Lattice helpers + fingerprint after open stages
    // Phase 29/31 anti-logger/dump: scrub Lattice helpers + fingerprint + ash/spark temps
    // CHUNK #2b: pre-decrypt full AAD gate — live fold ∥ layout ∥ env ∥ blobLen vs sponge expect.
    // Live digest kept in _spCdGate for mid-run VIP-MAC sponge re-verify (fail-closed).
    const spongePreDecryptCheck = emitSpongePreDecryptVerifyLua({ O: names.O, A: names.A, B: names.B, C: names.C }, {
        layoutId,
        blobLen: spongeBlobLen,
        envFpName: "_spEfp",
        expectName: String(vipMac.expect >>> 0),
        digestOutVar: "_spCdGate",
    }, spongeProfile, "do return end");
    // Move C scrub: only Coil±Spark|Ash temps (Vein→Crest `_vn*`…`_ql*` leftovers removed)
    const postDecryptScrub = `do ${lattice.finName}=nil;${lattice.allName}=nil;${lattice.protoName}=nil;${fpName}=nil;` +
        `_asSd=nil;_asMul=nil;_asSa=nil;_spEx=nil;_eaKS=nil;_esKS=nil;${feistelRkName}=nil;end`;
    // All inner-AT sites MUST run before Tide/Weave salt use (iatName in saltExpr).
    const manifoldLua = emitManifoldRuntimeLua(manifold, manName);
    // Probe sites are baked into iat — no init method table for Radium to lift.
    const intenseLua = "";
    const rbxSites = [];
    const coilOpen = emitCoilOpenCfkLua(cfKeyName, coilBlob);
    const morphEmit = emitMorph15Lua(morph, rng, iatName);
    const hydraEmit = emitHydra15Lua(hydra, rng, iatName);
    const dialLit = emitDialectLit(mainDialect);
    const saltLit = emitSaltLit(mainDialect.salt);
    const apLit = emitArgPermLit(argPerm);
    const runCall = `${names.run}(${names.K},${names.O},${names.A},${names.B},${names.C},${names.protos},{},${nP},${mR},${isVA},${names.env},${vipNextLit},${vipPermLayout.entry},${chainJtLit},${destLit},${dialLit},${saltLit},${apLit})`;
    const runStmt = profile.reentrant
        ? `return coroutine.wrap(function(...) return ${runCall} end)(...)`
        : `return ${runCall}`;
    let bodyRaw = [
        emitBenignCover(),
        emitSemanticDecoy(profile.seed >>> 0),
        `local ${envBind}=${emitEnvBindExpr()};`,
        millFnLua,
        emitCiphers15Lua(c15, c15n, packMask),
        chaosLua,
        emitVelumLua(velum, vlmn),
        emitTwelveLua(twelve, twn),
        prelude,
        envFpDecl,
        `local _spCdGate=0`,
        iatInit,
        emitHearthContribLua(hearthName),
        manifoldLua, // P1: deep manifold recompute before salts / Feistel / sponge
        // Capture for VIP-MAC/sponge mid-run (must survive until after names.run)
        `local _spEfp=(${envFpName}+${manName}*131+${hearthName}*17)%16777213`,
        ...soaDecls,
        feistelRkDecl,
        decryptTraps.lua,
        cfgMirage.lua,
        sealAtLua(intenseLua, iatName, chaos),
        morphEmit.lua,
        hydraEmit.lua,
        // Snap iat to seal-time iatExpected after AT ladder. Morph/hydra/cipherSeal
        // emits must run (fail-closed) first; bind/Tide/Weave salts were sealed with
        // this exact uint32. Drift here yielded openK garbage and silent VIP no-ops.
        `${iatName}=${iatExpected >>> 0};`,
        `if ${iatName}==0 then ${iatName}=1 end`,
        stage0Lua,
        lattice.decls,
        runtime,
        tideKDecrypt,
        tideKProtoDecrypt,
        lattice.calls,
        spongePreDecryptCheck,
        // String pool before opcode unmap: kFingerprint at seal used plaintext K;
        // runtime fp must see the same strings/numbers (not Tide byte-tables).
        stringPool,
        antiDumpReinforce,
        feistelDecrypt,
        unmapMain,
        shardProtoDecrypt,
        weaveDecrypt,
        weaveProtoDecrypt,
        streamDecrypt,
        streamProtoDecrypt,
        decrypt,
        protoDecrypt,
        frostUvDecrypt,
        fragRehydrate,
        postDecryptScrub,
        coilOpen,
        atGates,
        runStmt,
    ]
        .filter((s) => s !== "")
        .join("\n");
    bodyRaw = emitSurfacePrelude() + bodyRaw;
    endSurfacePool();
    // Phase 24: VIP body uses custom bitop façade (opaque import); no bit32.bxor surface
    const vipBitops = createCustomBitops(rng, undefined, { vmFast: process.env.EP_NO_BITFAST !== "1" });
    const body = vipBitops.emitPreamble() + "\n" + vipBitops.rewrite(bodyRaw);
    let vipFlat = collapseLuaToOneLine(stripLuaComments(body));
    vipFlat = vipFlat.replace(/;{2,}/g, ";");
    console.error(`[chunk] millFn=${millFnLua.length} runtime=${runtime.length} intense=${intenseLua.length} ` +
        `rbx=${rbxSites.reduce((n, s) => n + (s?.length ?? 0), 0)} traps=${decryptTraps.lua.length} ` +
        `mirage=${cfgMirage.lua.length} lattice=${lattice.decls.length + lattice.calls.length} ` +
        `frag=${fragRehydrate.length} stage0=${stage0Lua.length} pool=${stringPool.length} ` +
        `weave=${weaveDecrypt.length} stream=${streamDecrypt.length} tideK=${tideKDecrypt.length} ` +
        `bodyRaw=${bodyRaw.length} vipPlain=${vipFlat.length}`);
    const wantEnvelope = profile.outerBlob !== false && process.env.EP_NO_BLOB !== "1";
    let core = vipFlat;
    if (wantEnvelope) {
        core = wrapHostileRuntimeEnvelope(vipFlat, rng, {
            maxNewlines: 1,
            chunkName: "e",
            decoyBlobs: true,
        });
        core = collapseLuaToOneLine(core);
    }
    const numRadixStyle = pickNumRadixStyle(profile.seed ^ 0x32a11ce);
    let out = core;
    if (process.env.EP_NO_WRAP !== "1") {
        out = wrapLuraphSurface(out, rng, {
            decoyCount: profile.decoyCount,
            numRadixStyle,
            millStyle,
            glassKey: millGlass,
        });
    }
    out = densifyLuaOneLine(collapseLuaToOneLine(stripLuaComments(out)));
    // Glyph rewrite MUST run before lock. Lock turns `string.char` into
    // `BIND[…].char(` which env loggers wrap as a method → invalid char / nil.
    if (process.env.EP_DUMP_VIP === "1") {
        console.error("[EP-V2] EP_DUMP_VIP=1 — shipping vipFlat before glyph/lock/hull/aether");
        return vipFlat;
    }
    if (/\bstring\.(char|byte|sub|gsub|rep)\b|\btable\.concat\b/.test(out)) {
        const fac = createCustomStrings(rng);
        const rewritten = fac.rewrite(out);
        if (rewritten.startsWith("return")) {
            out = densifyLuaOneLine(`return(function(...)` + fac.emitPreamble() + rewritten.replace(/^return\b/, "") + `end)(...)`);
        }
        else {
            out = densifyLuaOneLine(`return(function(...)` + fac.emitPreamble() + rewritten + `end)(...)`);
        }
    }
    out = lockHostileSurface(out);
    setEnvBindName(null);
    out = wrapChaosHull(out, rng, morph.hullSkin);
    if (process.env.EP_NO_AETHER === "1") {
        console.error("[EP-V2] EP_NO_AETHER=1 — skipping wrapAetherStack");
    } else {
        out = wrapAetherStack(out, rng);
    }
    const liveCount = [...semanticUsed].filter((o) => VIP_LIVE.has(o)).length;
    const strConsts = work.K.filter((v) => typeof v === "string").length;
    const rbxBytes = rbxSites.reduce((n, s) => n + (s?.length ?? 0), 0);
    console.error(`[EP-V2] Hostile VIP SoA v0.51: handlers_live≈${liveCount} stub_ops_in_chunk=${stubbedInChunk.length} ` +
        `instr=${soa.O.length} protos=${work.protos?.length ?? 0} decoys=${profile.decoyCount} ` +
        `vipPlain=${vipFlat.length} env=${core.length} ship=${out.length} ` +
        `runtime=${runtime.length} intense=${intenseLua.length} rbx=${rbxBytes} millFn=${millFnLua.length} frag=${fragRehydrate.length} traps=${decryptTraps.lua.length} mirage=${cfgMirage.lua.length} lattice=${(lattice.decls.length + lattice.calls.length)} ` +
        `soaStream=1 lattice4=1 mill=1 millStyle=${millStyle} millDom=10 millOnion=0 vipMac=1 envFp=1 miniVm=1 moveC=1 sponge=1 feistel=1 ksa=1 vipPerm=1 manifold=1 hearth=1 ` +
        `decryptTraps=${decryptTraps.trapCount} cfgMirage=${cfgMirage.regionCount} ` +
        `opRemap=1 wireSalt=1 cfKey=1 splitFrags=${splitFrags.length} fragTide=1 vipJunk=${vipJunk} ` +
        `execChain=1 productFSM=1 dataCf=1 semDrift=1 distSplit=1 hardMba=1 geomAt=1 extraAt=1 polyAt=1 dumpMill=0 rbxAt=1 helixK=1 braidK=1 riftK=1 spinK=1 liveAt=1 latticeAt=1 envlogAt=1 invokeWrap=1 resultChain=1 hookCloak=1 aegis=1 lazyK=1 stage0=1 strhook=1 typedK=1 kPerm=1 fragPack=1 vipCff=${profile.cff ? 1 : 0} ` +
        `onyx=1 vcp=1 intense=1 extract=1 antiDevirt=1 stringDumpAt=1 stdlibAt=1 arithBit=1 knot=1 mbaSbox=1 surfaceLock=1 bitStyle=${vipBitops.kernelStyle} ` +
        `k1=1 k2=1 k3=1 k4=1 k5=1 asasa=1 iridium=1 mq=1 tame=1 circ=1 velum=1 chebyshev=1 bind=1 twelve=1 redei=1 dickson=1 mobius=1 power=1 braid=1 tropic=1 nexus=1 quat=1 conj=1 lucas=1 jacobi=1 sl2=1 c15=1 magma=1 sm4=1 present=1 gift=1 prince=1 skinny=1 threefish=1 rc6=1 serpent=1 cast=1 blowfish=1 kuznyechik=1 camellia=1 clefia=1 ascon=1 c15bytes=${ciphers15EncodedBytes(c15)} vesper=1 customAes=1 aes=1 mds=1 mask=1 extEnc=1 spaceHard=1 polyFold=1 latticeWarp=1 histChain=1 permField=1 chaos=1 ` +
        `morph15=1 hydra15=1 glyph=1 hullSafe=1 envSafe=1 cff3=1 cff4=1 cff5=1 qPred=1 ieeePred=1 cubicPred=1 phantom=1 keyMorph=1 identPack=1 cAv=1 sAv=1 antiLift=1 antiAnalyze=1 antiDevirt12=1 buriedShield=1 wynAt=1 ib1At=1 shield=1 fusedAt=${fusion.fused} cipherSeal=3 arxU32=1 millKy=xor depthMix=2 millRnd=7 feistelRnd=13 spongeRnd=13 onyxRnd=7 dualBankTree=1 k2If=1 envBind=1 internDeny=1 hearthProbe=0 nameTbl=0 nameMang=1 ` +
        `v049=1 v050=1 v051=1 aetherNum=1 yieldBoot=1 rbxEnv=1 arch=1 secure=1 cursor=1 cover=1 decoySem=1 reentrant=${profile.reentrant ? 1 : 0} dialect=1 salt=1 addFam=${mainDialect.addFamily} sup=${fusion.payloads.length} ` +
        `superopAlias=${aliases.length} decoyFused=${decoyFused.length} strPool=1 ` +
        `strK=${strConsts} uniqueHot=${profile.uniqueHandlers ? 1 : 0} ` +
        `opaqueAt=vip-enc-only innerAT=1 antiLog=1 antiDump=1 customBitops=1 customStrings=1 opaqueStrHot=1 tideLenBind=1 dualMorph=1 nameScheme=${namingScheme} nestStyle=${nestStyle} loopStyle=${loopStyle} argTokens=1 numRadix=${numRadixStyle} soaLit=${soaLitStyle} soaPack=${soaPackStyle} chunkStyle=${vipChunkStyle} hOrder=${handlerOrderStyle} dNest=${dispatchNestStyle} mFold=${macFoldStyle} sMix=${saltMixStyle} iatOrd=${iatOrderStyle} dispatch=${vipDispatch} envelope=${wantEnvelope ? 1 : 0} aether=3 a85=1 stackVm=1 compiled=1 lzss=1 luauOnly=1 oneline=1 arx=4 morph=1 outerLock=1 antiFmt=1 noType=1 sealed=1 splitBlob=1 robloxEnv=1 wipe=1 bitFast=1 opCamo=1 immBias=1 opSeal=1 yield=1 strOnce=1 inlineStk=1 byteSafe=1 polyFake=1`);
    return out;
}
/**
 * Generate protected Luau from register bytecode using a resolved V2 profile.
 * Register / ESB / VIP-SoA path only — never stack VM.
 */
export function generateRegVMV2(chunk, profile) {
    const snap = snapshotEnv();
    try {
        applyProfileEnv(profile);
        const level = mapLevel(profile);
        const disableFeatures = mapDisableFeatures(profile);
        const stringCrypto = mapStringCrypto(profile);
        console.error(`[EP-V2] tier=${profile.tier} family=${pickVmFamily(profile.tier)} level=${level} fusion=${profile.fusion} ` +
            `cff=${profile.cff} esb=${profile.esb} vipSoa=${profile.vipSoa} ` +
            `decoyCount=${profile.decoyCount} uniqueHandlers=${profile.uniqueHandlers} ` +
            `cipher=${profile.stringCipher} outerBlob=${profile.outerBlob}`);
        let out;
        if (profile.tier === "hostile" &&
            profile.vipSoa &&
            process.env.EP_VIP_SOA !== "0") {
            out = generateHostileVipSoa(chunk, profile);
            return out;
        }
        out = generateRegVM(chunk, {
            level,
            polymorphicSeed: profile.seed,
            executorGlobals: true,
            debugTrace: false,
            disableFeatures,
            decoyCount: profile.decoyCount,
            uniqueHandlers: profile.uniqueHandlers,
            stringCrypto,
        });
        const wrapRng = makeRng((profile.seed ^ 0x494e564b) >>> 0);
        const envlogOuter = createEnvlogAtPlan(wrapRng);
        const rbxOuter = createRbxAtPlan(wrapRng);
        return wrapInvokeSurface(out, wrapRng, envlogOuter, rbxOuter);
    }
    finally {
        restoreEnv(snap);
    }
}
/** Exported for tests / notes */
export const _vipMeta = {
    VIP_LIVE,
    RK_OPS,
    RK_OFFSET,
};
