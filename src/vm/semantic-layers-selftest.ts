/**
 * Build-time self-test for Hostile semantic-reconstruction layers.
 * Run via `node dist/vm/semantic-layers-selftest.js` after tsc.
 */
import { createChainProfile, chainRoundtrip, chainMix, encryptRow, decryptRow } from "./execution-chain.js";
import { createProductProfile, applyProductXorToOpcode, productXor } from "./product-automaton.js";
import { createDataCfProfile, applyDataDrivenCf, dataCfMask } from "./data-driven-cf.js";
import { createGeomAtPlan } from "./eternal-geom-at.js";
import { createExtraAtPlan } from "./eternal-extra-at.js";
import { createPolyAtPlan, emitPolyAtSites, foldPolyLattice, latticeMix, POLY_PICK, AT_WRAP_COUNT } from "./eternal-poly-at.js";
import { applyLiveAtBind, createLiveAtProfile, liveAtMask } from "./eternal-live-at.js";
import { createEnvlogAtPlan, emitEnvlogAtSites, emitEnvlogOuterLua, foldEnvlogLattice, ENVLOG_OUTER_EXPECT } from "./eternal-envlog-at.js";
import { wrapInvokeSurface, looksLikeInvokeWrap } from "./invoke-wrapper.js";
import { emitCffMachine, rngFromSeed } from "./cff-state-machine.js";
import { createRbxAtPlan, emitRbxAtSites, emitRbxOuterLua, foldRbxLattice, RBX_OUTER_EXPECT } from "./eternal-rbx-at.js";
import { createMultiLayerKey, createMixers, createLattice2Key, helixEncBytes, helixDecBytes, braidEncBytes, braidDecBytes, riftEncBytes, riftDecBytes, spinEncBytes, spinDecBytes, uniqueByteSalt, sealStringBytes, millEncBytes, millDecBytes, millPermIndex, emitMultiLayerDecoderLua, emitMixLit, STOCK_MIX, multiEncrypt, multiDecrypt, lattice2Encrypt, lattice2Decrypt, nexusEncBytes, nexusDecBytes } from "./eternal-cipher.js";
import { aegisDecBytes, createAegisKeyFromWords } from "./eternal-aegis.js";
import { encodeTypedConst, decodeTypedConst, packByteFragments, flattenFragments, emitFlattenInPlaceLua } from "./typed-const.js";
import { permuteConstants } from "./k-perm.js";
import { createRegChunk, regEmit } from "./bytecode.js";
import { createCustomBitops, densifyLuaOneLine } from "./custom-bitops.js";
import { luaHasBit32Token } from "./arith-bitops.js";
import { emitHardMbaAdd, randomMbaK, pickMbaFamily } from "./hard-mba.js";
import { createMillKey, millRoundtripU32, millRoundtripBytes, pickMillStyle, emitMillFnLua } from "./eternal-mill.js";
import { applyHostileSemanticStack } from "./hostile-semantic-stack.js";
import { applyResultChain, createResultChainProfile, resultMix, emitDestLit } from "./eternal-result-chain.js";
import { applyOnyxMask, createOnyxProfile, onyxQ, peelOnyxByte, pickVmFamily } from "./vm-family.js";
import { emitVcpOpenKLua } from "./vcp-const-vm.js";
import { emitIntenseVmStructure } from "./intense-vm.js";
import { emitExtract, emitTransformCfExtract } from "./transform-extract.js";
import { createAntiDevirtPlan, emitAntiDevirtSites, expectedAntiDevirtContrib } from "./anti-devirt.js";
import { createKnotKey, decodeKnotWire, knotEncRound, knotDecRound } from "./eternal-knot.js";
import { createChaosProfile, chaosRoundtripOk, chaosEncryptString, chaosDecryptString } from "./chaos-field.js";
import { aesPeelSealed } from "./aes-ctr.js";

function rngFrom(seed: number): () => number {
    let x = seed >>> 0;
    return () => {
        x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
        return x / 0x100000000;
    };
}
function fail(msg: string): never {
    throw new Error("[semantic-layers] " + msg);
}
export function runSemanticLayerSelftest() {
    const log: string[] = [];
    const rng = rngFrom(0xe7e2a101);
    // 1. execution-chain roundtrip
    {
        const n = 24;
        const soa = {
            O: Array.from({ length: n }, () => (rng() * 40) | 0),
            A: Array.from({ length: n }, () => (rng() * 16) | 0),
            B: Array.from({ length: n }, () => (rng() * 16) | 0),
            C: Array.from({ length: n }, () => (rng() * 8) | 0),
        };
        const next = new Array(n + 1).fill(0);
        for (let i = 1; i < n; i++)
            next[i] = i + 1;
        const entry = 1;
        const jt = [1, 7, 13, 19];
        soa.O[6] = 20; // pretend JMP at physical 7
        const p = createChainProfile(rng, jt, entry);
        if (!chainRoundtrip({ O: soa.O.slice(), A: soa.A.slice(), B: soa.B.slice(), C: soa.C.slice() }, p, next, entry)) {
            fail("execution-chain roundtrip");
        }
        const key = chainMix(p, 3, p.saltO, p.saltA, p.saltB, p.saltC);
        const enc = encryptRow(5, 9, -4, 11, key);
        const dec = decryptRow(enc.o, enc.a, enc.b, enc.c, key);
        if ((dec.o & 0xff) !== 5 || (dec.a | 0) !== 9 || (dec.b | 0) !== -4 || (dec.c | 0) !== 11) {
            fail("encrypt/decrypt row");
        }
        log.push("chain: ok");
    }
    // 2. product xor involution
    {
        const p = createProductProfile(rng);
        const O = [3, 7, 15, 22, 8];
        const A = [1, 2, 3, 4, 5];
        const B = [9, 8, 7, 6, 5];
        const snap = O.slice();
        applyProductXorToOpcode(O, A, B, p);
        for (let i = 0; i < O.length; i++) {
            if (O[i] === snap[i])
                fail("product xor was identity");
        }
        applyProductXorToOpcode(O, A, B, p);
        for (let i = 0; i < O.length; i++) {
            if (O[i] !== snap[i])
                fail("product xor not involution");
        }
        const x = productXor(p, 1, 1, 9);
        if (x === 0 || x > 255)
            fail("product xor range");
        log.push("product: ok");
    }
    // 3. data-cf involution (semantic B in column 2, identity perm)
    {
        const p = createDataCfProfile(0xabcdefff, rng);
        const soa = {
            O: [1, 20, 3], // 20 treated as JMP
            A: [4, 5, 6],
            B: [10, 30, 12],
            C: [0, 0, 0],
        };
        const jmp = new Set([20]);
        const snapB = soa.B.slice();
        applyDataDrivenCf(soa, (w) => w, jmp, p);
        if (soa.B[1] === snapB[1])
            fail("data-cf was identity on JMP");
        if (soa.B[0] !== snapB[0])
            fail("data-cf touched non-JMP");
        applyDataDrivenCf(soa, (w) => w, jmp, p);
        if (soa.B[1] !== snapB[1])
            fail("data-cf not involution");
        const m = dataCfMask(p, 2, 5);
        if (m > 0xffff)
            fail("data-cf mask width");
        log.push("data-cf: ok");
    }
    // 4. geom + extra residue nonzero + poly lattice + live-at involution
    {
        for (let i = 0; i < 32; i++) {
            const g = createGeomAtPlan(rng);
            if (g.residue === 0)
                fail("geom residue 0");
            if (g.law < 0 || g.law > 7)
                fail("geom law");
            const e = createExtraAtPlan(rng);
            if (e.residue === 0)
                fail("extra residue 0");
            if (!e.kiteMul || !e.lintelN)
                fail("extra kite/lintel");
            if (!e.spireN || !e.vaultN)
                fail("extra spire/vault");
            const p = createPolyAtPlan(rng);
            if (p.residue === 0)
                fail("poly residue 0");
            if (p.order.length !== POLY_PICK)
                fail("poly order");
            const sites = emitPolyAtSites(p, "_IAT");
            if (sites.length !== POLY_PICK)
                fail("poly sites");
            if (!sites.some((s) => s.includes("_IAT")))
                fail("poly emit");
            if (!sites.some((s) => s.includes("lrotate")))
                fail("poly lattice emit");
            const folded = foldPolyLattice(0x11111111, p);
            if (folded === 0)
                fail("poly fold 0");
            if (folded === 0x11111111)
                fail("poly fold identity");
            const mix = latticeMix(7, 9, 13, 5);
            if (mix === 0 || mix === 7)
                fail("lattice mix");
        }
        log.push("geom/extra: ok");
        log.push("poly-at: ok");
    }
    // 4b. env-logger AT + Invoke wrapper
    {
        for (let i = 0; i < 16; i++) {
            const p = createEnvlogAtPlan(rng);
            if (p.residue === 0)
                fail("envlog residue 0");
            if (p.order.length !== 10)
                fail("envlog order");
            const sites = emitEnvlogAtSites(p, "_IAT");
            if (sites.length !== 10)
                fail("envlog sites");
            const blob = sites.join("\n");
            if (!blob.includes("getmetatable"))
                fail("envlog mt probe");
            if (!blob.includes("_IAT"))
                fail("envlog acc");
            const folded = foldEnvlogLattice(0x22222222, p);
            if (folded === 0 || folded === 0x22222222)
                fail("envlog fold");
            const outer = emitEnvlogOuterLua(p, "_el");
            if (outer.includes("bit32."))
                fail("envlog outer leaked bit32");
            if (outer.includes("string.char"))
                fail("envlog outer leaked string.char");
            if (outer.includes("while true"))
                fail("envlog freeze loop");
            if (outer.includes("195948557") || outer.includes("0BADF00D") || outer.includes("0badf00d"))
                fail("envlog poison literal");
            if (!outer.includes("_el=0") && !outer.includes("_el= 0"))
                fail("envlog acc init");
            if (/\bgetmetatable\b/.test(outer))
                fail("envlog outer spelled getmetatable");
            if (/\bdebug\b/.test(outer))
                fail("envlog outer spelled debug");
            if (/\bsethook\b/.test(outer))
                fail("envlog outer spelled sethook");
            if (outer.length < 80)
                fail("envlog outer empty");
            const wrapped = wrapInvokeSurface("return print(1)", rng, p);
            if (!looksLikeInvokeWrap(wrapped))
                fail("invoke wrap shape");
            if (/\bsetmetatable\b/.test(wrapped))
                fail("invoke spelled setmetatable");
            if (/\bgetmetatable\b/.test(wrapped))
                fail("invoke spelled getmetatable");
            if (/\bdebug\b/.test(wrapped))
                fail("invoke spelled debug");
            if (/\btype\b/.test(wrapped))
                fail("invoke spelled type");
            if (wrapped.includes("\\101\\114\\114\\111\\114") || wrapped.includes("\\100\\101\\98\\117\\103"))
                fail("invoke decimal-esc leftover");
            if (/\berror\b/.test(wrapped))
                fail("invoke spelled error");
            if (/\bselect\b/.test(wrapped))
                fail("invoke spelled select");
            if (/\b__index\b/.test(wrapped))
                fail("invoke spelled __index");
            if (!wrapped.startsWith("return"))
                fail("invoke wrap prefix");
            if (ENVLOG_OUTER_EXPECT !== 10)
                fail("outer expect");
            if (/_el~=10/.test(wrapped))
                fail("naked envlog expect");
        }
        log.push("envlog-at: ok");
        log.push("invoke-wrap: ok");
    }
    {
        for (let i = 0; i < 8; i++) {
            const p = createRbxAtPlan(rng);
            if (p.order.length !== 16)
                fail("rbx order");
            const sites = emitRbxAtSites(p, "_IAT");
            if (sites.length !== 16)
                fail("rbx sites");
            if (!sites.join("").includes("_IAT"))
                fail("rbx acc");
            const folded = foldRbxLattice(0x11111111, p);
            if (folded === 0 || folded === 0x11111111)
                fail("rbx fold");
            const outer = emitRbxOuterLua(p, "_rb");
            if (outer.includes("bit32."))
                fail("rbx outer leaked bit32");
            if (outer.includes("string.char"))
                fail("rbx outer leaked string.char");
            if (outer.includes("while true"))
                fail("rbx freeze loop");
            if (outer.includes("195948557") || outer.includes("0BADF00D") || outer.includes("0badf00d"))
                fail("rbx poison literal");
            if (!outer.includes("_rb=0") && !outer.includes("_rb= 0"))
                fail("rbx acc init");
            if (/\bGetService\b/.test(outer))
                fail("rbx outer spelled GetService");
            if (/\bgetmetatable\b/.test(outer))
                fail("rbx outer spelled getmetatable");
            if (/\bdebug\b/.test(outer))
                fail("rbx outer spelled debug");
            if (/\bmustC\b/.test(outer) || /\bmustC\b/.test(sites.join("")))
                fail("rbx spelled mustC");
            if (/\bpcall\b/.test(outer))
                fail("rbx outer spelled pcall");
            if (RBX_OUTER_EXPECT !== 16)
                fail("rbx expect");
            const wrapped = wrapInvokeSurface("return print(1)", rng, createEnvlogAtPlan(rng), p);
            if (!looksLikeInvokeWrap(wrapped))
                fail("rbx invoke");
            if (/_rb~=16/.test(wrapped))
                fail("naked rbx expect");
            if (/_el~=10/.test(wrapped))
                fail("naked envlog expect with rbx");
            if (!wrapped.includes("error()") && !wrapped.includes("\\101\\114\\114\\111\\114") && !wrapped.includes("_epn("))
                fail("rbx invoke missing fail");
        }
        log.push("rbx-at: ok");
    }
    {
        const blocks = ["n=n+1", "n=n+10", "n=n+100"];
        const lua = emitCffMachine(rngFromSeed(0x62cff001), blocks, { bit32Free: true, dead: 2, style: 0 });
        if (lua.includes("while true"))
            fail("cff freeze");
        if (!lua.includes("while "))
            fail("cff missing dispatcher");
        const lua2 = emitCffMachine(rngFromSeed(0x62cff002), blocks, { bit32Free: true, dead: 2, style: 0 });
        if (lua === lua2)
            fail("cff not polymorphic");
        const lua3 = emitCffMachine(rngFromSeed(0x62cff003), blocks, { bit32Free: true, dead: 3, style: 2, nops: 2 });
        if (lua3.includes("while true"))
            fail("cff style2 freeze");
        if (!lua3.includes("while "))
            fail("cff style2 missing dispatcher");
        if (lua3 === lua)
            fail("cff style2 not unique");
        if (AT_WRAP_COUNT < 16)
            fail("at wrap count");
        log.push("cff-sm: ok");
    }
    {
        const key = createMultiLayerKey(rng);
        const mix = key.mix;
        if (!mix)
            fail("mixers missing");
        if (mix.m0 === 0x9e3779b9 || mix.m1 === 0x85ebca6b)
            fail("stock mixer leaked into key");
        const samples = ["", "a", "hi", "eternal-protection", "x".repeat(33)];
        const seenPerm = new Set();
        for (let idx = 0; idx < samples.length; idx++) {
            const raw = [...Buffer.from(samples[idx], "utf8")];
            const br = braidEncBytes(raw, idx, key.arx.k0, mix);
            const backB = braidDecBytes(br, idx, key.arx.k0, mix);
            if (backB.length !== raw.length)
                fail("braid len");
            for (let i = 0; i < raw.length; i++)
                if (backB[i] !== raw[i])
                    fail("braid roundtrip");
            const rf = riftEncBytes(br, idx, key.arx.k0, mix);
            const backR = riftDecBytes(rf, idx, key.arx.k0, mix);
            if (backR.length !== br.length)
                fail("rift len");
            for (let i = 0; i < br.length; i++)
                if (backR[i] !== br[i])
                    fail("rift roundtrip");
            const sp = spinEncBytes(rf, idx, key.arx.k0, mix);
            const backS = spinDecBytes(sp, idx, key.arx.k0, mix);
            if (backS.length !== rf.length)
                fail("spin len");
            for (let i = 0; i < rf.length; i++)
                if (backS[i] !== rf[i])
                    fail("spin roundtrip");
            const nx = nexusEncBytes(sp, idx, key.arx.k0, mix);
            const backN = nexusDecBytes(nx, idx, key.arx.k0, mix);
            if (backN.length !== sp.length)
                fail("nexus len");
            for (let i = 0; i < sp.length; i++)
                if (backN[i] !== sp[i])
                    fail("nexus roundtrip");
            const h = helixEncBytes(nx, idx, key.arx.k0, mix);
            const backH = helixDecBytes(h, idx, key.arx.k0, mix);
            if (backH.length !== nx.length)
                fail("helix len");
            for (let i = 0; i < nx.length; i++)
                if (backH[i] !== nx[i])
                    fail("helix roundtrip");
            const sealed = sealStringBytes(raw, key.arx.k0, idx, (b, s) => multiEncrypt(b, key, s), key.arx.k1, mix, 0);
            const salt = uniqueByteSalt(key.arx.k0, idx, raw.length, key.arx.k1, mix, 0);
            const aegis = createAegisKeyFromWords(key.arx.k0, key.arx.k1, 0);
            const afterAes = aesPeelSealed(sealed, key.arx.k0, key.arx.k1);
            const afterAegis = aegisDecBytes(afterAes, aegis, idx);
            const opened = millDecBytes(nexusDecBytes(helixDecBytes(multiDecrypt(afterAegis, key, salt), idx, key.arx.k0, mix), idx, key.arx.k0, mix), idx, key.arx.k0, mix);
            for (let i = 0; i < raw.length; i++)
                if (opened[i] !== raw[i])
                    fail("mill+nexus+helix+lattice+aegis seal");
            const milled = millEncBytes(raw, idx, key.arx.k0, mix);
            const backM = millDecBytes(milled, idx, key.arx.k0, mix);
            for (let i = 0; i < raw.length; i++)
                if (backM[i] !== raw[i])
                    fail("mill perm roundtrip");
            seenPerm.add(millPermIndex(idx, key.arx.k0, mix));
            if (idx > 0 && raw.length > 0) {
                const other = uniqueByteSalt(key.arx.k0, idx + 3, raw.length, key.arx.k1, mix, 0);
                if (other === salt && raw.length > 4)
                    fail("unique salt collision");
                const bound = uniqueByteSalt(key.arx.k0, idx, raw.length, key.arx.k1, mix, 0x5a);
                if (bound === salt)
                    fail("iat bind ignored");
            }
        }
        if (seenPerm.size < 2 && samples.length >= 5)
            fail("mill perm stuck");
        const dec = emitMultiLayerDecoderLua(key, "_D");
        if (/9E3779B9|85EBCA6B|C2B2AE3D|27D4EB2F/i.test(dec))
            fail("stock mixer in decoder");
        if (!dec.includes("_D_z"))
            fail("decoy decoder missing");
        if (!dec.includes("_D_h"))
            fail("helix mill fn missing");
        if (!dec.includes("_D_kI"))
            fail("knot inv missing");
        if (dec.includes(key.knot.sbox.join(",")))
            fail("plaintext sbox dumped");
        const mixA = createMixers(rngFrom(0x11111111));
        const mixB = createMixers(rngFrom(0x22222222));
        if (mixA.m0 === mixB.m0 && mixA.m1 === mixB.m1)
            fail("mixers not per-build");
        const lit = emitMixLit(STOCK_MIX.m0);
        if (/9E3779B9/i.test(lit))
            fail("emitMixLit leaked stock");
        log.push("helix-k: ok");
        log.push("braid-k: ok");
        log.push("rift-k: ok");
        log.push("spin-k: ok");
        log.push("mixers: ok");
        log.push("mill-perm: ok");
    }
    {
        const glued = densifyLuaOneLine('return (1 .. "-" .. 2)');
        if (/(^|[^0-9A-Fa-f])[0-9A-Fa-f]\.\./.test(glued) || /[0-9]\.\./.test(glued)) {
            fail("densify glued 1..");
        }
        if (!glued.includes("1 .."))
            fail("densify dropped concat space");
        const hex = densifyLuaOneLine("return 0xFF .. x");
        if (/0xFF\.\./.test(hex))
            fail("densify glued 0xFF..");
        const paren = densifyLuaOneLine("if (1 .. '-' .. 2)~='1-2' then end");
        if (/[0-9]\.\./.test(paren))
            fail("densify glued paren 1..");
        const kw = densifyLuaOneLine("do local x=0xFFFFFFFFend return x end");
        if (/0xF+end/.test(kw))
            fail("densify hex swallowed end");
        if (!/0xF+\s+end/.test(kw))
            fail("densify did not split 0xFFend");
        const ifglue = densifyLuaOneLine("if x==0xABif y then end");
        if (/0xAB[iI]f/.test(ifglue) && !/0xAB\s+if/.test(ifglue))
            fail("densify hex swallowed if");
        const oct = densifyLuaOneLine("return 08+09");
        if (/\b0[89]\b/.test(oct))
            fail("densify left lua51 octal");
        const decend = densifyLuaOneLine("return 123end");
        if (/123end/.test(decend))
            fail("densify left 123end");
        if (!/123\s+end/.test(decend))
            fail("densify did not split 123end");
        log.push("densify-concat: ok");
        log.push("densify-luau-num: ok");
    }
    {
        const p = createLiveAtProfile(rng);
        if (p.identVal < 1 || p.identVal > 8)
            fail("live-at identVal");
        const O = [3, 7, 15, 22, 8, 1, 9, 4];
        const snap = O.slice();
        applyLiveAtBind(O, 0xabcdef01, p);
        if (O.every((v, i) => v === snap[i]))
            fail("live-at was identity");
        applyLiveAtBind(O, 0xabcdef01, p);
        for (let i = 0; i < O.length; i++) {
            if (O[i] !== snap[i])
                fail("live-at not involution");
        }
        const m = liveAtMask(p, 3, 0xabcdef01);
        if (m > 255)
            fail("live-at mask width");
        const O2 = [9, 8, 7];
        applyLiveAtBind(O2, 1, p);
        applyLiveAtBind(O2, 2, p);
        if (O2[0] === 9 && O2[1] === 8 && O2[2] === 7)
            fail("live-at ignored iat");
        log.push("live-at: ok");
    }
    // 5. hard MBA families 0/1/3 are identity on integers (emit is Lua — check k constants)
    {
        const k = randomMbaK(rng);
        const fam = pickMbaFamily(0x1111);
        const lua = emitHardMbaAdd("d", "x", "y", fam, k);
        if (!lua.includes("d="))
            fail("mba emit");
        if (lua.includes("bit32"))
            fail("mba spelled bit32");
        if (!lua.includes("%16"))
            fail("mba missing sbox index");
        log.push("mba: ok");
    }
    // 6. full stack: data-cf + product + chain then invert chain (chain only)
    {
        const n = 8;
        const soa = {
            O: [1, 2, 20, 4, 5, 6, 7, 8],
            A: [0, 1, 2, 3, 4, 5, 6, 7],
            B: [0, 0, 6, 0, 0, 0, 0, 0], // JMP at vip=3 → target 6
            C: [0, 0, 0, 0, 0, 0, 0, 0],
        };
        const next = [0, 2, 3, 4, 5, 6, 7, 8, 0];
        const chain = createChainProfile(rng, [1, 6], 1);
        const product = createProductProfile(rng);
        const dataCf = createDataCfProfile(99, rng);
        applyHostileSemanticStack(soa, {
            decode: (w) => w,
            jmpSems: new Set([20]),
            cfKey: 0,
            chain,
            product,
            dataCf,
            next,
            entry: 1,
        });
        if (soa.O.every((v, i) => v === [1, 2, 20, 4, 5, 6, 7, 8][i])) {
            fail("stack left SoA plaintext");
        }
        log.push("stack: ok");
    }
    // 7. result-chain: LOADK integer xors successor; involution on a non-producer succ
    {
        const p = createResultChainProfile(rng);
        const soa = {
            O: [1 /* RegOp.LOADK */, 29 /* RegOp.RETURN */],
            A: [0, 0],
            B: [0, 0],
            C: [0, 0],
        };
        const next = [0, 2, 0];
        const snap = soa.O.slice();
        const dest = applyResultChain(soa, {
            decode: (w) => w,
            K: [7],
            next,
            jumpTargets: [1],
            profile: p,
            entry: 1,
        });
        if (soa.O[0] !== snap[0])
            fail("result-chain touched producer opcode");
        if (soa.O[1] === snap[1])
            fail("result-chain missed LOADK successor");
        if (((snap[1] ^ resultMix(p, 7)) & 0xff) !== (soa.O[1] & 0xff)) {
            fail("result-chain LOADK mix");
        }
        if (!dest.has(1) || dest.get(1) !== 0)
            fail("result-chain dest LOADK");
        const lit = emitDestLit(dest);
        if (!lit.includes("[1]=0"))
            fail("result-chain dest lit");
        applyResultChain(soa, {
            decode: (w) => w,
            K: [7],
            next,
            jumpTargets: [1],
            profile: p,
            entry: 1,
        });
        for (let i = 0; i < snap.length; i++) {
            if (soa.O[i] !== snap[i])
                fail("result-chain not involution");
        }
        const addSoa = {
            O: [10 /* RegOp.ADD */, 29 /* RegOp.RETURN */],
            A: [1, 0],
            B: [256, 0],
            C: [256, 0],
        };
        const addDest = applyResultChain(addSoa, {
            decode: (w) => w,
            K: [7],
            next: [0, 2, 0],
            jumpTargets: [1],
            profile: p,
            entry: 1,
        });
        if (!addDest.has(1) || addDest.get(1) !== 1)
            fail("result-chain dest ADD");
        if (addSoa.O[1] === 29 /* RegOp.RETURN */)
            fail("result-chain missed ADD successor");
        log.push("result-chain: ok");
    }
    // 8. live-at after data-cf: JMP still recognized (Phase 53 order bug)
    {
        const soa = {
            O: [1, 2, 20, 4, 5, 6, 7, 8],
            A: [0, 1, 2, 3, 4, 5, 6, 7],
            B: [0, 0, 6, 0, 0, 0, 0, 0],
            C: [0, 0, 0, 0, 0, 0, 0, 0],
        };
        const bSnap = soa.B[2];
        const liveAt = createLiveAtProfile(rng);
        const resultChain = createResultChainProfile(rng);
        applyHostileSemanticStack(soa, {
            decode: (w) => w,
            jmpSems: new Set([20]),
            cfKey: 0,
            chain: createChainProfile(rng, [1, 6], 1),
            product: createProductProfile(rng),
            dataCf: createDataCfProfile(99, rng),
            next: [0, 2, 3, 4, 5, 6, 7, 8, 0],
            entry: 1,
            liveAt,
            iatExpected: 0x11111111,
            resultChain,
            K: [],
        });
        // Chain encrypts B, so it must differ — and data-cf must have run on the
        // JMP row. If live-at ran first, JMP wouldn't be collected as target 6
        // and data-cf wouldn't xor B[2] before chain. We only assert ciphertext.
        if (soa.B[2] === bSnap && soa.O[2] === 20)
            fail("stack+live-at left JMP plaintext");
        log.push("live-at-after-cf: ok");
    }
    {
        const samples = [
            "",
            "hi",
            0,
            42,
            -7,
            true,
            false,
            1.5,
            Infinity,
            -Infinity,
        ];
        for (const v of samples) {
            const enc = encodeTypedConst(v);
            if (!enc || enc.length < 1)
                fail("typed encode empty");
            const back = decodeTypedConst(enc);
            if (typeof v === "number" && Number.isNaN(v)) {
                if (typeof back !== "number" || !Number.isNaN(back))
                    fail("typed nan");
            }
            else if (Object.is(v, -0)) {
                if (!Object.is(back, -0))
                    fail("typed -0");
            }
            else if (back !== v)
                fail("typed roundtrip " + String(v));
        }
        const packed = packByteFragments([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12], 3, 0x51);
        if (packed.length < 2)
            fail("frag pack too short");
        const flat = flattenFragments(packed);
        if (flat.join(",") !== "1,2,3,4,5,6,7,8,9,10,11,12")
            fail("frag flatten");
        const lua = emitFlattenInPlaceLua("_v");
        if (!lua.includes("type(_v[1])==\"table\""))
            fail("flatten lua");
        log.push("typed-k: ok");
        log.push("frag-pack: ok");
    }
    {
        const chunk = createRegChunk();
        chunk.K.push("a", "b", "c", 1, true);
        regEmit(chunk, 1 /* RegOp.LOADK */, 0, 0, 0);
        regEmit(chunk, 1 /* RegOp.LOADK */, 1, 1, 0);
        regEmit(chunk, 1 /* RegOp.LOADK */, 2, 2, 0);
        regEmit(chunk, 10 /* RegOp.ADD */, 3, 256 + 3, 256 + 4);
        const before = chunk.K.slice();
        const b0 = chunk.code[2];
        permuteConstants(chunk, 0x66e2a101);
        const moved = chunk.K.some((v, i) => v !== before[i]);
        if (!moved)
            fail("k-perm identity");
        const mapped = before.map((v) => chunk.K.indexOf(v));
        if (mapped[b0] !== chunk.code[2])
            fail("k-perm LOADK rewrite");
        log.push("k-perm: ok");
    }
    {
        if (pickVmFamily("lite") !== "opal")
            fail("opal lite");
        if (pickVmFamily("standard") !== "opal")
            fail("opal standard");
        if (pickVmFamily("hostile") !== "onyx")
            fail("onyx hostile");
        const p = createOnyxProfile(rng);
        if ((p.mul & 1) === 0)
            fail("onyx mul even");
        const src = [11, 22, 33, 44, 55];
        const enc = src.slice();
        applyOnyxMask(enc, p, 0x5a);
        if (enc.every((v, i) => v === src[i]))
            fail("onyx identity");
        let stillAdd = 0;
        for (let i = 0; i < src.length; i++) {
            const q = onyxQ(i + 1, p, 0x5a);
            if (enc[i] === (src[i]! + q) % 256)
                stillAdd++;
            const back = peelOnyxByte(enc[i]!, i + 1, p, 0x5a);
            if (back !== src[i])
                fail("onyx peel " + i);
        }
        if (stillAdd === src.length)
            fail("onyx still add");
        log.push("onyx: ok");
    }
    {
        const lua = emitVcpOpenKLua("_oK", "_peel", "_bm", rng);
        if (!lua.includes("local function _oK"))
            fail("vcp missing opener");
        if (!lua.includes("while "))
            fail("vcp missing vm loop");
        if (!/local \w+=\{/.test(lua))
            fail("vcp missing program table");
        if (lua.includes("while true"))
            fail("vcp freeze");
        if (!lua.includes("tag==2") && !lua.includes("tag==1"))
            fail("vcp missing typed mat");
        log.push("vcp: ok");
    }
    {
        const lua = emitIntenseVmStructure(rng, ["_IAT=_IAT+1", "_IAT=_IAT+2", "_IAT=_IAT+3"]);
        if (!lua.includes("function()"))
            fail("intense missing methods");
        if (!lua.includes("while "))
            fail("intense missing cff");
        if (lua.includes("while true"))
            fail("intense freeze");
        if (!lua.includes("=nil"))
            fail("intense missing scrub");
        const lua2 = emitIntenseVmStructure(rngFrom(0x67c11001), ["_IAT=_IAT+1", "_IAT=_IAT+2"]);
        if (lua === lua2)
            fail("intense not polymorphic");
        log.push("intense: ok");
    }
    {
        const { decls, calls } = emitExtract(["a=1", "b=2", "c=3"], rng);
        if (!decls.includes("local function"))
            fail("extract decls");
        if (calls.length !== 3)
            fail("extract calls");
        const xf = emitTransformCfExtract(["n=n+1", "n=n+10", "n=n+100"], rng);
        if (!xf.includes("local function"))
            fail("xf extract");
        if (!xf.includes("while "))
            fail("xf cff");
        if (xf.includes("while true"))
            fail("xf freeze");
        const wrapped = wrapInvokeSurface("return print(1)", rng, createEnvlogAtPlan(rng));
        if (!wrapped.includes("local function"))
            fail("invoke extract missing");
        if (!looksLikeInvokeWrap(wrapped))
            fail("invoke extract shape");
        log.push("extract: ok");
    }
    {
        const plan = createAntiDevirtPlan(rng);
        if (plan.mix.length !== 5)
            fail("anti-devirt mix");
        const contrib = expectedAntiDevirtContrib(plan);
        if (contrib === 0)
            fail("anti-devirt contrib");
        const sites = emitAntiDevirtSites(plan, "_IAT");
        if (sites.length !== 5)
            fail("anti-devirt sites");
        const blob = sites.join("");
        if (/\bsethook\b/.test(blob))
            fail("anti-devirt spelled sethook");
        if (/\bgethook\b/.test(blob))
            fail("anti-devirt spelled gethook");
        if (/\bdebug\b/.test(blob))
            fail("anti-devirt spelled debug");
        if (/\bdump\b/.test(blob))
            fail("anti-devirt spelled dump");
        if (blob.includes("\\115\\101\\116\\104\\111\\111\\107") || blob.includes("\\103\\101\\116\\104\\111\\111\\107"))
            fail("anti-devirt decimal-esc leftover");
        if (!blob.includes("(\"A\").char") && !blob.includes("_epn("))
            fail("anti-devirt missing opaque names");
        if (!blob.includes("_IAT"))
            fail("anti-devirt acc");
        if (blob.includes("0BADF00D") || blob.includes("0badf00d") || blob.includes("195948557"))
            fail("anti-devirt poison literal");
        if (blob.includes("Kick") || blob.includes("while true"))
            fail("anti-devirt kick/freeze");
        log.push("anti-devirt: ok");
    }

    {
        const k = createKnotKey(rng, 2);
        const back = decodeKnotWire(k);
        for (let i = 0; i < 256; i++)
            if (back[i] !== k.sbox[i])
                fail("knot wire decode");
        if (k.wire.every((v, i) => v === k.sbox[i]))
            fail("knot wire is plaintext sbox");
        const seen = new Set(k.sbox);
        if (seen.size !== 256)
            fail("knot sbox not a permutation");
        const src = [0, 1, 42, 255, 7, 9, 13, 200];
        const b = src.slice();
        knotEncRound(b, k, 0x5a, 0);
        if (b.every((v, i) => v === src[i]))
            fail("knot left bytes plaintext");
        knotDecRound(b, k, 0x5a, 0);
        for (let i = 0; i < src.length; i++)
            if (b[i] !== src[i])
                fail("knot roundtrip");
        const l2 = createLattice2Key(rngFrom(0x69c2a101));
        const raw = [3, 1, 4, 1, 5, 9, 2, 6];
        const enc = lattice2Encrypt(raw, l2, 17);
        const dec = lattice2Decrypt(enc, l2, 17);
        for (let i = 0; i < raw.length; i++)
            if (dec[i] !== raw[i])
                fail("lattice2+knot roundtrip");
        const l4 = createMultiLayerKey(rngFrom(0x69c4a101));
        const enc4 = multiEncrypt(raw, l4, 19);
        const dec4 = multiDecrypt(enc4, l4, 19);
        for (let i = 0; i < raw.length; i++)
            if (dec4[i] !== raw[i])
                fail("lattice4+knot roundtrip");
        log.push("knot: ok");
    }

    {
        for (let seed = 0x68b10001; seed < 0x68b10001 + 6; seed++) {
            const ops = createCustomBitops(rngFrom(seed));
            const pre = ops.emitPreamble();
            if (luaHasBit32Token(pre))
                fail("arith preamble spelled bit32 style=" + ops.kernelStyle);
            if (!/local function/.test(pre))
                fail("arith preamble missing functions");
            const rw = ops.rewrite("local x=bit32.bxor(1,2)+bit32.band(3,4)+bit32.lrotate(5,6)");
            if (luaHasBit32Token(rw))
                fail("rewrite left bit32");
            if (ops.kernelStyle !== 0 && ops.kernelStyle !== 1 && ops.kernelStyle !== 2)
                fail("kernel style");
        }
        log.push("arith-bit: ok");
    }
    {
        const st = pickMillStyle(0x72c11000);
        if (st < 0 || st > 5)
            fail("mill style");
        for (let s = 0; s <= 5; s++) {
            const key = createMillKey(rng, s as 0 | 1 | 2 | 3 | 4 | 5);
            if (!millRoundtripU32(0x12345678, key, 3))
                fail("mill u32 style " + s);
            if (!millRoundtripBytes([1, 2, 3, 4, 255, 0, 17], key, 9))
                fail("mill bytes style " + s);
            const lua = emitMillFnLua(s as 0 | 1 | 2 | 3 | 4 | 5);
            if (lua.includes("bit32") === false)
                fail("mill lua");
            if (lua.includes("AES") || lua.includes("ChaCha"))
                fail("mill banned cipher");
        }
        log.push("mill: ok");
    }
    {
        const rng = rngFrom(0xc0a5c0de);
        const pr = createChaosProfile(rng);
        const samples = ["debug", "sethook", "print(1+2)", "a".repeat(64)];
        for (const s of samples) {
            if (!chaosRoundtripOk(s, pr))
                fail("chaos roundtrip " + s.length);
            const enc = chaosEncryptString(s, pr);
            if (enc.length === s.length && enc.every((b, i) => b === (s.charCodeAt(i) & 255)))
                fail("chaos identity");
            if (chaosDecryptString(enc, pr) !== s)
                fail("chaos decrypt");
        }
        const a = chaosEncryptString("aa", pr);
        const b = chaosEncryptString("ab", pr);
        if (a[0] === b[0] && a[1] === b[1])
            fail("chaos history");
        log.push("chaos: ok");
    }
    return log;
}
const isMain = typeof process !== "undefined" &&
    Array.isArray(process.argv) &&
    process.argv[1] &&
    /semantic-layers-selftest/.test(process.argv[1]);
if (isMain) {
    const rows = runSemanticLayerSelftest();
    for (const r of rows)
        console.log(r);
    console.log("semantic-layers selftest: PASS");
}
