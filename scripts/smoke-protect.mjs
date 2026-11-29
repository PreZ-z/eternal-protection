#!/usr/bin/env node
/**
 * V2 smoke: protect() lite + standard + hostile.
 * Phase 10: Standard Lattice-2; Hostile one-line + Eternal ARX + poly load/loadstring.
 * Phase 58: fengari loadbuffer must succeed (no malformed number).
 */
import { writeFileSync } from "fs";
import { createRequire } from "node:module";
import { protect, protectDetailed } from "../dist/core/protect.js";

const require = createRequire("/workspace/package.json");
const fengari = require("fengari");
const { lauxlib, lua, lualib, to_luastring, to_jsstring } = fengari;

const source = "print(1+2)";
const results = [];

function assertParses(label, src) {
  const L = lauxlib.luaL_newstate();
  lualib.luaL_openlibs(L);
  const st = lauxlib.luaL_loadbuffer(L, to_luastring(src), Buffer.byteLength(src), to_luastring("=smk"));
  if (st !== lua.LUA_OK) {
    const err = to_jsstring(lua.lua_tostring(L, -1));
    console.error(`[smoke] FAIL: ${label} parse — ${err}`);
    process.exit(1);
  }
}

/** Count regex hits only outside Lua short/long strings (ignore base85 blobs). */
function codeOutsideStrings(src) {
  let out = "";
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === "[" && (src[i + 1] === "[" || src[i + 1] === "=")) {
      let eq = 0;
      let k = i + 1;
      while (src[k] === "=") {
        eq++;
        k++;
      }
      if (src[k] === "[") {
        const close = "]" + "=".repeat(eq) + "]";
        const end = src.indexOf(close, k + 1);
        if (end !== -1) {
          out += " ";
          i = end + close.length;
          continue;
        }
      }
    }
    if (c === '"' || c === "'") {
      const q = c;
      i++;
      while (i < n) {
        const d = src[i];
        if (d === "\\" && i + 1 < n) {
          i += 2;
          continue;
        }
        i++;
        if (d === q) break;
      }
      out += " ";
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

function countNewlines(s) {
  let n = 0;
  for (let i = 0; i < s.length; i++) if (s[i] === "\n") n++;
  return n;
}

function run(tier, dest, { buildOnly = false } = {}) {
  console.error(`[smoke] protecting print(1+2) tier=${tier} …`);
  const t0 = Date.now();
  const captured = [];
  const origErr = console.error;
  if (tier === "hostile") {
    console.error = (...args) => {
      captured.push(args.map(String).join(" "));
      origErr(...args);
    };
  }
  let out;
  try {
    out = protect(source, { tier, seed: 0xE7E2A101 });
  } finally {
    console.error = origErr;
  }
  const ms = Date.now() - t0;
  const buildLog = captured.join("\n");
  writeFileSync(dest, out, "utf-8");
  const ok = out && out.length >= 50;
  console.error(
    `[smoke] ${ok ? "ok" : "FAIL"} — wrote ${dest} (${out.length} chars, ${ms}ms)`
  );

  if (tier === "hostile") {
    const nl = countNewlines(out.replace(/\n$/, "")); // trailing NL ok
    const interiorNl = countNewlines(out.replace(/\n+$/, ""));
    const hasEpV2 = out.includes("EP_V2");
    const hasHiGuys = /hi guys/i.test(out);
    const hasISeeYou = /i see you/i.test(out);
    const looksInvoke =
      /setmetatable\s*\(/.test(out) ||
      /_G\["\\115\\101\\116\\109\\101\\116\\97\\116\\97\\98\\108\\101"\]/.test(out) ||
      /\(function\s*\(/.test(out) ||
      /\(\s*\{/.test(out) ||
      /select\s*\(\s*1/.test(out);
    const looksSurface =
      looksInvoke ||
      out.startsWith("return({") ||
      out.includes("return({") ||
      out.includes("_epn") ||
      out.includes("function(");
    const hasLongBlob = /\[=*\[/.test(out) && /\]=*\]/.test(out);
    const hasPlainLoadstring = /\bloadstring\b/.test(out);
    const hasPolyLoad =
      (/local\s+\w+=_G;/.test(out) || /_Gref/.test(out) || out.includes("_aes")) &&
      !hasPlainLoadstring;
    const code = codeOutsideStrings(out);
    const debugEsc = code.includes("\\100\\101\\98\\117\\103");
    const sethookEsc = code.includes("\\115\\101\\116\\104\\111\\111\\107");
    const gethookEsc = code.includes("\\103\\101\\116\\104\\111\\111\\107");
    const stringCharHits = (code.match(/string\.char/g) || []).length;
    const bit32Hits = (code.match(/bit32\./g) || []).length;
    const bit32Any = (out.match(/bit32/g) || []).length;
    const stringHotHits = (code.match(/string\.(byte|sub|gsub|rep)/g) || []).length;
    const tableConcatHits = (code.match(/table\.concat/g) || []).length;
    const hasArxHints =
      code.includes("bit32.lrotate") ||
      code.includes("bit32.band") ||
      out.includes("52200625"); // base85 decode constant (ids mangled Phase 9)
    const outerDebug = /\bdebug\b/.test(code);
    const outerSethook = /\bsethook\b/.test(code);
    const outerGetmt = /\bgetmetatable\b/.test(code);
    const outerGetService = /\bGetService\b/.test(code);
    const outerMustC = /\bmustC\b/.test(code);
    const outerPcall = /\bpcall\b/.test(code);
    const outerType = /\btype\b/.test(code);
    const outerError = /\berror\b/.test(code);
    const outerSelect = /\bselect\b/.test(code);
    const outerMath = /\bmath\b/.test(code);
    const outerLoad = /\bload\b/.test(code);
    const outerIndex = /\b__index\b/.test(code);
    const outerMt = /\b__metatable\b/.test(code);

    console.error(`[smoke] hostile interior newlines: ${interiorNl} (want 0)`);
    console.error(`[smoke] hostile EP_V2 marker: ${hasEpV2 ? "BAD present" : "absent (good)"}`);
    console.error(`[smoke] hostile plaintext xref: hi guys=${hasHiGuys} i see you=${hasISeeYou}`);
    console.error(`[smoke] hostile Invoke wrapper: ${looksInvoke ? "yes" : "NO"}`);
    console.error(`[smoke] hostile luraph/invoke surface: ${looksSurface ? "yes" : "NO"}`);
    console.error(`[smoke] hostile ciphertext framing: ${hasLongBlob ? "yes" : "NO"}`);
    console.error(`[smoke] hostile poly load path: ${hasPolyLoad ? "yes" : "NO"} (plain loadstring=${hasPlainLoadstring})`);
    console.error(`[smoke] hostile string.char cleartext hits: ${stringCharHits} (want 0)`);
    console.error(`[smoke] hostile bit32. cleartext hits: ${bit32Hits} (want 0)`);
    console.error(`[smoke] hostile bit32 ANY (incl. strings): ${bit32Any} (want 0)`);
    console.error(`[smoke] hostile string.(byte|sub|gsub|rep) hits: ${stringHotHits} (want 0)`);
    console.error(`[smoke] hostile table.concat cleartext hits: ${tableConcatHits} (want 0)`);
    console.error(`[smoke] hostile AT decimal-esc debug=${debugEsc} sethook=${sethookEsc} gethook=${gethookEsc} (want all false)`);
    console.error(`[smoke] hostile Eternal ARX/bootstrap hints: ${hasArxHints ? "yes" : "weak"}`);

    // Move C: Hostile MAC seal = Coil + Spark|Ash; Vein→Crest onion must be off
    const hasMill = /\bmill=1\b/.test(buildLog);
    const hasMillStyle = /millStyle=[0-5]/.test(buildLog);
    const hasMillDom = /\bmillDom=10\b/.test(buildLog);
    const hasMoveC = /\bmoveC=1\b/.test(buildLog);
    const hasSponge = /\bsponge=1\b/.test(buildLog);
    const hasFeistel = /\bfeistel=1\b/.test(buildLog);
    const hasKsa = /\bksa=1\b/.test(buildLog);
    const hasVipPerm = /\bvipPerm=1\b/.test(buildLog);
    const hasManifold = /\bmanifold=1\b/.test(buildLog);
    const hasHearth = /\bhearth=1\b/.test(buildLog);
    const onionOff =
      /\bmillOnion=0\b/.test(buildLog) &&
      !/\bvein=1\b/.test(buildLog) &&
      !/\bcrest=1\b/.test(buildLog);
    const hasLiveAt = /\bliveAt=1\b/.test(buildLog);
    const hasLatticeAt = /\blatticeAt=1\b/.test(buildLog);
    const hasPolyAt = /\bpolyAt=1\b/.test(buildLog);
    const hasEnvlogAt = /\benvlogAt=1\b/.test(buildLog);
    const hasInvokeWrap = /\binvokeWrap=1\b/.test(buildLog);
    const hasResultChain = /\bresultChain=1\b/.test(buildLog);
    const hasHookCloak = /\bhookCloak=1\b/.test(buildLog);
    const hasRbxAt = /\brbxAt=1\b/.test(buildLog);
    const hasHelixK = /\bhelixK=1\b/.test(buildLog);
    const hasBraidK = /\bbraidK=1\b/.test(buildLog);
    const hasRiftK = /\briftK=1\b/.test(buildLog);
    const hasSpinK = /\bspinK=1\b/.test(buildLog);
    const hasTypedK = /\btypedK=1\b/.test(buildLog);
    const hasKPerm = /\bkPerm=1\b/.test(buildLog);
    const hasFragPack = /\bfragPack=1\b/.test(buildLog);
    const hasVipCff = /\bvipCff=1\b/.test(buildLog);
    const hasOnyx = /\bonyx=1\b/.test(buildLog);
    const hasVcp = /\bvcp=1\b/.test(buildLog);
    const hasIntense = /\bintense=1\b/.test(buildLog);
    const hasExtract = /\bextract=1\b/.test(buildLog);
    const hasAntiDevirt = /\bantiDevirt=1\b/.test(buildLog);
    const hasArithBit = /\barithBit=1\b/.test(buildLog);
    const hasKnot = /\bknot=1\b/.test(buildLog);
    const hasMbaSbox = /\bmbaSbox=1\b/.test(buildLog);
    const hasSurfaceLock = /\bsurfaceLock=1\b/.test(buildLog);
    const hasVipJunk = /vipJunk=[1-9]/.test(buildLog);
    const hasK1 = /\bk1=1\b/.test(buildLog);
    const hasK2 = /\bk2=1\b/.test(buildLog);
    const hasK3 = /\bk3=1\b/.test(buildLog);
    const hasK4 = /\bk4=1\b/.test(buildLog);
    const hasK5 = /\bk5=1\b/.test(buildLog);
    const hasAsasa = /\basasa=1\b/.test(buildLog);
    const hasMds = /\bmds=1\b/.test(buildLog);
    const hasMask = /\bmask=1\b/.test(buildLog);
    const hasExtEnc = /\bextEnc=1\b/.test(buildLog);
    const hasSpaceHard = /\bspaceHard=1\b/.test(buildLog);
    const hasPolyFold = /\bpolyFold=1\b/.test(buildLog);
    const hasChaos = /\bchaos=1\b/.test(buildLog);
    const hasHistChain = /\bhistChain=1\b/.test(buildLog);
    const hasAes = /\baes=1\b/.test(buildLog);
    const hasStringDumpAt = /\bstringDumpAt=1\b/.test(buildLog);
    const hasStdlibAt = /\bstdlibAt=1\b/.test(buildLog);
    const extraOn = /\bextraAt=1\b/.test(buildLog);
    const polyOn = /\bpolyAt=1\b/.test(buildLog);
    const dumpOff = /\bdumpMill=0\b/.test(buildLog);
    const outerLock = /\bouterLock=1\b/.test(buildLog);
    console.error(`[smoke] hostile Phase66: typedK=${hasTypedK} kPerm=${hasKPerm} fragPack=${hasFragPack} vipCff=${hasVipCff}`);
    console.error(`[smoke] hostile Phase67: onyx=${hasOnyx} vcp=${hasVcp} intense=${hasIntense} extract=${hasExtract} antiDevirt=${hasAntiDevirt}`);
    console.error(`[smoke] hostile Phase68: arithBit=${hasArithBit}`);
    console.error(`[smoke] hostile Phase69: knot=${hasKnot}`);
    console.error(`[smoke] hostile Phase70: mbaSbox=${hasMbaSbox}`);
    console.error(`[smoke] hostile Phase74: extraAt=${extraOn} polyAt=${polyOn} stringDumpAt=${hasStringDumpAt} stdlibAt=${hasStdlibAt} millOnion=${onionOff} dumpMill=${dumpOff} outerLock=${outerLock} surfaceLock=${hasSurfaceLock}`);
    console.error(`[smoke] hostile Phase75: vipJunk=${hasVipJunk}`);
    console.error(`[smoke] hostile Phase76: k1=${hasK1} k2=${hasK2} k3=${hasK3} k4=${hasK4} k5=${hasK5} asasa=${hasAsasa} mds=${hasMds} mask=${hasMask} extEnc=${hasExtEnc} spaceHard=${hasSpaceHard}`);
    console.error(`[smoke] hostile Phase77: polyFold=${hasPolyFold} chaos=${hasChaos} histChain=${hasHistChain} aes=${hasAes}`);

    if (
      interiorNl > 0 ||
      hasEpV2 ||
      hasHiGuys ||
      hasISeeYou ||
      !looksSurface ||
      !hasLongBlob ||
      !hasPolyLoad ||
      hasPlainLoadstring ||
      stringCharHits !== 0 ||
      bit32Hits !== 0 ||
      bit32Any !== 0 ||
      stringHotHits !== 0 ||
      tableConcatHits !== 0 ||
      outerDebug ||
      outerSethook ||
      outerGetmt ||
      outerGetService ||
      outerMustC ||
      outerPcall ||
      outerType ||
      outerError ||
      outerSelect ||
      outerMath ||
      outerLoad ||
      outerIndex ||
      outerMt ||
      debugEsc ||
      sethookEsc ||
      gethookEsc ||
      !hasMill ||
      !hasMillStyle ||
      !hasMillDom ||
      !hasMoveC ||
      !hasSponge ||
      !hasFeistel ||
      !hasKsa ||
      !hasVipPerm || !hasManifold || !hasHearth ||
      !onionOff ||
      !looksInvoke ||
      !hasLiveAt ||
      !hasLatticeAt ||
      !hasEnvlogAt ||
      !hasInvokeWrap ||
      !hasResultChain ||
      !hasHookCloak ||
      !hasRbxAt ||
      !hasHelixK ||
      !hasBraidK ||
      !hasRiftK ||
      !hasSpinK ||
      !hasTypedK ||
      !hasKPerm ||
      !hasFragPack ||
      !hasVipCff ||
      !hasOnyx ||
      !hasVcp ||
      !hasIntense ||
      !hasExtract ||
      !hasAntiDevirt ||
      !hasArithBit ||
      !hasKnot ||
      !hasMbaSbox ||
      !hasSurfaceLock ||
      !extraOn ||
      !polyOn ||
      !hasStringDumpAt ||
      !hasStdlibAt ||
      !dumpOff ||
      !outerLock ||
      !hasVipJunk ||
      !hasK1 || !hasK2 || !hasK3 || !hasK4 || !hasK5 ||
      !hasAsasa || !hasMds || !hasMask || !hasExtEnc || !hasSpaceHard ||
      !hasPolyFold || !hasChaos || !hasHistChain || !hasAes
    ) {
      console.error(`[smoke] FAIL: hostile Phase59 opacity / poly-load / one-line / live-at / result-chain checks`);
      process.exit(1);
    }
  }

  assertParses(tier, out);

  results.push({ tier, dest, chars: out.length, ms, ok, buildOnly });
  if (!ok) {
    console.error(`[smoke] FAIL: output too small for ${tier}`);
    process.exit(1);
  }
}

run("lite", "/tmp/ep-v2-smoke-lite.lua");
run("standard", "/tmp/ep-v2-smoke-standard.lua");

{
  const r = protectDetailed("print(1+2)", { tier: "lite", seed: 0xe7e2a101 });
  console.error(
    `[smoke] stats lite protos=${r.stats.protos} insns=${r.stats.insns} blocks=${r.stats.blocks} nregs=${r.stats.nregs}`
  );
  if (r.stats.protos < 1 || r.stats.insns < 1 || r.stats.blocks < 1) {
    console.error("[smoke] FAIL: protectDetailed stats still zero");
    process.exit(1);
  }
  const h = protectDetailed("local n=42\nprint(n, true, 'hi')", { tier: "hostile", seed: 0xc0ffee66 });
  if (h.stats.insns < 2 || h.stats.constants < 2) {
    console.error("[smoke] FAIL: hostile stats too small", h.stats);
    process.exit(1);
  }
}

// Phase 9: Standard Lattice-2 — plaintext string marker must not survive in K
{
  const marker = "ep_lattice2_marker_zyx";
  const out = protect(`print("${marker}")`, { tier: "standard", seed: 0xC0FFEE01 });
  if (out.includes(marker)) {
    console.error("[smoke] FAIL: standard Lattice-2 leaked plaintext string marker");
    process.exit(1);
  }
  // Decoder should include affine inverse (odd mul) + ARX ks — not lite XOR-only
  const hasAffine = /\*[1-9][0-9]*\b/.test(out) && out.includes("bit32.band");
  const hasByteTables = /\{[0-9]+,[0-9]+/.test(out);
  console.error(
    `[smoke] standard Lattice-2 opacity: marker_absent=1 byte_tables=${hasByteTables ? 1 : 0} affineish=${hasAffine ? 1 : 0}`
  );
  if (!hasByteTables) {
    console.error("[smoke] FAIL: standard expected encrypted byte-table string K");
    process.exit(1);
  }
  writeFileSync("/tmp/ep-v2-smoke-standard-str.lua", out, "utf-8");
}

run("hostile", "/tmp/ep-v2-smoke-hostile.lua", { buildOnly: true });

console.error("[smoke] PASS — lite + standard(Lattice-2) + hostile(Move C + sponge + Feistel/KSA + vipPerm / anti-dump deepen)");
for (const r of results) {
  console.error(
    `  ${r.tier.padEnd(10)} ${String(r.chars).padStart(8)} chars  ${r.ms}ms${r.buildOnly ? "  (build-only exec)" : ""}`
  );
}
