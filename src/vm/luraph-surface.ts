import { emitFailStmt } from "./fail-emit.js";
import { emitOpaqueBit32MethodBind, densifyLuaOneLine, emitResilientLibFetch } from "./custom-bitops.js";
import { createCustomStrings, decimalEscLiteral, decimalGlobal } from "./custom-strings.js";
import {
  createGlassKey,
  emitGlassMethodKey,
  emitGlassPolyNum,
  type GlassKey,
} from "./eternal-glass.js";
import type { MillStyle } from "./eternal-mill.js";
/**
 * Luraph v14.8-class outer surface
 * return({ H=bit32..., name=function(...) ... end, ... }):Entry()(...)
 *
 * Phase 22: outer surface has ZERO cleartext AT islands. Entry only dispatches
 * to the real runner / blob opener. Integrity = env-fingerprint → key schedule
 * inside the encrypted VIP body (wrong env → garbage decrypt / VIP mac fail).
 * Decys stay inert/poison without looking like AT probe suites.
 *
 * Phase 25: Eternal Glass on decoy method keys + polyNum constants (bit32-free).
 * Phase 26: custom string materialize — no cleartext `string.char`.
 * Phase 27: opaque string.byte/sub/gsub/rep + table.concat; Glass key shard; no `z=string`.
 * Phase 32: randomized constant encoding radix / opaque number emission styles.
 */

export type SurfaceRng = () => number;

const LUA_KW = new Set([
  "and","break","do","else","elseif","end","false","for","function","goto","if","in",
  "local","nil","not","or","repeat","return","then","true","until","while",
  "bit32","type","pcall","error","debug","string","table","unpack","select","print",
]);

function rn(rng: SurfaceRng, len = 2, used?: Set<string>): string {
  const a = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
  let s = "";
  for (let attempt = 0; attempt < 800; attempt++) {
    const L = attempt > 300 ? Math.max(len + 1, 3) : len;
    s = a[Math.floor(rng() * 52)]!;
    for (let i = 1; i < L; i++) s += a[Math.floor(rng() * 52)]!;
    if (LUA_KW.has(s.toLowerCase())) continue;
    if (used && used.has(s)) continue;
    break;
  }
  if (used) used.add(s);
  return s;
}

/**
 * Phase 32: per-build preferred constant encoding radix / opaque emission family.
 * 0 = hex-biased, 1 = decimal-opaque, 2 = radix-split (65536 / 256), 3 = mixed+Glass-heavy
 */
export type NumRadixStyle = 0 | 1 | 2 | 3;

export function pickNumRadixStyle(seed: number): NumRadixStyle {
  return ((seed >>> 0) % 4) as NumRadixStyle;
}

/** Emit a Lua number — NEVER 0b/0B binary literals (invalid on many targets). */
export function polyNum(
  n: number,
  rng: SurfaceRng,
  glass?: GlassKey,
  radixStyle?: NumRadixStyle
): string {
  n = n >>> 0;
  const rs: NumRadixStyle = radixStyle ?? 0;
  // Phase 32: Glass weight depends on radix family (3 = Glass-heavy)
  const glassP = rs === 3 ? 0.78 : rs === 1 ? 0.35 : 0.55;
  if (glass && rng() < glassP) {
    return emitGlassPolyNum(n, glass, rng);
  }

  // Build a style pool biased by radix family
  const roll = Math.floor(rng() * 1000);
  let style: number;
  if (rs === 0) {
    // hex-biased: 0,1,4,5,2,3
    style = roll < 280 ? 0 : roll < 480 ? 1 : roll < 640 ? 4 : roll < 760 ? 5 : roll < 880 ? 6 : 2;
  } else if (rs === 1) {
    // decimal opaque: 2,3,7,8
    style = roll < 280 ? 2 : roll < 520 ? 3 : roll < 760 ? 7 : 8;
  } else if (rs === 2) {
    // radix-split: 6,9,10,2
    style = roll < 300 ? 6 : roll < 560 ? 9 : roll < 780 ? 10 : 2;
  } else {
    // mixed
    style = Math.floor(rng() * 11);
  }

  if (style === 0) return "(0x" + n.toString(16) + ")";
  if (style === 1) {
    const h = n.toString(16);
    return "(0X" + h.split("").map((c, i) => (i % 2 === 0 ? c.toUpperCase() : c)).join("") + ")";
  }
  if (style === 2) {
    const a = 1 + Math.floor(rng() * 240);
    return `(${n + a}-${a})`;
  }
  if (style === 3) {
    // Phase 24: no cleartext bit32.bxor — opaque subtract pair
    const a = (Math.floor(rng() * 0xffff) >>> 0) || 1;
    const b = (n + a) >>> 0;
    return `(${b}-${a})`;
  }
  if (style === 4) {
    // Split hex WITHOUT underscore separators. `0xA_B` is a malformed
    // number on Luau dumpers / some executor lexers (line 1 of a one-liner).
    const h = n.toString(16);
    if (h.length >= 2) {
      const mid = Math.max(1, Math.floor(h.length / 2));
      const hi = h.slice(0, mid);
      const lo = h.slice(mid);
      const shift = (h.length - mid) * 4;
      return `((0X${hi})*${(1 << shift) >>> 0}+(0X${lo}))`;
    }
    return "(0X" + h + ")";
  }
  if (style === 5) {
    // Mixed-case hex, no numeric separators.
    const h = n.toString(16);
    let out = "";
    for (let i = 0; i < h.length; i++) {
      const c = h[i]!;
      out += rng() < 0.5 ? c.toUpperCase() : c;
    }
    return (rng() < 0.5 ? "(0x" : "(0X") + out + ")";
  }
  if (style === 6) {
    // Phase 32: radix-65536 split (hi*0x10000+lo)
    const hi = (n >>> 16) & 0xffff;
    const lo = n & 0xffff;
    const hiLit = rng() < 0.5 ? "(0x" + hi.toString(16) + ")" : String(hi);
    const loLit = rng() < 0.5 ? "(0x" + lo.toString(16) + ")" : String(lo);
    const base = rng() < 0.5 ? "(0x10000)" : "65536";
    return `((${hiLit})*${base}+(${loLit}))`;
  }
  if (style === 7) {
    // Phase 32: decimal digit-group reconstruction (base 1000)
    const a = n % 1000;
    const b = Math.floor(n / 1000) % 1000;
    const c = Math.floor(n / 1000000);
    return `((${c})*1000000+(${b})*1000+(${a}))`;
  }
  if (style === 8) {
    // Phase 32: triple opaque subtract (decimal)
    const a = 1 + Math.floor(rng() * 400);
    const b = 1 + Math.floor(rng() * 400);
    return `(${n + a + b}-${a}-${b})`;
  }
  if (style === 9) {
    // Phase 32: radix-256 byte lanes
    const b0 = n & 0xff;
    const b1 = (n >>> 8) & 0xff;
    const b2 = (n >>> 16) & 0xff;
    const b3 = (n >>> 24) & 0xff;
    return `((${b3})*16777216+(${b2})*65536+(${b1})*256+(${b0}))`;
  }
  if (style === 10) {
    // Phase 32: hi/lo with decimal + hex mix
    const hi = (n >>> 16) & 0xffff;
    const lo = n & 0xffff;
    return `(((0x${hi.toString(16)}))*65536+(${lo}))`;
  }
  return String(n);
}

/** Phase 6: cheap decoys — empty / poison / identity (not heavy fake VMs). */
function decoyHandler(
  rng: SurfaceRng,
  used: Set<string>,
  glass?: GlassKey,
  charRef?: string
): string {
  const name = rn(rng, 2, used);
  const kind = Math.floor(rng() * 5);
  let body: string;
  if (kind === 0) body = `function()end`;
  else if (kind === 1)
    body = `function(...) ${emitFailStmt(rng, { at: true, kind: "silent" })} end`;
  else if (kind === 2) body = `function(i)return i end`;
  else if (kind === 3) body = `function(...) do return end end`;
  else body = `function(...) return end`;

  // Phase 25/27: ~95% of decoys use Glass-keyed opaque (often sharded) table keys
  if (glass && rng() < 0.95) {
    const keyExpr = emitGlassMethodKey(name, glass, rng, charRef);
    return `[${keyExpr}]=${body}`;
  }
  return `${name}=${body}`;
}

export type LuraphSurfaceOpts = {
  /** Cap decoy method-table entries (Architecture V2). Default 90 for legacy callers. */
  decoyCount?: number;
  /** @deprecated Phase 22: outer AT removed; kept for API compat (ignored). */
  opaqueSecret?: unknown;
  /** Phase 32: per-build constant encoding radix / opaque emission family. */
  numRadixStyle?: NumRadixStyle;
  /** Phase 72: share mill shape with VIP body (Glass is mill style, baked). */
  millStyle?: MillStyle;
  /** Phase 72: KSA domain "outer" mill key (else rng Glass). */
  glassKey?: GlassKey;
};


/**
 * Lead ADOPT (anti-AI): small benign Roblox-utility cover façade.
 * Paste/LLM agents latch onto WaitForChild/GetService-shaped APIs and stop early.
 * Size-capped; inert; not AT theater; no new Eternal-* onion.
 */
function emitRobloxUtilityCover(rng: SurfaceRng, used: Set<string>): string[] {
  const catalog: Array<[string, string]> = [
    ["WaitForChild", "function(s,n,t)return s end"],
    ["FindFirstChild", "function(s,n)return nil end"],
    ["FindFirstChildOfClass", "function(s,c)return nil end"],
    ["GetAttribute", "function(s,n)return nil end"],
    ["SetAttribute", "function(s,n,v)return s end"],
    ["GetService", "function(_,n)return nil end"],
    ["IsA", "function(s,c)return false end"],
    ["Clone", "function(s)return s end"],
    ["Destroy", "function()end"],
    ["GetPlayerFromCharacter", "function(_)return nil end"],
    ["GetPlayers", "function()return({})end"],
    ["Reconnect", "function()return false end"],
  ];
  // Per-build subset (5..8) — incremental poly of cover shape
  const shuffled = catalog.slice();
  for (let i = shuffled.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [shuffled[i], shuffled[j]] = [shuffled[j]!, shuffled[i]!];
  }
  const n = 3 + Math.floor(rng() * 3); // 3..5
  const out: string[] = [];
  for (let i = 0; i < n && i < shuffled.length; i++) {
    const [k, body] = shuffled[i]!;
    used.add(k);
    out.push(`[${decimalEscLiteral(k)}]=${body}`);
  }
  return out;
}

export function wrapLuraphSurface(
  inner: string,
  rng: SurfaceRng,
  opts?: LuraphSurfaceOpts
): string {
  const decoyCount = Math.max(
    0,
    Math.floor(opts?.decoyCount !== undefined ? opts.decoyCount : 90)
  );
  const numRadixStyle: NumRadixStyle = opts?.numRadixStyle ?? pickNumRadixStyle(Math.floor(rng() * 0xffffffff));
  const used = new Set<string>([
    "H", "L", "C", "EQ", "t", "S", "a", "O", "A", "R", "X", "c", "z",
    "bit32", "type", "pcall", "error", "unpack", "select", "table", "string", "debug", "getfenv",
  ]);
  const entry = rn(rng, 2, used);
  const mChk = rn(rng, 2, used);
  const mRun = rn(rng, 2, used);

  // Phase 25/72: Eternal Glass — mill style 5 default, or shared millStyle / KSA outer key
  const millStyle: MillStyle = opts?.millStyle ?? 5;
  const glass = opts?.glassKey ?? createGlassKey(rng, millStyle);
  // Phase 26: custom string façade (opaque char bind) — before method emit
  const strs = createCustomStrings(rng, used);

  const methods: string[] = [];
  // Phase 24: opaque bit32 method binds — no `bit32.bxor` / `bit32.band` plaintext
  methods.push(`H=${emitOpaqueBit32MethodBind(rng, "lshift")}`);
  methods.push(`L=${emitOpaqueBit32MethodBind(rng, "bxor")}`);
  methods.push(`C=${emitOpaqueBit32MethodBind(rng, "rrotate")}`);
  methods.push(`EQ=${emitOpaqueBit32MethodBind(rng, "bor")}`);
  methods.push(`A=${emitOpaqueBit32MethodBind(rng, "bnot")}`);
  methods.push(`R=${emitOpaqueBit32MethodBind(rng, "lrotate")}`);
  methods.push(`jQ=${emitOpaqueBit32MethodBind(rng, "rshift")}`);
  methods.push(`uQ=${emitOpaqueBit32MethodBind(rng, "band")}`);
  methods.push(`t=${decimalGlobal("type")}`);
  methods.push(`S=${decimalGlobal("pcall")}`);
  // P0f: never bare table.create under filtered getgenv
  methods.push(
    `c=(${emitResilientLibFetch(decimalEscLiteral("table"), rng)})[${decimalEscLiteral("create")}]`
  );
  // Phase 27: no cleartext `z=string` — reuse opaque string-lib local from façade
  methods.push(`z=${strs.stringLibRef}`);
  methods.push(`a=${emitOpaqueBit32MethodBind(rng, "table")}`);
  methods.push(`O=true`);
  methods.push(`jT=function(i,s)return i end`);
  methods.push(`R2=function(i)return end`);
  methods.push(`X=function(i,s)i[${polyNum(21, rng, glass, numRadixStyle)}]=unpack end`);

  for (let i = 0; i < decoyCount; i++) {
    methods.push(decoyHandler(rng, used, glass, strs.charRef));
  }

  // Lead ADOPT: Roblox-utility cover façade (blind paste mislead) — size-capped, inert
  for (const m of emitRobloxUtilityCover(rng, used)) methods.push(m);

  // Phase 22: no cleartext AT probes on surface. mChk is an inert decoy (never
  // looks like bit32 self-test / type(type) gate). Entry only dispatches to mRun.
  methods.push(`${mChk}=function(i,...) return true end`);

  methods.push(`${mRun}=function(i,...) (function(...) ${inner} end)(...);return true end`);

  methods.push(`${entry}=function(i,...) i:${mRun}(...) end`);

  for (let i = methods.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [methods[i], methods[j]] = [methods[j]!, methods[i]!];
  }

  // Phase 27: rewrite hot string.* + table.concat (bitops binds, fail-emit)
  const body = strs.rewrite(
    `return({${methods.join(",")}}):${entry}(...)`
  );
  return densifyLuaOneLine(
    `return(function(...)` + strs.emitPreamble() + body + `end)(...)`
  );
}
