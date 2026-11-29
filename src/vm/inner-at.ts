/**
 * Inner anti-tamper (Phase 23 / 28 / 29) — crypto-bound, envelope-only
 *
 * Emits Luau that runs ONLY inside the decrypted VIP body (after outer
 * Tide/Lattice envelope unwrap). Never placed on luraph-surface outer table.
 *
 * Design vs classic if-error AT:
 *   - Probes produce a u32 contribution into an accumulator (default 0).
 *   - Contribution is XOR/ADD-folded into Weave/Tide salts + VIP mac seed/salt.
 *   - Build encrypts with expectedInnerAtContribution(); runtime must match.
 *   - NOP / skip without substituting the correct contribution → wrong keys /
 *     VIP mac fail. Spoofing requires reproducing real env probe results.
 *
 * Multiple small distributed sites — no single `antiTamper` symbol.
 * Phase 28: string.dump + getfenv key-bound contrib.
 * Phase 29: tostring + print hook detection (anti-logger) mixed into key contrib.
 * Phase 31: debug.info source-return poison (anti-dump/logger) key-bound.
 * Phase 33: debug.getupvalue type-poison (anti-dump) key-bound.
 * Phase 34: debug.getlocal type-poison (anti-dump) key-bound.
 * Phase 35: debug.setupvalue type-poison (anti-dump) key-bound.
 * Phase 36: debug.setlocal type-poison (anti-dump) key-bound.
 * Phase 37: debug.getregistry type-poison (anti-dump) key-bound.
 * Phase 38: debug.getmetatable type-poison (anti-dump) key-bound.
 * Phase 39: debug.setmetatable type-poison (anti-dump) key-bound.
 * Phase 40: debug.traceback type-poison (anti-dump) key-bound.
 * Phase 41: debug.sethook type-poison (anti-dump) key-bound.
 * Phase 42: debug.gethook type-poison (anti-dump) key-bound.
 * Phase 43: debug.getinfo type-poison (anti-dump) key-bound.
 * Phase 44: debug.upvalueid type-poison (anti-dump) key-bound.
 * Phase 45: debug.upvaluejoin type-poison (anti-dump) key-bound.
 * Phase 46: debug.getuservalue type-poison (anti-dump) key-bound.
 * Phase 47: debug.setuservalue type-poison (anti-dump) key-bound.
 * Phase 48: debug.getfenv type-poison (anti-dump) key-bound.
 * Phase 49: debug.setfenv type-poison (anti-dump) key-bound.
 * Phase 50: debug.debug type-poison (anti-dump) key-bound.
 * Still ZERO outer cleartext AT islands (Phase 22 preserved).
 *
 * ZERO stock crypto. ZERO outer cleartext AT islands.
 */

import { emitGlyphConcatPlain } from "./eternal-glyph.js";

export type InnerAtRng = () => number;

export type InnerAtPlan = {
  /** Accumulator local name (not "antiTamper") */
  outName: string;
  /** Per-site mix constants (build-unique) */
  cBit: number;
  cShape: number;
  cDbg: number;
  cClock: number;
  /** Phase 28: string.dump contrib mix */
  cDump: number;
  /** Phase 28: getfenv contrib mix */
  cFenv: number;
  /** Phase 29: tostring hook contrib mix */
  cTostr: number;
  /** Phase 29: print hook contrib mix */
  cPrint: number;
  /** Phase 31: debug.info source-return contrib mix */
  cInfo: number;
  /** Phase 33: debug.getupvalue contrib mix */
  cUpv: number;
  /** Phase 34: debug.getlocal contrib mix */
  cLoc: number;
  /** Phase 35: debug.setupvalue contrib mix */
  cSetup: number;
  /** Phase 36: debug.setlocal contrib mix */
  cSetloc: number;
  /** Phase 37: debug.getregistry contrib mix */
  cReg: number;
  /** Phase 38: debug.getmetatable contrib mix */
  cMeta: number;
  /** Phase 39: debug.setmetatable contrib mix */
  cSetmeta: number;
  /** Phase 40: debug.traceback contrib mix */
  cTrace: number;
  /** Phase 41: debug.sethook contrib mix */
  cSethook: number;
  /** Phase 42: debug.gethook contrib mix */
  cGethook: number;
  /** Phase 43: debug.getinfo contrib mix */
  cGetinfo: number;
  /** Phase 44: debug.upvalueid contrib mix */
  cUpvid: number;
  /** Phase 45: debug.upvaluejoin contrib mix */
  cUpvjoin: number;
  /** Phase 46: debug.getuservalue contrib mix */
  cGetuv: number;
  /** Phase 47: debug.setuservalue contrib mix */
  cSetuv: number;
  /** Phase 48: debug.getfenv contrib mix */
  cDbgFenv: number;
  /** Phase 49: debug.setfenv contrib mix */
  cDbgSetfenv: number;
  /** Phase 50: debug.debug contrib mix */
  cDbgDebug: number;
  /** Expected total contribution after all sites on a correct env */
  expected: number;
};

function u32(x: number): number {
  return x >>> 0;
}

function rn(rng: InnerAtRng, n = 3): string {
  const a = "abcdefghjkmnpqrstuvwxyz";
  let s = a[Math.floor(rng() * a.length)]!;
  for (let i = 1; i < n; i++) s += a[Math.floor(rng() * a.length)]!;
  return "_" + s;
}

/** Lua glyph concat — keeps debug API names out of plaintext VIP source. Never `.char`. */
function sc(s: string): string {
  return emitGlyphConcatPlain(s);
}

/**
 * Mirror of emitInnerAtSites probe math on a correct bit32 / Luau-like env.
 * Debug missing-or-normal and monotonic/absent clock share the "good" path so
 * Roblox vs Lua5.4 both decrypt; hooked/weird shapes diverge → wrong keys.
 * Phase 28: string.dump / getfenv absent OR normal-function share good path.
 * Phase 29: tostring/print absent OR normal-function share good path;
 * hooked tostring returning non-string / weird print type poison.
 * Phase 31: debug.info absent OR normal short source → good; long/newline source → poison.
 * Phase 33: debug.getupvalue absent OR normal function → good; weird type → poison.
 * Phase 34: debug.getlocal absent OR normal function → good; weird type → poison.
 * Phase 35: debug.setupvalue absent OR normal function → good; weird type → poison.
 * Phase 36: debug.setlocal absent OR normal function → good; weird type → poison.
 * Phase 37: debug.getregistry absent OR normal function → good; weird type → poison.
 * Phase 38: debug.getmetatable absent OR normal function → good; weird type → poison.
 * Phase 39: debug.setmetatable absent OR normal function → good; weird type → poison.
 * Phase 40: debug.traceback absent OR normal function → good; weird type → poison.
 * Phase 41: debug.sethook absent OR normal function → good; weird type → poison.
 * Phase 42: debug.gethook absent OR normal function → good; weird type → poison.
 * Phase 43: debug.getinfo absent OR normal function → good; weird type → poison.
 * Phase 44: debug.upvalueid absent OR normal function → good; weird type → poison.
 * Phase 45: debug.upvaluejoin absent OR normal function → good; weird type → poison.
 * Phase 46: debug.getuservalue absent OR normal function → good; weird type → poison.
 * Phase 47: debug.setuservalue absent OR normal function → good; weird type → poison.
 * Phase 48: debug.getfenv absent OR normal function → good; weird type → poison.
 * Phase 49: debug.setfenv absent OR normal function → good; weird type → poison.
 * Phase 50: debug.debug absent OR normal function → good; weird type → poison.
 */
export function computeInnerAtExpected(plan: {
  cBit: number;
  cShape: number;
  cDbg: number;
  cClock: number;
  cDump: number;
  cFenv: number;
  cTostr: number;
  cPrint: number;
  cInfo: number;
  cUpv: number;
  cLoc: number;
  cSetup: number;
  cSetloc: number;
  cReg: number;
  cMeta: number;
  cSetmeta: number;
  cTrace: number;
  cSethook: number;
  cGethook: number;
  cGetinfo: number;
  cUpvid: number;
  cUpvjoin: number;
  cGetuv: number;
  cSetuv: number;
  cDbgFenv: number;
  cDbgSetfenv: number;
  cDbgDebug: number;
}): number {
  let iat = 0;

  // Site bit32 — matches emit site 1
  let bit = 0x91e3779b >>> 0;
  bit = u32(bit + 0xff); // bxor(0x3C,0xC3)==0xFF
  bit = u32(bit ^ 0x0f); // band(0xFF,0x0F)
  bit = u32(bit + 0xff); // bor(0xF0,0x0F)
  bit = u32(bit ^ 20); // lshift(5,2)==20
  bit = u32(bit + 16); // rshift(0x80,3)==16
  bit = u32(bit ^ 0); // bxor(7,7)==0
  bit = u32(bit ^ cBitMix(plan.cBit));
  iat = u32(iat ^ bit);

  // Site pcall/type shape — type(type)=="function", type(pcall)=="function"
  let s = u32(0x2a65c3 + plan.cShape);
  s = u32(s ^ 0x91); // type is function
  s = u32(s + 0x37); // pcall is function
  s = u32(s ^ 0x55); // type(bit32)=="table" when present
  iat = u32(iat + s);

  // Site debug (optional): missing OR table with getinfo nil/function → good
  let d = u32(0xc001 ^ plan.cDbg);
  iat = u32(iat ^ d);

  // Site clock: absent or monotonic → good
  let k = u32(0x44 ^ plan.cClock);
  k = u32(k ^ 0x18);
  iat = u32(iat + k);

  // Site dump: absent OR normal dump → good (XOR 0x41 into t)
  let dump = u32(0xd05 ^ plan.cDump);
  dump = u32(dump ^ 0x41);
  iat = u32(iat ^ dump);

  // Site getfenv: absent OR normal function → good (ADD 0x2C)
  let fe = u32(fenvSeed(plan.cFenv));
  fe = u32(fe + 0x2c);
  iat = u32(iat + fe);

  // Site tostring (Phase 29): absent OR normal → XOR 0x53; hooked non-string → poison
  let ts = u32(0x7057 ^ plan.cTostr);
  ts = u32(ts ^ 0x53);
  iat = u32(iat ^ ts);

  // Site print (Phase 29): absent OR function → ADD 0x70; weird type → poison
  let pr = u32(0x9417 ^ plan.cPrint);
  pr = u32(pr + 0x70);
  iat = u32(iat + pr);

  // Site debug.info (Phase 31): absent OR normal short source → XOR 0x1F; dump-like → poison
  let di = u32(0x1AF0 ^ plan.cInfo);
  di = u32(di ^ 0x1f);
  iat = u32(iat ^ di);

  // Site debug.getupvalue (Phase 33): absent OR normal function → XOR 0x2A; weird → poison
  let up = u32(0x59A1 ^ plan.cUpv);
  up = u32(up ^ 0x2a);
  iat = u32(iat ^ up);

  // Site debug.getlocal (Phase 34): absent OR normal function → ADD 0x3C; weird → poison
  let loc = u32(0x10CA ^ plan.cLoc);
  loc = u32(loc + 0x3c);
  iat = u32(iat + loc);

  // Site debug.setupvalue (Phase 35): absent OR normal function → XOR 0x4D; weird → poison
  let su = u32(0x5E70 ^ plan.cSetup);
  su = u32(su ^ 0x4d);
  iat = u32(iat ^ su);

  // Site debug.setlocal (Phase 36): absent OR normal function → ADD 0x5E; weird → poison
  let sl = u32(0x5E71 ^ plan.cSetloc);
  sl = u32(sl + 0x5e);
  iat = u32(iat + sl);

  // Site debug.getregistry (Phase 37): absent OR normal function → XOR 0x6F; weird → poison
  let rg = u32(0x6E61 ^ plan.cReg);
  rg = u32(rg ^ 0x6f);
  iat = u32(iat ^ rg);

  // Site debug.getmetatable (Phase 38): absent OR normal function → ADD 0x81; weird → poison
  let mt = u32(0x6D74 ^ plan.cMeta);
  mt = u32(mt + 0x81);
  iat = u32(iat + mt);

  // Site debug.setmetatable (Phase 39): absent OR normal function → XOR 0x92; weird → poison
  let sm = u32(0x736D ^ plan.cSetmeta);
  sm = u32(sm ^ 0x92);
  iat = u32(iat ^ sm);

  // Site debug.traceback (Phase 40): absent OR normal function → XOR 0xA3; weird → poison
  let tb = u32(0x7472 ^ plan.cTrace);
  tb = u32(tb ^ 0xa3);
  iat = u32(iat ^ tb);

  // Site debug.sethook (Phase 41): absent OR normal function → XOR 0xB4; weird → poison
  let sh = u32(0x7368 ^ plan.cSethook);
  sh = u32(sh ^ 0xb4);
  iat = u32(iat ^ sh);

  // Site debug.gethook (Phase 42): absent OR normal function → XOR 0xC5; weird → poison
  let gh = u32(0x6768 ^ plan.cGethook);
  gh = u32(gh ^ 0xc5);
  iat = u32(iat ^ gh);

  // Site debug.getinfo (Phase 43): absent OR normal function → XOR 0xD6; weird → poison
  let gi = u32(0x6769 ^ plan.cGetinfo);
  gi = u32(gi ^ 0xd6);
  iat = u32(iat ^ gi);

  // Site debug.upvalueid (Phase 44): absent OR normal function → XOR 0xE7; weird → poison
  let uv = u32(0x7576 ^ plan.cUpvid);
  uv = u32(uv ^ 0xe7);
  iat = u32(iat ^ uv);

  // Site debug.upvaluejoin (Phase 45): absent OR normal function → XOR 0xF8; weird → poison
  let uj = u32(0x756a ^ plan.cUpvjoin);
  uj = u32(uj ^ 0xf8);
  iat = u32(iat ^ uj);

  // Site debug.getuservalue (Phase 46): absent OR normal function → XOR 0x09; weird → poison
  let gu = u32(0x6775 ^ plan.cGetuv);
  gu = u32(gu ^ 0x09);
  iat = u32(iat ^ gu);

  // Site debug.setuservalue (Phase 47): absent OR normal function → XOR 0x1A; weird → poison
  let suv = u32(0x7375 ^ plan.cSetuv);
  suv = u32(suv ^ 0x1a);
  iat = u32(iat ^ suv);

  // Site debug.getfenv (Phase 48): absent OR normal function → XOR 0x1B; weird → poison
  let dgf = u32(0x6467 ^ plan.cDbgFenv);
  dgf = u32(dgf ^ 0x1b);
  iat = u32(iat ^ dgf);

  // Site debug.setfenv (Phase 49): absent OR normal function → XOR 0x1C; weird → poison
  let dsf = u32(0x7366 ^ plan.cDbgSetfenv);
  dsf = u32(dsf ^ 0x1c);
  iat = u32(iat ^ dsf);

  // Site debug.debug (Phase 50): absent OR normal function → XOR 0x1D; weird → poison
  let ddb = u32(0x6464 ^ plan.cDbgDebug);
  ddb = u32(ddb ^ 0x1d);
  iat = u32(iat ^ ddb);

  if (iat === 0) iat = 1;
  return iat >>> 0;
}

function cBitMix(cBit: number): number {
  return u32(cBit ^ 0xa5a5);
}

function fenvSeed(cFenv: number): number {
  return u32(0x61e ^ cFenv);
}

export function createInnerAtPlan(rng: InnerAtRng): InnerAtPlan {
  const cBit = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cShape = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cDbg = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cClock = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cDump = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cFenv = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cTostr = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cPrint = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cInfo = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cUpv = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cLoc = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cSetup = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cSetloc = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cReg = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cMeta = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cSetmeta = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cTrace = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cSethook = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cGethook = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cGetinfo = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cUpvid = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cUpvjoin = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cGetuv = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cSetuv = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cDbgFenv = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cDbgSetfenv = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const cDbgDebug = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const outName = rn(rng, 3 + Math.floor(rng() * 2));
  const expected = computeInnerAtExpected({
    cBit,
    cShape,
    cDbg,
    cClock,
    cDump,
    cFenv,
    cTostr,
    cPrint,
    cInfo,
    cUpv,
    cLoc,
    cSetup,
    cSetloc,
    cReg,
    cMeta,
    cSetmeta,
    cTrace,
    cSethook,
    cGethook,
    cGetinfo,
    cUpvid,
    cUpvjoin,
    cGetuv,
    cSetuv,
    cDbgFenv,
    cDbgSetfenv,
    cDbgDebug,
  });
  return {
    outName,
    cBit,
    cShape,
    cDbg,
    cClock,
    cDump,
    cFenv,
    cTostr,
    cPrint,
    cInfo,
    cUpv,
    cLoc,
    cSetup,
    cSetloc,
    cReg,
    cMeta,
    cSetmeta,
    cTrace,
    cSethook,
    cGethook,
    cGetinfo,
    cUpvid,
    cUpvjoin,
    cGetuv,
    cSetuv,
    cDbgFenv,
    cDbgSetfenv,
    cDbgDebug,
    expected,
  };
}

/** `local <out>=0` — must start at 0 (not expected) so NOP breaks keys. */
export function emitInnerAtInit(plan: InnerAtPlan): string {
  return `local ${plan.outName}=0`;
}

/**
 * Ten small distributed contribution sites (no shared function name).
 * Caller places them at distinct points before Weave/Tide open.
 * Sites 5–6 (Phase 28): string.dump + getfenv.
 * Sites 7–8 (Phase 29): tostring + print — anti-logger, key-bound.
 * Site 9 (Phase 31): debug.info — poison dump-like source returns, key-bound.
 * Site 10 (Phase 33): debug.getupvalue — poison weird upvalue dumpers, key-bound.
 * Site 11 (Phase 34): debug.getlocal — poison weird local dumpers, key-bound.
 * Site 12 (Phase 35): debug.setupvalue — poison weird upvalue setters, key-bound.
 * Site 13 (Phase 36): debug.setlocal — poison weird local setters, key-bound.
 * Site 14 (Phase 37): debug.getregistry — poison weird registry dumpers, key-bound.
 * Site 15 (Phase 38): debug.getmetatable — poison weird mt dumpers, key-bound.
 * Site 16 (Phase 39): debug.setmetatable — poison weird mt setters, key-bound.
 * Site 17 (Phase 40): debug.traceback — poison weird traceback hooks, key-bound.
 * Site 18 (Phase 41): debug.sethook — poison weird hook dumpers, key-bound.
 * Site 19 (Phase 42): debug.gethook — poison weird hook readers, key-bound.
 * Site 20 (Phase 43): debug.getinfo — poison weird info dumpers, key-bound.
 * Site 21 (Phase 44): debug.upvalueid — poison weird upvalue-id dumpers, key-bound.
 * Site 22 (Phase 45): debug.upvaluejoin — poison weird upvalue-join dumpers, key-bound.
 * Site 23 (Phase 46): debug.getuservalue — poison weird uservalue dumpers, key-bound.
 * Site 24 (Phase 47): debug.setuservalue — poison weird uservalue setters, key-bound.
 * Site 25 (Phase 48): debug.getfenv — poison weird fenv dumpers, key-bound.
 * Site 26 (Phase 49): debug.setfenv — poison weird fenv setters, key-bound.
 * Site 27 (Phase 50): debug.debug — poison weird debug.debug hooks, key-bound.
 */
function tempFrom(seed: number, n: number): string {
  const a = "abcdefghjkmnpqrstuvwxyz";
  let x = seed >>> 0;
  let s = "";
  for (let i = 0; i < n; i++) {
    x = Math.imul(x ^ 0x9e3779b9, 0x85ebca6b) >>> 0;
    s += a[x % a.length]!;
  }
  return "_" + s;
}

/**
 * Phase 74: dump mill is NOT shipped. string.dump / debug.* census lives in
 * anti-devirt.ts (stringDumpAt + stdlibAt). This emitter is kept so
 * expectedInnerAtContribution stays unit-testable; generateHostileVipSoa
 * never calls it (dumpMill=0).
 */
export function emitInnerAtSites(
  plan: InnerAtPlan
): [string, string, string, string, string, string, string, string, string, string, string, string, string, string, string, string, string, string, string, string, string, string, string, string, string, string, string] {
  const o = plan.outName;
  const t1 = tempFrom(plan.cBit ^ 0x1111, 3);
  const t2 = tempFrom(plan.cShape ^ 0x2222, 3);
  const t3 = tempFrom(plan.cDbg ^ 0x3333, 3);
  const t4 = tempFrom(plan.cClock ^ 0x4444, 3);
  const t5 = tempFrom(plan.cDump ^ 0x5555, 3);
  const t6 = tempFrom(plan.cFenv ^ 0x6666, 3);
  const t7 = tempFrom(plan.cTostr ^ 0x7777, 3);
  const t8 = tempFrom(plan.cPrint ^ 0x8888, 3);
  const t9 = tempFrom(plan.cInfo ^ 0x9999, 3);
  const t10 = tempFrom(plan.cUpv ^ 0xaaaa, 3);
  const t11 = tempFrom(plan.cLoc ^ 0xbbbb, 3);
  const t12 = tempFrom(plan.cSetup ^ 0xcccc, 3);
  const t13 = tempFrom(plan.cSetloc ^ 0xdddd, 3);
  const t14 = tempFrom(plan.cReg ^ 0xeeee, 3);
  const t15 = tempFrom(plan.cMeta ^ 0xffff, 3);
  const t16 = tempFrom(plan.cSetmeta ^ 0x1234, 3);
  const t17 = tempFrom(plan.cTrace ^ 0x2345, 3);
  const t18 = tempFrom(plan.cSethook ^ 0x3456, 3);
  const t19 = tempFrom(plan.cGethook ^ 0x4567, 3);
  const t20 = tempFrom(plan.cGetinfo ^ 0x5678, 3);
  const t21 = tempFrom(plan.cUpvid ^ 0x6789, 3);
  const t22 = tempFrom(plan.cUpvjoin ^ 0x789a, 3);
  const t23 = tempFrom(plan.cGetuv ^ 0x89ab, 3);
  const t24 = tempFrom(plan.cSetuv ^ 0x9abc, 3);
  const t25 = tempFrom(plan.cDbgFenv ^ 0xabcd, 3);
  const t26 = tempFrom(plan.cDbgSetfenv ^ 0xbcde, 3);
  const t27 = tempFrom(plan.cDbgDebug ^ 0xcdef, 3);

  // Site 1: bit32 behavioral contribution (primary key material)
  const siteBit =
    `do local ${t1}=0x91E3779B;` +
    `${t1}=bit32.band(${t1}+bit32.bxor(0x3C,0xC3),0xFFFFFFFF);` +
    `${t1}=bit32.bxor(${t1},bit32.band(0xFF,0x0F));` +
    `${t1}=bit32.band(${t1}+bit32.bor(0xF0,0x0F),0xFFFFFFFF);` +
    `${t1}=bit32.bxor(${t1},bit32.lshift(5,2));` +
    `${t1}=bit32.band(${t1}+bit32.rshift(0x80,3),0xFFFFFFFF);` +
    `${t1}=bit32.bxor(${t1},bit32.bxor(7,7));` +
    `${t1}=bit32.bxor(${t1},${u32(cBitMix(plan.cBit))});` +
    `${o}=bit32.bxor(${o},${t1});${t1}=nil;end`;

  // Site 2: pcall / type shape → u32 (no if-error island as primary defense)
  const siteShape =
    `do local ${t2}=bit32.band(0x2A65C3+${plan.cShape >>> 0},0xFFFFFFFF);` +
    `local _ok,_tr=pcall(type,type);` +
    `if _ok and _tr=="function" then ${t2}=bit32.bxor(${t2},0x91) else ${t2}=bit32.bxor(${t2},0x11) end;` +
    `local _ok2,_tr2=pcall(type,pcall);` +
    `if _ok2 and _tr2=="function" then ${t2}=bit32.band(${t2}+0x37,0xFFFFFFFF) else ${t2}=bit32.band(${t2}+1,0xFFFFFFFF) end;` +
    `local _ok3,_tr3=pcall(type,bit32);` +
    `if _ok3 and _tr3=="table" then ${t2}=bit32.bxor(${t2},0x55) else ${t2}=bit32.bxor(${t2},0x01) end;` +
    `${o}=bit32.band(${o}+${t2},0xFFFFFFFF);${t2}=nil;end`;

  // Site 3: optional debug API via string.char only — weird hooks poison contrib
  const dn = sc("debug");
  const gi = sc("getinfo");
  const siteDbg =
    `do local ${t3}=bit32.bxor(0xC001,${plan.cDbg >>> 0});` +
    `local _dn=${dn};local _gi=${gi};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _g=_d[_gi];` +
    `if _g~=nil and type(_g)~="function" then ${t3}=bit32.bxor(${t3},0x51EDC001) end;` +
    `end;` +
    `${o}=bit32.bxor(${o},${t3});${t3}=nil;_dn=nil;_gi=nil;end`;

  // Site 4: clock monotonic soft — reverse clock poisons; absent/ok share good path
  const siteClock =
    `do local ${t4}=bit32.bxor(0x44,${plan.cClock >>> 0});` +
    `${t4}=bit32.bxor(${t4},0x18);` +
    `local _a=os and os.clock and os.clock();local _b=os and os.clock and os.clock();` +
    `if _a and _b and _b<_a then ${t4}=bit32.bxor(${t4},0x51ED) end;` +
    `${o}=bit32.band(${o}+${t4},0xFFFFFFFF);` +
    `if ${o}==0 then ${o}=1 end;${t4}=nil;end`;

  // Site 5 (Phase 28): string.dump — absent/normal → 0x41; hooked non-string → poison
  const sd = sc("dump");
  const siteDump =
    `do local ${t5}=bit32.bxor(0xD05,${plan.cDump >>> 0});` +
    `local _sn=${sc("string")};local _dn=${sd};` +
    `local _ok,_st=pcall(function() local g=rawget(_G,_sn);return g and g[_dn] end);` +
    `if _ok and type(_st)=="function" then ` +
    `local _ok2,_r=pcall(_st,function() end);` +
    `if _ok2 and type(_r)=="string" then ${t5}=bit32.bxor(${t5},0x41) ` +
    `elseif _ok2 then ${t5}=bit32.bxor(${t5},0x096C6A58) ` +
    `else ${t5}=bit32.bxor(${t5},0x41) end ` +
    `else ${t5}=bit32.bxor(${t5},0x41) end;` +
    `${o}=bit32.bxor(${o},${t5});${t5}=nil;_sn=nil;_dn=nil;end`;

  // Site 6 (Phase 28): getfenv — absent/normal fn → +0x2C; weird type → poison
  const gf = sc("getfenv");
  const siteFenv =
    `do local ${t6}=bit32.bxor(0x61E,${plan.cFenv >>> 0});` +
    `local _gn=${gf};` +
    `local _ok,_gf=pcall(function() local g=rawget(_G,_gn);if g~=nil then return g end;return getfenv end);` +
    `if _ok and type(_gf)=="function" then ` +
    `local _ok2,_ev=pcall(_gf,0);` +
    `if _ok2 and type(_ev)=="table" then ${t6}=bit32.band(${t6}+0x2C,0xFFFFFFFF) ` +
    `elseif not _ok2 then ${t6}=bit32.band(${t6}+0x2C,0xFFFFFFFF) ` +
    `else ${t6}=bit32.bxor(${t6},0x9216BE6B) end ` +
    `elseif _ok and _gf~=nil and type(_gf)~="function" then ${t6}=bit32.bxor(${t6},0x9216BE6B) ` +
    `else ${t6}=bit32.band(${t6}+0x2C,0xFFFFFFFF) end;` +
    `${o}=bit32.band(${o}+${t6},0xFFFFFFFF);` +
    `if ${o}==0 then ${o}=1 end;${t6}=nil;_gn=nil;end`;

  // Site 7 (Phase 29 anti-logger): tostring — absent/normal string result → 0x53;
  // hooked returning non-string for a number → poison. Scrub probe temps.
  const ts = sc("tostring");
  const siteTostr =
    `do local ${t7}=bit32.bxor(0x7057,${plan.cTostr >>> 0});` +
    `local _tn=${ts};` +
    `local _ok,_tf=pcall(function() local g=rawget(_G,_tn);if g~=nil then return g end;return tostring end);` +
    `if _ok and type(_tf)=="function" then ` +
    `local _ok2,_r=pcall(_tf,1);` +
    `if _ok2 and type(_r)=="string" then ${t7}=bit32.bxor(${t7},0x53);_r=nil ` +
    `elseif _ok2 then ${t7}=bit32.bxor(${t7},0x846F0FA5) ` +
    `else ${t7}=bit32.bxor(${t7},0x53) end ` +
    `elseif _ok and _tf~=nil and type(_tf)~="function" then ${t7}=bit32.bxor(${t7},0x846F0FA5) ` +
    `else ${t7}=bit32.bxor(${t7},0x53) end;` +
    `${o}=bit32.bxor(${o},${t7});${t7}=nil;_tn=nil;_tf=nil;end`;

  // Site 8 (Phase 29 anti-logger): print — type-check ONLY (never call with data).
  // Absent or function → +0x70; weird type → poison.
  const pn = sc("print");
  const sitePrint =
    `do local ${t8}=bit32.bxor(0x9417,${plan.cPrint >>> 0});` +
    `local _pn=${pn};` +
    `local _ok,_pf=pcall(function() local g=rawget(_G,_pn);if g~=nil then return g end;return print end);` +
    `if _ok and type(_pf)=="function" then ${t8}=bit32.band(${t8}+0x70,0xFFFFFFFF) ` +
    `elseif _ok and _pf~=nil and type(_pf)~="function" then ${t8}=bit32.bxor(${t8},0x4EF33256) ` +
    `else ${t8}=bit32.band(${t8}+0x70,0xFFFFFFFF) end;` +
    `${o}=bit32.band(${o}+${t8},0xFFFFFFFF);` +
    `if ${o}==0 then ${o}=1 end;${t8}=nil;_pn=nil;_pf=nil;end`;

  // Site 9 (Phase 31 anti-dump/logger): debug.info — absent/normal short source → 0x1F;
  // hooked returning dump-like source (newline / long) or non-string → poison.
  const dnInfo = sc("debug");
  const inInfo = sc("info");
  const siteInfo =
    `do local ${t9}=bit32.bxor(0x1AF0,${plan.cInfo >>> 0});` +
    `local _dn=${dnInfo};local _in=${inInfo};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _inf=_d[_in];` +
    `if type(_inf)=="function" then ` +
    `local _ok2,_r=pcall(_inf,function() end,"s");` +
    `if _ok2 and type(_r)=="string" then ` +
    `if #_r>80 or string.find(_r,"\\n",1,true) then ${t9}=bit32.bxor(${t9},0x2BA7B71A) ` +
    `else ${t9}=bit32.bxor(${t9},0x1F) end;_r=nil ` +
    `elseif _ok2 then ${t9}=bit32.bxor(${t9},0x2BA7B71A) ` +
    `else ${t9}=bit32.bxor(${t9},0x1F) end ` +
    `elseif _inf~=nil and type(_inf)~="function" then ${t9}=bit32.bxor(${t9},0x2BA7B71A) ` +
    `else ${t9}=bit32.bxor(${t9},0x1F) end ` +
    `else ${t9}=bit32.bxor(${t9},0x1F) end;` +
    `${o}=bit32.bxor(${o},${t9});${t9}=nil;_dn=nil;_in=nil;_d=nil;_inf=nil;end`;

  // Site 10 (Phase 33 anti-dump): debug.getupvalue — absent/normal fn → 0x2A;
  // weird type (hooked table/userdata) → poison. Type-check only; never dump upvalues.
  const dnUpv = sc("debug");
  const guUpv = sc("getupvalue");
  const siteUpv =
    `do local ${t10}=bit32.bxor(0x59A1,${plan.cUpv >>> 0});` +
    `local _dn=${dnUpv};local _gu=${guUpv};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _guv=_d[_gu];` +
    `if type(_guv)=="function" then ${t10}=bit32.bxor(${t10},0x2A) ` +
    `elseif _guv~=nil and type(_guv)~="function" then ${t10}=bit32.bxor(${t10},0xDB8BEB2B) ` +
    `else ${t10}=bit32.bxor(${t10},0x2A) end ` +
    `else ${t10}=bit32.bxor(${t10},0x2A) end;` +
    `${o}=bit32.bxor(${o},${t10});${t10}=nil;_dn=nil;_gu=nil;_d=nil;_guv=nil;end`;

  // Site 11 (Phase 34 anti-dump): debug.getlocal — absent/normal fn → +0x3C;
  // weird type (hooked table/userdata) → poison. Type-check only; never dump locals.
  const dnLoc = sc("debug");
  const glLoc = sc("getlocal");
  const siteLoc =
    `do local ${t11}=bit32.bxor(0x10CA,${plan.cLoc >>> 0});` +
    `local _dn=${dnLoc};local _gl=${glLoc};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _glv=_d[_gl];` +
    `if type(_glv)=="function" then ${t11}=bit32.band(${t11}+0x3C,0xFFFFFFFF) ` +
    `elseif _glv~=nil and type(_glv)~="function" then ${t11}=bit32.bxor(${t11},0x5BC83274) ` +
    `else ${t11}=bit32.band(${t11}+0x3C,0xFFFFFFFF) end ` +
    `else ${t11}=bit32.band(${t11}+0x3C,0xFFFFFFFF) end;` +
    `${o}=bit32.band(${o}+${t11},0xFFFFFFFF);` +
    `if ${o}==0 then ${o}=1 end;${t11}=nil;_dn=nil;_gl=nil;_d=nil;_glv=nil;end`;

  // Site 12 (Phase 35 anti-dump): debug.setupvalue — absent/normal fn → XOR 0x4D;
  // weird type (hooked table/userdata) → poison. Type-check only; never mutate upvalues.
  const dnSetup = sc("debug");
  const suSetup = sc("setupvalue");
  const siteSetup =
    `do local ${t12}=bit32.bxor(0x5E70,${plan.cSetup >>> 0});` +
    `local _dn=${dnSetup};local _su=${suSetup};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _suv=_d[_su];` +
    `if type(_suv)=="function" then ${t12}=bit32.bxor(${t12},0x4D) ` +
    `elseif _suv~=nil and type(_suv)~="function" then ${t12}=bit32.bxor(${t12},0x6071CAEF) ` +
    `else ${t12}=bit32.bxor(${t12},0x4D) end ` +
    `else ${t12}=bit32.bxor(${t12},0x4D) end;` +
    `${o}=bit32.bxor(${o},${t12});${t12}=nil;_dn=nil;_su=nil;_d=nil;_suv=nil;end`;

  // Site 13 (Phase 36 anti-dump): debug.setlocal — absent/normal fn → +0x5E;
  // weird type (hooked table/userdata) → poison. Type-check only; never mutate locals.
  const dnSetloc = sc("debug");
  const slSetloc = sc("setlocal");
  const siteSetloc =
    `do local ${t13}=bit32.bxor(0x5E71,${plan.cSetloc >>> 0});` +
    `local _dn=${dnSetloc};local _sl=${slSetloc};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _slv=_d[_sl];` +
    `if type(_slv)=="function" then ${t13}=bit32.band(${t13}+0x5E,0xFFFFFFFF) ` +
    `elseif _slv~=nil and type(_slv)~="function" then ${t13}=bit32.bxor(${t13},0xDA717F1A) ` +
    `else ${t13}=bit32.band(${t13}+0x5E,0xFFFFFFFF) end ` +
    `else ${t13}=bit32.band(${t13}+0x5E,0xFFFFFFFF) end;` +
    `${o}=bit32.band(${o}+${t13},0xFFFFFFFF);` +
    `if ${o}==0 then ${o}=1 end;${t13}=nil;_dn=nil;_sl=nil;_d=nil;_slv=nil;end`;

  // Site 14 (Phase 37 anti-dump): debug.getregistry — absent/normal fn → XOR 0x6F;
  // weird type (hooked table/userdata) → poison. Type-check only; never dump registry.
  const dnReg = sc("debug");
  const grReg = sc("getregistry");
  const siteReg =
    `do local ${t14}=bit32.bxor(0x6E61,${plan.cReg >>> 0});` +
    `local _dn=${dnReg};local _gr=${grReg};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _grv=_d[_gr];` +
    `if type(_grv)=="function" then ${t14}=bit32.bxor(${t14},0x6F) ` +
    `elseif _grv~=nil and type(_grv)~="function" then ${t14}=bit32.bxor(${t14},0xD071EFD8) ` +
    `else ${t14}=bit32.bxor(${t14},0x6F) end ` +
    `else ${t14}=bit32.bxor(${t14},0x6F) end;` +
    `${o}=bit32.bxor(${o},${t14});${t14}=nil;_dn=nil;_gr=nil;_d=nil;_grv=nil;end`;

  // Site 15 (Phase 38 anti-dump): debug.getmetatable — absent/normal fn → ADD 0x81;
  // weird type (hooked table/userdata) → poison. Type-check only; never dump metatables.
  const dnMeta = sc("debug");
  const gmMeta = sc("getmetatable");
  const siteMeta =
    `do local ${t15}=bit32.bxor(0x6D74,${plan.cMeta >>> 0});` +
    `local _dn=${dnMeta};local _gm=${gmMeta};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _gmv=_d[_gm];` +
    `if type(_gmv)=="function" then ${t15}=bit32.band(${t15}+0x81,0xFFFFFFFF) ` +
    `elseif _gmv~=nil and type(_gmv)~="function" then ${t15}=bit32.bxor(${t15},0x6B8C47EF) ` +
    `else ${t15}=bit32.band(${t15}+0x81,0xFFFFFFFF) end ` +
    `else ${t15}=bit32.band(${t15}+0x81,0xFFFFFFFF) end;` +
    `${o}=bit32.band(${o}+${t15},0xFFFFFFFF);` +
    `if ${o}==0 then ${o}=1 end;${t15}=nil;_dn=nil;_gm=nil;_d=nil;_gmv=nil;end`;

  // Site 16 (Phase 39 anti-dump): debug.setmetatable — absent/normal fn → XOR 0x92;
  // weird type (hooked table/userdata) → poison. Type-check only; never set metatables.
  const dnSetmeta = sc("debug");
  const smMeta = sc("setmetatable");
  const siteSetmeta =
    `do local ${t16}=bit32.bxor(0x736D,${plan.cSetmeta >>> 0});` +
    `local _dn=${dnSetmeta};local _sm=${smMeta};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _smv=_d[_sm];` +
    `if type(_smv)=="function" then ${t16}=bit32.bxor(${t16},0x92) ` +
    `elseif _smv~=nil and type(_smv)~="function" then ${t16}=bit32.bxor(${t16},0x8E66E29A) ` +
    `else ${t16}=bit32.bxor(${t16},0x92) end ` +
    `else ${t16}=bit32.bxor(${t16},0x92) end;` +
    `${o}=bit32.bxor(${o},${t16});${t16}=nil;_dn=nil;_sm=nil;_d=nil;_smv=nil;end`;

  // Site 17 (Phase 40 anti-dump): debug.traceback — absent/normal fn → XOR 0xA3;
  // weird type (hooked table/userdata) → poison. Type-check only; never dump stacks.
  const dnTrace = sc("debug");
  const tbTrace = sc("traceback");
  const siteTrace =
    `do local ${t17}=bit32.bxor(0x7472,${plan.cTrace >>> 0});` +
    `local _dn=${dnTrace};local _tb=${tbTrace};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _tbv=_d[_tb];` +
    `if type(_tbv)=="function" then ${t17}=bit32.bxor(${t17},0xA3) ` +
    `elseif _tbv~=nil and type(_tbv)~="function" then ${t17}=bit32.bxor(${t17},0xFDC169BF) ` +
    `else ${t17}=bit32.bxor(${t17},0xA3) end ` +
    `else ${t17}=bit32.bxor(${t17},0xA3) end;` +
    `${o}=bit32.bxor(${o},${t17});${t17}=nil;_dn=nil;_tb=nil;_d=nil;_tbv=nil;end`;

  // Site 18 (Phase 41 anti-dump): debug.sethook — absent/normal fn → XOR 0xB4;
  // weird type (hooked table/userdata) → poison. Type-check only; never install hooks.
  const dnSethook = sc("debug");
  const shSethook = sc("sethook");
  const siteSethook =
    `do local ${t18}=bit32.bxor(0x7368,${plan.cSethook >>> 0});` +
    `local _dn=${dnSethook};local _sh=${shSethook};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _shv=_d[_sh];` +
    `if type(_shv)=="function" then ${t18}=bit32.bxor(${t18},0xB4) ` +
    `elseif _shv~=nil and type(_shv)~="function" then ${t18}=bit32.bxor(${t18},0xD80499FD) ` +
    `else ${t18}=bit32.bxor(${t18},0xB4) end ` +
    `else ${t18}=bit32.bxor(${t18},0xB4) end;` +
    `${o}=bit32.bxor(${o},${t18});${t18}=nil;_dn=nil;_sh=nil;_d=nil;_shv=nil;end`;

  // Site 19 (Phase 42 anti-dump): debug.gethook — absent/normal fn → XOR 0xC5;
  // weird type (hooked table/userdata) → poison. Type-check only; never read hooks.
  const dnGethook = sc("debug");
  const ghGethook = sc("gethook");
  const siteGethook =
    `do local ${t19}=bit32.bxor(0x6768,${plan.cGethook >>> 0});` +
    `local _dn=${dnGethook};local _gh=${ghGethook};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _ghv=_d[_gh];` +
    `if type(_ghv)=="function" then ${t19}=bit32.bxor(${t19},0xC5) ` +
    `elseif _ghv~=nil and type(_ghv)~="function" then ${t19}=bit32.bxor(${t19},0x3E681D7A) ` +
    `else ${t19}=bit32.bxor(${t19},0xC5) end ` +
    `else ${t19}=bit32.bxor(${t19},0xC5) end;` +
    `${o}=bit32.bxor(${o},${t19});${t19}=nil;_dn=nil;_gh=nil;_d=nil;_ghv=nil;end`;

  // Site 20 (Phase 43 anti-dump): debug.getinfo — absent/normal fn → XOR 0xD6;
  // weird type (hooked table/userdata) → poison. Type-check only; never call getinfo.
  const dnGetinfo = sc("debug");
  const giGetinfo = sc("getinfo");
  const siteGetinfo =
    `do local ${t20}=bit32.bxor(0x6769,${plan.cGetinfo >>> 0});` +
    `local _dn=${dnGetinfo};local _gi=${giGetinfo};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _giv=_d[_gi];` +
    `if type(_giv)=="function" then ${t20}=bit32.bxor(${t20},0xD6) ` +
    `elseif _giv~=nil and type(_giv)~="function" then ${t20}=bit32.bxor(${t20},0x2BA7B71A) ` +
    `else ${t20}=bit32.bxor(${t20},0xD6) end ` +
    `else ${t20}=bit32.bxor(${t20},0xD6) end;` +
    `${o}=bit32.bxor(${o},${t20});${t20}=nil;_dn=nil;_gi=nil;_d=nil;_giv=nil;end`;

  // Site 21 (Phase 44 anti-dump): debug.upvalueid — absent/normal fn → XOR 0xE7;
  // weird type (hooked table/userdata) → poison. Type-check only; never call upvalueid.
  const dnUpvid = sc("debug");
  const uiUpvid = sc("upvalueid");
  const siteUpvid =
    `do local ${t21}=bit32.bxor(0x7576,${plan.cUpvid >>> 0});` +
    `local _dn=${dnUpvid};local _ui=${uiUpvid};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _uiv=_d[_ui];` +
    `if type(_uiv)=="function" then ${t21}=bit32.bxor(${t21},0xE7) ` +
    `elseif _uiv~=nil and type(_uiv)~="function" then ${t21}=bit32.bxor(${t21},0xFDD2DB7C) ` +
    `else ${t21}=bit32.bxor(${t21},0xE7) end ` +
    `else ${t21}=bit32.bxor(${t21},0xE7) end;` +
    `${o}=bit32.bxor(${o},${t21});${t21}=nil;_dn=nil;_ui=nil;_d=nil;_uiv=nil;end`;

  // Site 22 (Phase 45 anti-dump): debug.upvaluejoin — absent/normal fn → XOR 0xF8;
  // weird type (hooked table/userdata) → poison. Type-check only; never call upvaluejoin.
  const dnUpvjoin = sc("debug");
  const ujUpvjoin = sc("upvaluejoin");
  const siteUpvjoin =
    `do local ${t22}=bit32.bxor(0x756a,${plan.cUpvjoin >>> 0});` +
    `local _dn=${dnUpvjoin};local _uj=${ujUpvjoin};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _ujv=_d[_uj];` +
    `if type(_ujv)=="function" then ${t22}=bit32.bxor(${t22},0xF8) ` +
    `elseif _ujv~=nil and type(_ujv)~="function" then ${t22}=bit32.bxor(${t22},0xE9DB0AC5) ` +
    `else ${t22}=bit32.bxor(${t22},0xF8) end ` +
    `else ${t22}=bit32.bxor(${t22},0xF8) end;` +
    `${o}=bit32.bxor(${o},${t22});${t22}=nil;_dn=nil;_uj=nil;_d=nil;_ujv=nil;end`;

  // Site 23 (Phase 46 anti-dump): debug.getuservalue — absent/normal fn → XOR 0x09;
  // weird type (hooked table/userdata) → poison. Type-check only; never call getuservalue.
  const dnGetuv = sc("debug");
  const guGetuv = sc("getuservalue");
  const siteGetuv =
    `do local ${t23}=bit32.bxor(0x6775,${plan.cGetuv >>> 0});` +
    `local _dn=${dnGetuv};local _gu=${guGetuv};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _guv=_d[_gu];` +
    `if type(_guv)=="function" then ${t23}=bit32.bxor(${t23},0x09) ` +
    `elseif _guv~=nil and type(_guv)~="function" then ${t23}=bit32.bxor(${t23},0x3147B558) ` +
    `else ${t23}=bit32.bxor(${t23},0x09) end ` +
    `else ${t23}=bit32.bxor(${t23},0x09) end;` +
    `${o}=bit32.bxor(${o},${t23});${t23}=nil;_dn=nil;_gu=nil;_d=nil;_guv=nil;end`;

  // Site 24 (Phase 47 anti-dump): debug.setuservalue — absent/normal fn → XOR 0x1A;
  // weird type (hooked table/userdata) → poison. Type-check only; never call setuservalue.
  const dnSetuv = sc("debug");
  const suSetuv = sc("setuservalue");
  const siteSetuv =
    `do local ${t24}=bit32.bxor(0x7375,${plan.cSetuv >>> 0});` +
    `local _dn=${dnSetuv};local _su=${suSetuv};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _suv=_d[_su];` +
    `if type(_suv)=="function" then ${t24}=bit32.bxor(${t24},0x1A) ` +
    `elseif _suv~=nil and type(_suv)~="function" then ${t24}=bit32.bxor(${t24},0x3C7B7C3C) ` +
    `else ${t24}=bit32.bxor(${t24},0x1A) end ` +
    `else ${t24}=bit32.bxor(${t24},0x1A) end;` +
    `${o}=bit32.bxor(${o},${t24});${t24}=nil;_dn=nil;_su=nil;_d=nil;_suv=nil;end`;

  // Site 25 (Phase 48 anti-dump): debug.getfenv — absent/normal fn → XOR 0x1B;
  // weird type (hooked table/userdata) → poison. Type-check only; never call getfenv.
  const dnDbgFenv = sc("debug");
  const gfDbgFenv = sc("getfenv");
  const siteDbgFenv =
    `do local ${t25}=bit32.bxor(0x6467,${plan.cDbgFenv >>> 0});` +
    `local _dn=${dnDbgFenv};local _gf=${gfDbgFenv};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _gfv=_d[_gf];` +
    `if type(_gfv)=="function" then ${t25}=bit32.bxor(${t25},0x1B) ` +
    `elseif _gfv~=nil and type(_gfv)~="function" then ${t25}=bit32.bxor(${t25},0xFDF68B9E) ` +
    `else ${t25}=bit32.bxor(${t25},0x1B) end ` +
    `else ${t25}=bit32.bxor(${t25},0x1B) end;` +
    `${o}=bit32.bxor(${o},${t25});${t25}=nil;_dn=nil;_gf=nil;_d=nil;_gfv=nil;end`;

  // Site 26 (Phase 49 anti-dump): debug.setfenv — absent/normal fn → XOR 0x1C;
  // weird type (hooked table/userdata) → poison. Type-check only; never call setfenv.
  const dnDbgSetfenv = sc("debug");
  const sfDbgSetfenv = sc("setfenv");
  const siteDbgSetfenv =
    `do local ${t26}=bit32.bxor(0x7366,${plan.cDbgSetfenv >>> 0});` +
    `local _dn=${dnDbgSetfenv};local _sf=${sfDbgSetfenv};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _sfv=_d[_sf];` +
    `if type(_sfv)=="function" then ${t26}=bit32.bxor(${t26},0x1C) ` +
    `elseif _sfv~=nil and type(_sfv)~="function" then ${t26}=bit32.bxor(${t26},0xD123E722) ` +
    `else ${t26}=bit32.bxor(${t26},0x1C) end ` +
    `else ${t26}=bit32.bxor(${t26},0x1C) end;` +
    `${o}=bit32.bxor(${o},${t26});${t26}=nil;_dn=nil;_sf=nil;_d=nil;_sfv=nil;end`;

  // Site 27 (Phase 50 anti-dump): debug.debug — absent/normal fn → XOR 0x1D;
  // weird type (hooked table/userdata) → poison. Type-check only; never call debug.debug.
  const dnDbgDebug = sc("debug");
  const ddDbgDebug = sc("debug");
  const siteDbgDebug =
    `do local ${t27}=bit32.bxor(0x6464,${plan.cDbgDebug >>> 0});` +
    `local _dn=${dnDbgDebug};local _dd=${ddDbgDebug};` +
    `local _ok,_d=pcall(function() local g=rawget(_G,_dn);if g~=nil then return g end;return debug end);` +
    `if _ok and type(_d)=="table" then ` +
    `local _ddv=_d[_dd];` +
    `if type(_ddv)=="function" then ${t27}=bit32.bxor(${t27},0x1D) ` +
    `elseif _ddv~=nil and type(_ddv)~="function" then ${t27}=bit32.bxor(${t27},0xFA7BE885) ` +
    `else ${t27}=bit32.bxor(${t27},0x1D) end ` +
    `else ${t27}=bit32.bxor(${t27},0x1D) end;` +
    `${o}=bit32.bxor(${o},${t27});${t27}=nil;_dn=nil;_dd=nil;_d=nil;_ddv=nil;end`;

  return [
    siteBit,
    siteShape,
    siteDbg,
    siteClock,
    siteDump,
    siteFenv,
    siteTostr,
    sitePrint,
    siteInfo,
    siteUpv,
    siteLoc,
    siteSetup,
    siteSetloc,
    siteReg,
    siteMeta,
    siteSetmeta,
    siteTrace,
    siteSethook,
    siteGethook,
    siteGetinfo,
    siteUpvid,
    siteUpvjoin,
    siteGetuv,
    siteSetuv,
    siteDbgFenv,
    siteDbgSetfenv,
    siteDbgDebug,
  ];
}

/** Mix inner-AT contribution into a salt/seed (uint32). */
export function mixWithInnerAt(salt: number, iat: number): number {
  return (salt ^ iat) >>> 0;
}
