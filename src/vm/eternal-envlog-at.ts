/**
 * Env-logger anti-tamper (Phase 54)
 *
 * The old print/tostring sites treated "it's a function" as healthy, so a Lua
 * wrapper or _ENV __index stub walked through. These probes fire on the
 * shapes that actually log:
 *
 *   1. ghost global non-nil        — stub-everything / httplog2 spies
 *   2. _ENV metatable __index fn   — log-only and stub loggers
 *   3. print linedefined>0 / what=Lua / source not [C]
 *   4. debug.getupvalue(print,1) is a string (captured oldPrint)
 *   5. iscclosure(print) ~= iscclosure(type), or iscclosure(fn()end)==true
 *   6. hashed marker names (PEAK_OK, httplog2, EnvLogger, …)
 *   7. ghost table with #==4321    — httplog2 spy signature
 *   8. islclosure(print)==true
 *   9. getrenv().print ~= print (newcclosure cloak; skip if getrenv absent)
 *  10. warn/error linedefined>0 / what==Lua — same cloak on the other log sinks
 *
 * Clean Roblox / CLI: every probe takes the "good" contrib. A logger that
 * wants to keep working has to stop being a logger (return nil for unknown
 * names, not use a function __index, not wrap print as Lua).
 *
 * Residue lattice-folds into inner-AT → Weave/Tide/mac. Skip/patch garbles
 * keys. ZERO plaintext slogans. Marker names are decimal-escaped.
 */

import { decimalEscLiteral, decimalGlobal, decimalIndex, buryAtIdents } from "./custom-strings.js";
import { latticeMix, wrapAtSite, AT_WRAP_COUNT, emitSplitDec, type AtWrapStyle } from "./eternal-poly-at.js";
import { emitCffMachine, emitDecoyBlock, rngFromSeed } from "./cff-state-machine.js";
import { emitMixLit } from "./eternal-cipher.js";

export type EnvlogRng = () => number;

const POISON = 0x51edc001;

const MARKERS = [
  "PEAK_OK",
  "ED_DUMPER",
  "httplog2",
  "EnvLogger",
  "HttpSpy",
  "__ENV2_HOOK_0",
];

export type EnvlogAtPlan = {
  ghost: string;
  ghostLen: string;
  mix: number[];
  order: number[];
  wrap: AtWrapStyle;
  latK: number;
  latRot: number;
  residue: number;
  outerExpect: number;
};

function u32(n: number): number {
  return n >>> 0;
}

function mkGhost(rng: EnvlogRng, n: number): string {
  const a = "abcdefghjkmnpqrstuvwxyz";
  let s = String.fromCharCode(1, 2);
  for (let i = 0; i < n; i++) s += a[Math.floor(rng() * a.length)]!;
  return s;
}

/** Clean-path contrib per family (logger path xors POISON). */
export function envlogContribs(plan: EnvlogAtPlan): number[] {
  return plan.mix.map((m) => u32(m));
}

export function foldEnvlogLattice(acc: number, plan: EnvlogAtPlan): number {
  const cs = envlogContribs(plan);
  let x = u32(acc);
  for (const idx of plan.order) {
    x = latticeMix(x, cs[idx] ?? 0, plan.latK, plan.latRot);
  }
  return x === 0 ? 1 : x;
}

export function createEnvlogAtPlan(rng: EnvlogRng): EnvlogAtPlan {
  const ghost = mkGhost(rng, 6 + Math.floor(rng() * 3));
  const ghostLen = mkGhost(rng, 6 + Math.floor(rng() * 3));
  const mix: number[] = [];
  for (let i = 0; i < 10; i++) mix.push((1 + Math.floor(rng() * 0xfffffffe)) >>> 0);
  const order = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
  for (let i = order.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const t = order[i]!;
    order[i] = order[j]!;
    order[j] = t;
  }
  const wrap = Math.floor(rng() * AT_WRAP_COUNT) as AtWrapStyle;
  const latK = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const latRot = 1 + Math.floor(rng() * 31);
  const plan: EnvlogAtPlan = {
    ghost,
    ghostLen,
    mix,
    order,
    wrap,
    latK,
    latRot,
    residue: 1,
    outerExpect: 10,
  };
  plan.residue = foldEnvlogLattice(0, plan);
  return plan;
}

function latAssign(out: string, contrib: string, k: number, rot: number): string {
  const r = (rot & 31) || 1;
  return (
    `do local _pc=(${contrib});` +
    `${out}=bit32.bxor(bit32.lrotate(bit32.band(${out}+_pc+${k >>> 0},0xFFFFFFFF),${r}),_pc);end`
  );
}

function envRef(): string {
  return (
    `(function() local e=_ENV;` +
    `if type(e)~="table" then ` +
    `if type(getfenv)=="function" then local ok,r=pcall(getfenv,0);if ok and type(r)=="table" then e=r end;` +
    `if type(e)~="table" then local ok2,r2=pcall(getfenv);if ok2 and type(r2)=="table" then e=r2 end end end;` +
    `if type(e)~="table" then e=_G end end;` +
    `return e end)()`
  );
}

function siteGhost(p: EnvlogAtPlan, o: string): string {
  const g = decimalEscLiteral(p.ghost);
  const m = p.mix[0]! >>> 0;
  return (
    `do local _e=${envRef()};local _g=${g};local _v=nil;` +
    `pcall(function() if type(_e)=="table" then _v=_e[_g] end end);` +
    `local _c=${m};` +
    `if _v~=nil then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteEnvMt(p: EnvlogAtPlan, o: string): string {
  const m = p.mix[1]! >>> 0;
  return (
    `do local _e=${envRef()};local _c=${m};` +
    `local _ok,_mt=pcall(getmetatable,_e);` +
    `if _ok and type(_mt)=="table" and type(_mt.__index)=="function" then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function sitePrintLine(p: EnvlogAtPlan, o: string): string {
  const m = p.mix[2]! >>> 0;
  return (
    `do local _c=${m};` +
    `pcall(function()` +
    `local d=debug;if type(d)~="table" then return end;` +
    `local inf=d.getinfo or d.info;if type(inf)~="function" then return end;` +
    `local ok,r=pcall(inf,print,"S");` +
    `if (not ok) or r==nil then ok,r=pcall(inf,print,"s") end;` +
    `if ok and type(r)=="table" then ` +
    `if type(r.linedefined)=="number" and r.linedefined>0 then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    `if type(r.what)=="string" and #r.what==3 then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    `elseif ok and type(r)=="string" then ` +
    `if r~="[C]" and r~="=[C]" and #r>0 then ` +
    `local ok2,ln=pcall(inf,print,"l");` +
    `if (ok2 and type(ln)=="number" and ln>0) or not string.find(r,"[C]",1,true) then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    `end end end);` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteUpvalue(p: EnvlogAtPlan, o: string): string {
  const m = p.mix[3]! >>> 0;
  return (
    `do local _c=${m};` +
    `pcall(function() local d=debug;if type(d)~="table" or type(d.getupvalue)~="function" then return end;` +
    `local ok,name=pcall(d.getupvalue,print,1);` +
    `if ok and type(name)=="string" then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end end);` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteIsc(p: EnvlogAtPlan, o: string): string {
  const m = p.mix[4]! >>> 0;
  const nm = decimalEscLiteral("iscclosure");
  return (
    `do local _c=${m};` +
    `pcall(function() local _e=${envRef()};local isc=type(_e)=="table" and _e[${nm}];` +
    `if type(isc)~="function" then return end;` +
    `local o1,a=pcall(isc,print);local o2,b=pcall(isc,type);local o3,c=pcall(isc,function() end);` +
    `if o3 and c==true then _c=bit32.bxor(_c,${emitMixLit(POISON)})` +
    `elseif o1 and o2 and a~=b then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end end);` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteMarkers(p: EnvlogAtPlan, o: string): string {
  const m = p.mix[5]! >>> 0;
  const lookups = MARKERS.map((name) => {
    const lit = decimalEscLiteral(name);
    return `pcall(function() local v=_e[${lit}];if v~=nil then _hit=true end end);`;
  }).join("");
  return (
    `do local _c=${m};local _hit=false;local _e=${envRef()};` +
    lookups +
    `if _hit then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteSpyLen(p: EnvlogAtPlan, o: string): string {
  const g = decimalEscLiteral(p.ghostLen);
  const m = p.mix[6]! >>> 0;
  return (
    `do local _c=${m};local _e=${envRef()};` +
    `pcall(function() local v=_e[${g}];local ok,n=pcall(function() return #v end);` +
    `if ok and n==4321 then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end end);` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteIsl(p: EnvlogAtPlan, o: string): string {
  const m = p.mix[7]! >>> 0;
  const nm = decimalEscLiteral("islclosure");
  return (
    `do local _c=${m};` +
    `pcall(function() local _e=${envRef()};local isl=type(_e)=="table" and _e[${nm}];` +
    `if type(isl)~="function" then return end;` +
    `local ok,v=pcall(isl,print);if ok and v==true then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end end);` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteGetrenv(p: EnvlogAtPlan, o: string): string {
  const m = p.mix[8]! >>> 0;
  const nm = decimalEscLiteral("getrenv");
  return (
    `do local _c=${m};` +
    `pcall(function() local _e=${envRef()};local gr=type(_e)=="table" and _e[${nm}];` +
    `if type(gr)~="function" then return end;` +
    `local ok,re=pcall(gr);if (not ok) or type(re)~="table" then return end;` +
    `if type(re.print)=="function" and re.print~=print then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    `if type(re.warn)=="function" and type(warn)=="function" and re.warn~=warn then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    `if type(re.error)=="function" and re.error~=error then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end end);` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteWarnErr(p: EnvlogAtPlan, o: string): string {
  const m = p.mix[9]! >>> 0;
  return (
    `do local _c=${m};` +
    `pcall(function() local d=debug;if type(d)~="table" then return end;` +
    `local inf=d.getinfo or d.info;if type(inf)~="function" then return end;` +
    `local function _chk(fn) if type(fn)~="function" then return end;` +
    `local ok,r=pcall(inf,fn,"S");if (not ok) or r==nil then ok,r=pcall(inf,fn,"s") end;` +
    `if ok and type(r)=="table" then ` +
    `if type(r.linedefined)=="number" and r.linedefined>0 then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    `if type(r.what)=="string" and #r.what==3 then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    `elseif ok and type(r)=="string" and r~="[C]" and r~="=[C]" and #r>0 then ` +
    `local ok2,ln=pcall(inf,fn,"l");` +
    `if (ok2 and type(ln)=="number" and ln>0) or not string.find(r,"[C]",1,true) then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end end end;` +
    `_chk(warn);_chk(error);end);` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

const SITES = [
  siteGhost,
  siteEnvMt,
  sitePrintLine,
  siteUpvalue,
  siteIsc,
  siteMarkers,
  siteSpyLen,
  siteIsl,
  siteGetrenv,
  siteWarnErr,
];

export function emitEnvlogAtSites(plan: EnvlogAtPlan, outName: string): string[] {
  return plan.order.map((idx, i) => {
    const emit = SITES[idx] ?? SITES[0]!;
    const src = emit(plan, outName);
    return wrapAtSite(src, ((plan.wrap + i) % AT_WRAP_COUNT) as AtWrapStyle, i + 3);
  });
}

function outerInc(acc: string, poison: boolean, P: number, form: number): string {
  const ones = ["1", "(2-1)", "(0+1)", "(3-2)", "(4-3)", "(1*1)", "(2*1-1)", "(6-5)", "(8-7)", "(9-8)"];
  const one = ones[form % ones.length]!;
  if (!poison) return `${acc}=${acc}+${one}`;
  return `${acc}=${acc}+${one}+${emitSplitDec(P, form)}`;
}

function keyInc(key: string | undefined, mixv: number, poison: boolean, P: number, form: number): string {
  if (!key) return "";
  const add = emitSplitDec(mixv & 0xffff, form + 2);
  if (!poison) return `;${key}=${key}+${add}`;
  return `;${key}=${key}+${add}+${emitSplitDec(P & 0xffff, form + 6)}`;
}

export function foldOuterKey16(mix: number[]): number {
  let s = 0;
  for (const m of mix) s += m & 0xffff;
  return s >>> 0;
}

/**
 * Bit32-free outer copy — add 1 per healthy probe, add 1+POISON when fired.
 * Used in the Invoke wrapper (must not spell bit32 / string.char on the surface).
 * Phase 62: probe order follows plan.order; bodies sit in a CFF state machine
 * so a dump is not a linear 10-step checklist.
 */
export function emitEnvlogOuterLua(plan: EnvlogAtPlan, accName: string, keyName?: string): string {
  const g = decimalEscLiteral(plan.ghost);
  const g2 = decimalEscLiteral(plan.ghostLen);
  const peak = decimalEscLiteral("PEAK_OK");
  const ed = decimalEscLiteral("ED_DUMPER");
  const http = decimalEscLiteral("httplog2");
  const el = decimalEscLiteral("EnvLogger");
  const iscN = decimalEscLiteral("iscclosure");
  const islN = decimalEscLiteral("islclosure");
  const grN = decimalEscLiteral("getrenv");
  const a = accName;
  const P = POISON >>> 0;
  const bump = (idx: number, poison: boolean): string =>
    outerInc(a, poison, P, idx) + keyInc(keyName, plan.mix[idx] ?? 1, poison, P, idx);
  const spy = ["RemoteSpy", "HttpSpy", "SimpleSpy", "Hydroxide", "saveinstance", "decompile"].map(
    decimalEscLiteral
  );
  const ty = "_ty";
  const pc = "_pc";
  const gi = (n: string) => decimalGlobal(n);
  const fi = (obj: string, n: string) => decimalIndex(obj, n);
  const probes: string[] = [
    `do local _v;${pc}(function() _v=_e[${g}] end);if _v~=nil then ${bump(0, true)} else ${bump(0, false)} end end`,
    `do local ok,mt=${pc}(${gi("getmetatable")},_e);if ok and ${ty}(mt)=="table" and ${ty}(${fi("mt", "__index")})=="function" then ${bump(1, true)} else ${bump(1, false)} end end`,
    `do local bad=false;${pc}(function() local d=${gi("debug")};if ${ty}(d)~="table" then return end;local inf=${fi("d", "getinfo")} or ${fi("d", "info")};if ${ty}(inf)~="function" then return end;` +
      `local pr=${gi("print")};local ok,r=${pc}(inf,pr,"S");if (not ok) or r==nil then ok,r=${pc}(inf,pr,"s") end;` +
      `if ok and ${ty}(r)=="table" then if ${ty}(${fi("r", "linedefined")})=="number" and ${fi("r", "linedefined")}>0 then bad=true end;if ${ty}(${fi("r", "what")})=="string" and #${fi("r", "what")}==3 then bad=true end;` +
      `elseif ok and ${ty}(r)=="string" and r~="[C]" and r~="=[C]" and #r>0 then local ok2,ln=${pc}(inf,pr,"l");if (ok2 and ${ty}(ln)=="number" and ln>0) or not ${fi(gi("string"), "find")}(r,"[C]",1,true) then bad=true end end end);` +
      `if bad then ${bump(2, true)} else ${bump(2, false)} end end`,
    `do local bad=false;${pc}(function() local d=${gi("debug")};if ${ty}(d)=="table" and ${ty}(${fi("d", "getupvalue")})=="function" then local ok,n=${pc}(${fi("d", "getupvalue")},${gi("print")},1);if ok and ${ty}(n)=="string" then bad=true end end end);` +
      `if bad then ${bump(3, true)} else ${bump(3, false)} end end`,
    `do local bad=false;${pc}(function() local isc=_e[${iscN}];if ${ty}(isc)~="function" then return end;` +
      `local o1,a=${pc}(isc,${gi("print")});local o2,b=${pc}(isc,${ty});local o3,c=${pc}(isc,function() end);` +
      `if o3 and c==true then bad=true elseif o1 and o2 and a~=b then bad=true end end);` +
      `if bad then ${bump(4, true)} else ${bump(4, false)} end end`,
    `do local hit=false;${pc}(function() if _e[${peak}]~=nil or _e[${ed}]~=nil or _e[${http}]~=nil or _e[${el}]~=nil then hit=true end;` +
      spy.map((s) => `if ${ty}(_e)=="table" and _e[${s}]~=nil then hit=true end`).join(";") +
      ` end);` +
      `if hit then ${bump(5, true)} else ${bump(5, false)} end end`,
    `do local bad=false;${pc}(function() local v=_e[${g2}];local ok,n=${pc}(function() return #v end);if ok and n==4321 then bad=true end end);` +
      `if bad then ${bump(6, true)} else ${bump(6, false)} end end`,
    `do local bad=false;${pc}(function() local isl=_e[${islN}];if ${ty}(isl)=="function" then local ok,v=${pc}(isl,${gi("print")});if ok and v==true then bad=true end end end);` +
      `if bad then ${bump(7, true)} else ${bump(7, false)} end end`,
    `do local bad=false;${pc}(function() local gr=_e[${grN}];if ${ty}(gr)~="function" then return end;` +
      `local ok,re=${pc}(gr);if (not ok) or ${ty}(re)~="table" then return end;` +
      `if ${ty}(${fi("re", "print")})=="function" and ${fi("re", "print")}~=${gi("print")} then bad=true end;` +
      `if ${ty}(${fi("re", "warn")})=="function" and ${ty}(${gi("warn")})=="function" and ${fi("re", "warn")}~=${gi("warn")} then bad=true end;` +
      `if ${ty}(${fi("re", "error")})=="function" and ${fi("re", "error")}~=${gi("error")} then bad=true end;` +
      `local _nm={${decimalEscLiteral("pcall")},${decimalEscLiteral("tostring")},${decimalEscLiteral("type")},${decimalEscLiteral("error")}};for i=1,#_nm do local n=_nm[i];` +
      `local v1=${gi("rawget")}(_G,n);local v2=${gi("rawget")}(re,n);if v1~=nil and v2~=nil and v1~=v2 then bad=true end end end);` +
      `if bad then ${bump(8, true)} else ${bump(8, false)} end end`,
    `do local bad=false;${pc}(function() local d=${gi("debug")};if ${ty}(d)~="table" then return end;local inf=${fi("d", "getinfo")} or ${fi("d", "info")};if ${ty}(inf)~="function" then return end;` +
      `local function _chk(fn) if ${ty}(fn)~="function" then return end;local ok,r=${pc}(inf,fn,"S");if (not ok) or r==nil then ok,r=${pc}(inf,fn,"s") end;` +
      `if ok and ${ty}(r)=="table" then if ${ty}(${fi("r", "linedefined")})=="number" and ${fi("r", "linedefined")}>0 then bad=true end;if ${ty}(${fi("r", "what")})=="string" and #${fi("r", "what")}==3 then bad=true end;` +
      `elseif ok and ${ty}(r)=="string" and r~="[C]" and r~="=[C]" and #r>0 then local ok2,ln=${pc}(inf,fn,"l");if (ok2 and ${ty}(ln)=="number" and ln>0) or not ${fi(gi("string"), "find")}(r,"[C]",1,true) then bad=true end end end;` +
      `_chk(${gi("warn")});_chk(${gi("error")});end);` +
      `if bad then ${bump(9, true)} else ${bump(9, false)} end end`,
  ];
  const ordered = plan.order.map((idx) => probes[idx] ?? probes[0]!);
  const rng = rngFromSeed((plan.latK ^ (plan.latRot << 8) ^ 0x51e1) >>> 0);
  const decoyN = 2 + Math.floor(rng() * 3);
  const mixed: string[] = [];
  let di = 0;
  for (const p of ordered) {
    if (rng() < 0.45 && di < decoyN) {
      mixed.push(emitDecoyBlock(rng));
      di++;
    }
    mixed.push(p);
  }
  while (di < decoyN) {
    mixed.push(emitDecoyBlock(rng));
    di++;
  }
  const sm = emitCffMachine(rng, mixed, {
    bit32Free: true,
    dead: 2 + Math.floor(rng() * 3),
    style: rng() < 0.5 ? 0 : 2,
    nops: 1 + Math.floor(rng() * 2),
  });
  return buryAtIdents(
    `${accName}=0;` +
    `do local _e=_ENV;` +
    `local ${ty}=${gi("type")};local ${pc}=${gi("pcall")};local _gf=${gi("getfenv")};` +
    `if ${ty}(_e)~="table" then if ${ty}(_gf)=="function" then ${pc}(function() _e=_gf(0)or _gf() end) end;if ${ty}(_e)~="table" then _e=_G end end;` +
    `if (1+0)==1 then ${sm} end` +
    ` end`
  );
}

export const ENVLOG_OUTER_EXPECT = 10;
export const ENVLOG_POISON = POISON;
