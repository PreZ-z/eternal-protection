/**
 * Phase 67/74/75 — anti-devirtualizer / anti-lifter / anti-analyzer AT
 *
 * Public Luraph unwraps census the dispatch loop with debug.sethook / gethook,
 * or swap stdlib (string.dump / table.insert / string.byte / math.floor) for
 * logging Lua wrappers. These probes poison iat. Skip-if-API-missing is
 * healthy (CLI / no debug). ZERO Kick, ZERO freeze.
 *
 * Phase 75 adds coroutine wrap/create/resume, rawget/rawset/select, and
 * type/typeof linedefined so a lifter or analyzer that swaps those C
 * builtins for Lua shims also poisons the mill. Buried in the VIP Intense
 * table — never on the outer hull.
 *
 * Never spell debug/sethook/gethook/getinfo/dump as identifiers.
 */

import { decimalGlobal, decimalIndex } from "./custom-strings.js";

export type AntiDevirtPlan = {
  mix: number[];
  residue: number;
};

export type AntiDevirtRng = () => number;

/** Split at emit so 0x0BADF00D never appears as a literal. */
const POISON = 0x51edc001;

export function createAntiDevirtPlan(rng: AntiDevirtRng): AntiDevirtPlan {
  const mix: number[] = [];
  for (let i = 0; i < 12; i++) mix.push((1 + Math.floor(rng() * 0xfffffffe)) >>> 0);
  let residue = 0;
  for (const m of mix) residue = (residue ^ m) >>> 0;
  return { mix, residue: residue === 0 ? 1 : residue };
}

export function expectedAntiDevirtContrib(plan: AntiDevirtPlan): number {
  let x = 0;
  for (const m of mixSafe(plan)) x = (x + (m >>> 0)) >>> 0;
  return x;
}

function mixSafe(plan: AntiDevirtPlan): number[] {
  return plan.mix.length >= 12 ? plan.mix : [...plan.mix, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1].slice(0, 12);
}

function poisonAdd(mix: number): string {
  const a = ((mix >>> 0) % 0x0fff) + 1;
  const b = (POISON - a) >>> 0;
  return `_c=_c+(${a}+${b})`;
}

function site(body: string, mix: number, iatName: string): string {
  const m = mix >>> 0;
  return (
    `do local _c=${m};` +
    `pcall(function() ${body} end);` +
    `${iatName}=(${iatName}+_c)%4294967296 end`
  );
}

/**
 * Five probes:
 *  0 sethook is a Lua function (linedefined>0) — tracer wrapped it
 *  1 gethook returns a live hook function we did not install
 *  2 debug.getinfo(pcall).what==Lua — C builtin looks Lua
 *  3 string.dump wrapped (linedefined>0) or dump(pcall) succeeds (C dump errors)
 *  4 table.insert / string.byte / math.floor identity — getinfo.what==Lua means swapped
 *
 * Missing library: pcall no-ops, residue stays mix (healthy).
 */
export function emitAntiDevirtSites(plan: AntiDevirtPlan, iatName: string): string[] {
  const g = (n: string) => decimalGlobal(n);
  const f = (o: string, n: string) => decimalIndex(o, n);
  const ty = g("type");
  const mix = mixSafe(plan);
  return [
    site(
      `local d=${g("debug")};if ${ty}(d)~="table" then return end;` +
        `local sh=${f("d", "sethook")};if ${ty}(sh)~="function" then return end;` +
        `local inf=${f("d", "getinfo")} or ${f("d", "info")};if ${ty}(inf)~="function" then return end;` +
        `local ok,r=pcall(inf,sh,"S");` +
        `if (not ok) or r==nil then ok,r=pcall(inf,sh,"s") end;` +
        `if ok and ${ty}(r)=="table" then ` +
        `if ${ty}(${f("r", "linedefined")})=="number" and ${f("r", "linedefined")}>0 then ${poisonAdd(mix[0]!)} end ` +
        `elseif ok and ${ty}(r)=="string" then ` +
        `if r~="[C]" and r~="=[C]" then ${poisonAdd(mix[0]!)} end end`,
      mix[0]!,
      iatName
    ),
    site(
      `local d=${g("debug")};if ${ty}(d)~="table" then return end;` +
        `local gh=${f("d", "gethook")};if ${ty}(gh)~="function" then return end;` +
        `local ok,h=pcall(gh);` +
        `if ok and ${ty}(h)=="function" then ${poisonAdd(mix[1]!)} end`,
      mix[1]!,
      iatName
    ),
    site(
      `local d=${g("debug")};if ${ty}(d)~="table" then return end;` +
        `local inf=${f("d", "getinfo")} or ${f("d", "info")};if ${ty}(inf)~="function" then return end;` +
        `local ok,r=pcall(inf,pcall,"S");` +
        `if ok and ${ty}(r)=="table" and ${ty}(${f("r", "what")})=="string" and ${f("r", "what")}=="Lua" then ${poisonAdd(mix[2]!)} end`,
      mix[2]!,
      iatName
    ),
    site(
      `local S=${g("string")};if ${ty}(S)~="table" then return end;` +
        `local _sd=${f("S", "dump")};if ${ty}(_sd)~="function" then return end;` +
        `local d=${g("debug")};local inf=nil;` +
        `if ${ty}(d)=="table" then inf=${f("d", "getinfo")} or ${f("d", "info")} end;` +
        `if ${ty}(inf)=="function" then ` +
        `local ok,r=pcall(inf,_sd,"S");` +
        `if (not ok) or r==nil then ok,r=pcall(inf,_sd,"s") end;` +
        `if ok and ${ty}(r)=="table" and ${ty}(${f("r", "linedefined")})=="number" and ${f("r", "linedefined")}>0 then ${poisonAdd(mix[3]!)} end ` +
        `end;` +
        `local okd=pcall(_sd,pcall);if okd then ${poisonAdd(mix[3]!)} end`,
      mix[3]!,
      iatName
    ),
    site(
      `local d=${g("debug")};if ${ty}(d)~="table" then return end;` +
        `local inf=${f("d", "getinfo")} or ${f("d", "info")};if ${ty}(inf)~="function" then return end;` +
        `local function _id(fn)` +
        `if ${ty}(fn)~="function" then return end;` +
        `local ok,r=pcall(inf,fn,"S");` +
        `if (not ok) or r==nil then ok,r=pcall(inf,fn,"s") end;` +
        `if ok and ${ty}(r)=="table" then ` +
        `if ${ty}(${f("r", "what")})=="string" and ${f("r", "what")}=="Lua" then ${poisonAdd(mix[4]!)} end;` +
        `if ${ty}(${f("r", "linedefined")})=="number" and ${f("r", "linedefined")}>0 then ${poisonAdd(mix[4]!)} end ` +
        `end ` +
        `end;` +
        `local T=${g("table")};local S=${g("string")};local M=${g("math")};` +
        `if ${ty}(T)=="table" then _id(${f("T", "insert")}) end;` +
        `if ${ty}(S)=="table" then _id(${f("S", "byte")}) end;` +
        `if ${ty}(M)=="table" then _id(${f("M", "floor")}) end`,
      mix[4]!,
      iatName
    ),
    site(
      `local d=${g("debug")};if ${ty}(d)~="table" then return end;` +
        `local inf=${f("d", "getinfo")} or ${f("d", "info")};if ${ty}(inf)~="function" then return end;` +
        `local C=${g("coroutine")};if ${ty}(C)~="table" then return end;` +
        `local function _id(fn)` +
        `if ${ty}(fn)~="function" then return end;` +
        `local ok,r=pcall(inf,fn,"S");` +
        `if (not ok) or r==nil then ok,r=pcall(inf,fn,"s") end;` +
        `if ok and ${ty}(r)=="table" then ` +
        `if ${ty}(${f("r", "what")})=="string" and ${f("r", "what")}=="Lua" then ${poisonAdd(mix[5]!)} end;` +
        `if ${ty}(${f("r", "linedefined")})=="number" and ${f("r", "linedefined")}>0 then ${poisonAdd(mix[5]!)} end end end;` +
        `_id(${f("C", "wrap")});_id(${f("C", "create")});_id(${f("C", "resume")})`,
      mix[5]!,
      iatName
    ),
    site(
      `local d=${g("debug")};if ${ty}(d)~="table" then return end;` +
        `local inf=${f("d", "getinfo")} or ${f("d", "info")};if ${ty}(inf)~="function" then return end;` +
        `local function _id(fn)` +
        `if ${ty}(fn)~="function" then return end;` +
        `local ok,r=pcall(inf,fn,"S");` +
        `if (not ok) or r==nil then ok,r=pcall(inf,fn,"s") end;` +
        `if ok and ${ty}(r)=="table" then ` +
        `if ${ty}(${f("r", "what")})=="string" and ${f("r", "what")}=="Lua" then ${poisonAdd(mix[6]!)} end;` +
        `if ${ty}(${f("r", "linedefined")})=="number" and ${f("r", "linedefined")}>0 then ${poisonAdd(mix[6]!)} end end end;` +
        `_id(${g("rawget")});_id(${g("rawset")});_id(${g("rawequal")});_id(${g("select")})`,
      mix[6]!,
      iatName
    ),
    site(
      `local d=${g("debug")};if ${ty}(d)~="table" then return end;` +
        `local inf=${f("d", "getinfo")} or ${f("d", "info")};if ${ty}(inf)~="function" then return end;` +
        `local tyf=${g("type")};local ok,r=pcall(inf,tyf,"S");` +
        `if (not ok) or r==nil then ok,r=pcall(inf,tyf,"s") end;` +
        `if ok and ${ty}(r)=="table" then ` +
        `if ${ty}(${f("r", "what")})=="string" and ${f("r", "what")}=="Lua" then ${poisonAdd(mix[7]!)} end;` +
        `if ${ty}(${f("r", "linedefined")})=="number" and ${f("r", "linedefined")}>0 then ${poisonAdd(mix[7]!)} end end;` +
        `local tf=${g("typeof")};if ${ty}(tf)=="function" then ` +
        `local ok2,r2=pcall(inf,tf,"S");` +
        `if ok2 and ${ty}(r2)=="table" and ${ty}(${f("r2", "linedefined")})=="number" and ${f("r2", "linedefined")}>0 then ${poisonAdd(mix[7]!)} end end`,
      mix[7]!,
      iatName
    ),
    site(
      `local d=${g("debug")};if ${ty}(d)~="table" then return end;` +
        `local inf=${f("d", "getinfo")} or ${f("d", "info")};if ${ty}(inf)~="function" then return end;` +
        `local function _id(fn)` +
        `if ${ty}(fn)~="function" then return end;` +
        `local ok,r=pcall(inf,fn,"S");` +
        `if (not ok) or r==nil then ok,r=pcall(inf,fn,"s") end;` +
        `if ok and ${ty}(r)=="table" then ` +
        `if ${ty}(${f("r", "what")})=="string" and ${f("r", "what")}=="Lua" then ${poisonAdd(mix[8]!)} end;` +
        `if ${ty}(${f("r", "linedefined")})=="number" and ${f("r", "linedefined")}>0 then ${poisonAdd(mix[8]!)} end end end;` +
        `_id(${g("getmetatable")});_id(${g("setmetatable")})`,
      mix[8]!,
      iatName
    ),
    site(
      `local d=${g("debug")};if ${ty}(d)~="table" then return end;` +
        `local inf=${f("d", "getinfo")} or ${f("d", "info")};if ${ty}(inf)~="function" then return end;` +
        `local function _id(fn)` +
        `if ${ty}(fn)~="function" then return end;` +
        `local ok,r=pcall(inf,fn,"S");` +
        `if (not ok) or r==nil then ok,r=pcall(inf,fn,"s") end;` +
        `if ok and ${ty}(r)=="table" then ` +
        `if ${ty}(${f("r", "what")})=="string" and ${f("r", "what")}=="Lua" then ${poisonAdd(mix[9]!)} end;` +
        `if ${ty}(${f("r", "linedefined")})=="number" and ${f("r", "linedefined")}>0 then ${poisonAdd(mix[9]!)} end end end;` +
        `_id(${g("tostring")});_id(${g("tonumber")})`,
      mix[9]!,
      iatName
    ),
    site(
      `local d=${g("debug")};if ${ty}(d)~="table" then return end;` +
        `local inf=${f("d", "getinfo")} or ${f("d", "info")};if ${ty}(inf)~="function" then return end;` +
        `local function _id(fn)` +
        `if ${ty}(fn)~="function" then return end;` +
        `local ok,r=pcall(inf,fn,"S");` +
        `if (not ok) or r==nil then ok,r=pcall(inf,fn,"s") end;` +
        `if ok and ${ty}(r)=="table" then ` +
        `if ${ty}(${f("r", "what")})=="string" and ${f("r", "what")}=="Lua" then ${poisonAdd(mix[10]!)} end;` +
        `if ${ty}(${f("r", "linedefined")})=="number" and ${f("r", "linedefined")}>0 then ${poisonAdd(mix[10]!)} end end end;` +
        `_id(${g("next")});_id(${g("pairs")});_id(${g("ipairs")})`,
      mix[10]!,
      iatName
    ),
    site(
      `local d=${g("debug")};if ${ty}(d)~="table" then return end;` +
        `local inf=${f("d", "getinfo")} or ${f("d", "info")};if ${ty}(inf)~="function" then return end;` +
        `local function _id(fn)` +
        `if ${ty}(fn)~="function" then return end;` +
        `local ok,r=pcall(inf,fn,"S");` +
        `if (not ok) or r==nil then ok,r=pcall(inf,fn,"s") end;` +
        `if ok and ${ty}(r)=="table" then ` +
        `if ${ty}(${f("r", "what")})=="string" and ${f("r", "what")}=="Lua" then ${poisonAdd(mix[11]!)} end;` +
        `if ${ty}(${f("r", "linedefined")})=="number" and ${f("r", "linedefined")}>0 then ${poisonAdd(mix[11]!)} end end end;` +
        `_id(${g("xpcall")});_id(${g("unpack")});_id(${g("newproxy")})`,
      mix[11]!,
      iatName
    ),
  ];
}
