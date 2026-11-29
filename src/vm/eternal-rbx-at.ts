/**
 * Roblox integrity AT (Phase 56/57)
 *
 * Lifted from two owner anti-tamper suites (env/meta/stack/physics/hash
 * + fail-closed FAILS probes). Every obfuscation, every tier.
 * Phase 57 folds remaining owner probes into the 16 families:
 * newproxy lock, utf8, RenderStepped, Folder/FindFirstChild, extra mustC,
 * getscripts, UrlEncode.
 *
 * Doctrine: skip-if-API-missing is the *healthy* path (CLI / fengari /
 * non-Roblox). Present + tampered xors POISON into the residue.
 * Crypto-bound on Hostile (lattice → Weave/Tide/mac). Outer Invoke is
 * bit32-free / string.char-free. ZERO Kick, ZERO while-true freeze,
 * ZERO TEST_MODE prints — fail is error() / wrong keys.
 *
 * Anti-hook stays in eternal-envlog-at. Geom/physics 8-law stays in
 * eternal-geom-at. Extra-at / poly-at are on (iat-bound). Inner dump mill
 * is off — dump/stdlib census lives in anti-devirt.
 */

import { decimalEscLiteral, buryAtIdents } from "./custom-strings.js";
import { latticeMix, wrapAtSite, AT_WRAP_COUNT, emitSplitDec, type AtWrapStyle } from "./eternal-poly-at.js";
import { emitCffMachine, emitDecoyBlock, rngFromSeed } from "./cff-state-machine.js";
import { emitMixLit } from "./eternal-cipher.js";

export type RbxAtRng = () => number;

const POISON = 0x51edc001;
export const RBX_FAMILY_COUNT = 16;
export const RBX_OUTER_EXPECT = 16;

export type RbxAtPlan = {
  seed: number;
  ghost: string;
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

function mustCName(p: RbxAtPlan): string {
  return `_q${((p.seed ^ 0x6d43) >>> 4).toString(16)}`;
}

function mkGhost(rng: RbxAtRng): string {
  const a = "abcdefghjkmnpqrstuvwxyz";
  let s = String.fromCharCode(1, 2);
  for (let i = 0; i < 8; i++) s += a[Math.floor(rng() * a.length)]!;
  return s;
}

export function rbxContribs(plan: RbxAtPlan): number[] {
  return plan.mix.map((m) => u32(m));
}

export function foldRbxLattice(acc: number, plan: RbxAtPlan): number {
  const cs = rbxContribs(plan);
  let x = u32(acc);
  for (const idx of plan.order) {
    x = latticeMix(x, cs[idx] ?? 0, plan.latK, plan.latRot);
  }
  return x === 0 ? 1 : x;
}

export function createRbxAtPlan(rng: RbxAtRng): RbxAtPlan {
  const mix: number[] = [];
  for (let i = 0; i < RBX_FAMILY_COUNT; i++) {
    mix.push((1 + Math.floor(rng() * 0xfffffffe)) >>> 0);
  }
  const order = Array.from({ length: RBX_FAMILY_COUNT }, (_, i) => i);
  for (let i = order.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const t = order[i]!;
    order[i] = order[j]!;
    order[j] = t;
  }
  const plan: RbxAtPlan = {
    seed: (1 + Math.floor(rng() * 0x7ffffffe)) >>> 0,
    ghost: mkGhost(rng),
    mix,
    order,
    wrap: Math.floor(rng() * AT_WRAP_COUNT) as AtWrapStyle,
    latK: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    latRot: 1 + Math.floor(rng() * 31),
    residue: 1,
    outerExpect: RBX_OUTER_EXPECT,
  };
  plan.residue = foldRbxLattice(0, plan);
  return plan;
}

function latAssign(out: string, contrib: string, k: number, rot: number): string {
  const r = (rot & 31) || 1;
  return (
    `do local _pc=(${contrib});` +
    `${out}=bit32.bxor(bit32.lrotate(bit32.band(${out}+_pc+${k >>> 0},0xFFFFFFFF),${r}),_pc);end`
  );
}

function tf(): string {
  return `(typeof or type)`;
}

function siteEnv(p: RbxAtPlan, o: string): string {
  const m = p.mix[0]! >>> 0;
  const fake = decimalEscLiteral("FakeClass_AT_NeverExists_999");
  const names = ["Players", "RunService", "HttpService", "Lighting", "ReplicatedStorage"].map(
    decimalEscLiteral
  );
  const svc = names.map((n) => `if ${tf()}(game:GetService(${n}))~="Instance" then _bad=true end;`).join("");
  return (
    `do local _c=${m};local _bad=false;` +
    `pcall(function() if game==nil then return end;` +
    `if ${tf()}(game)~="Instance" then _bad=true end;` +
    `if workspace~=nil and ${tf()}(workspace)~="Instance" then _bad=true end;` +
    `if Instance~=nil then local ok=pcall(Instance.new,${fake});if ok then _bad=true end;` +
    svc +
    `end end);` +
    `if _bad then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteMeta(p: RbxAtPlan, o: string): string {
  const m = p.mix[1]! >>> 0;
  return (
    `do local _c=${m};local _bad=false;` +
    `pcall(function() local locked=setmetatable({},{__metatable="x"});` +
    `if pcall(setmetatable,locked,{}) then _bad=true end end);` +
    `pcall(function() if type(Instance)~="table" and type(Instance)~="userdata" then return end;` +
    `local part=Instance.new("Part");if pcall(setmetatable,part,{}) then _bad=true end;` +
    `pcall(function() part:Destroy() end) end);` +
    `pcall(function() if type(newproxy)~="function" then return end;` +
    `local px=newproxy(true);local mt=getmetatable(px);` +
    `if type(mt)~="table" then _bad=true return end;mt.__metatable="locked_at";` +
    `if pcall(setmetatable,px,{}) then _bad=true end end);` +
    `if _bad then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteStackC(p: RbxAtPlan, o: string): string {
  const m = p.mix[2]! >>> 0;
  return (
    `do local _c=${m};local _bad=false;` +
    `pcall(function() local d=debug;if type(d)~="table" then return end;` +
    `local inf=d.getinfo or d.info;if type(inf)~="function" then return end;` +
    `local function ${mustCName(p)}(fn) if type(fn)~="function" then return end;` +
    `local ok,r=pcall(inf,fn,"S");if (not ok) or r==nil then ok,r=pcall(inf,fn,"s") end;` +
    `if ok and type(r)=="table" then if type(r.what)=="string" and r.what~="C" and #r.what==3 then _bad=true end;` +
    `elseif ok and type(r)=="string" and r~="[C]" and r~="=[C]" then _bad=true end end;` +
    `${mustCName(p)}(pcall);${mustCName(p)}(type);${mustCName(p)}(select);${mustCName(p)}(getmetatable);${mustCName(p)}(setmetatable);${mustCName(p)}(rawget);${mustCName(p)}(rawset);end);` +
    `if _bad then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function sitePhysics(p: RbxAtPlan, o: string): string {
  const m = p.mix[3]! >>> 0;
  return (
    `do local _c=${m};local _bad=false;` +
    `pcall(function() if type(Vector3)~="table" and type(Vector3)~="userdata" then return end;` +
    `local v=Vector3.new(5,5,5);if v.X~=5 or v.Y~=5 or v.Z~=5 then _bad=true end end);` +
    `pcall(function() if type(Color3)~="table" and type(Color3)~="userdata" then return end;` +
    `local c=Color3.new(0.25,0.5,0.75);if math.abs(c.R-0.25)>0.001 then _bad=true end end);` +
    `pcall(function() if type(CFrame)~="table" and type(CFrame)~="userdata" then return end;` +
    `local cf=CFrame.new(1,2,3);if cf.X~=1 or cf.Y~=2 or cf.Z~=3 then _bad=true end end);` +
    `pcall(function() if type(Instance)~="table" and type(Instance)~="userdata" then return end;` +
    `local part=Instance.new("Part");part.Size=Vector3.new(5,5,5);` +
    `if part.Size.X~=5 then _bad=true end;pcall(function() part:Destroy() end) end);` +
    `pcall(function() if type(Instance)~="table" and type(Instance)~="userdata" then return end;` +
    `local f=Instance.new("Folder");f.Name="ATF";f.Parent=nil;pcall(function() f:Destroy() end) end);` +
    `pcall(function() if workspace==nil then return end;` +
    `local ok=pcall(function() return workspace:FindFirstChild("AT_Should_Not_Exist") end);if not ok then _bad=true end end);` +
    `if _bad then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteHash(p: RbxAtPlan, o: string): string {
  const m = p.mix[4]! >>> 0;
  const seed = p.seed >>> 0;
  return (
    `do local _c=${m};local _n=0;local function _h() _n=_n+1;` +
    `local x=bit32.bxor(${seed},bit32.band(_n*0x85EBCA77,0xFFFFFFFF));` +
    `x=bit32.rrotate(x,13);x=bit32.bxor(x,bit32.band(_n*0xC2B2AE3D,0xFFFFFFFF));return x end;` +
    `if _h()==_h() then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteEnvLogSync(p: RbxAtPlan, o: string): string {
  const m = p.mix[5]! >>> 0;
  const badM = decimalEscLiteral("AT_Invalid_Never_Exists_XYZ");
  const stats = decimalEscLiteral("Stats");
  const rs = decimalEscLiteral("RunService");
  const uis = decimalEscLiteral("UserInputService");
  const tw = decimalEscLiteral("TweenService");
  return (
    `do local _c=${m};local _bad=false;` +
    `pcall(function() if game==nil or Instance==nil then return end;` +
    `if pcall(function() local p=Instance.new("Part");return p[${badM}](p,"x") end) then _bad=true end;` +
    `local ok,msg=pcall(function() return game() end);` +
    `if ok then _bad=true elseif type(msg)~="string" or not string.find(tostring(msg),"Instance",1,true) then _bad=true end;` +
    `if ${tf()}(game:GetService(${stats}))~="Instance" then _bad=true end;` +
    `local _rs=game:GetService(${rs});` +
    `if ${tf()}(_rs.Heartbeat)~="RBXScriptSignal" then _bad=true end;` +
    `if ${tf()}(_rs.RenderStepped)~="RBXScriptSignal" then _bad=true end;` +
    `if ${tf()}(game:GetService(${uis}))~="Instance" then _bad=true end;` +
    `if ${tf()}(game:GetService(${tw}))~="Instance" then _bad=true end;end);` +
    `if _bad then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteGhost(p: RbxAtPlan, o: string): string {
  const m = p.mix[6]! >>> 0;
  const g = decimalEscLiteral(p.ghost);
  return (
    `do local _c=${m};` +
    `pcall(function() if type(_G)~="table" or type(rawget)~="function" then return end;` +
    `if rawget(_G,${g})==nil and _G[${g}]~=nil then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end end);` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteStdlib(p: RbxAtPlan, o: string): string {
  const m = p.mix[7]! >>> 0;
  return (
    `do local _c=${m};local _bad=false;` +
    `pcall(function()` +
    `if type(string)~="table" or type(string.byte)~="function" or type(string.format)~="function" then _bad=true end;` +
    `if type(table)~="table" or type(table.concat)~="function" then _bad=true end;` +
    `if type(math)~="table" or type(math.floor)~="function" or math.floor(1.5)~=1 or math.abs(-1)~=1 then _bad=true end;` +
    `if type(os)~="table" or type(os.clock)~="function" then _bad=true end;` +
    `if type(coroutine)~="table" or type(coroutine.create)~="function" then _bad=true end;` +
    `if string.format("%d|%s",7,"x")~="7|x" then _bad=true end;` +
    `if ("ab"):upper()~="AB" then _bad=true end;` +
    `if table.concat({1,2},"-")~="1-2" then _bad=true end;` +
    `if type(bit32)=="table" and type(bit32.band)=="function" and bit32.band(6,3)~=2 then _bad=true end;` +
    `if type(utf8)=="table" and type(utf8.len)=="function" and utf8.len("hello")~=5 then _bad=true end;` +
    `end);` +
    `if _bad then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteGameRaw(p: RbxAtPlan, o: string): string {
  const m = p.mix[8]! >>> 0;
  return (
    `do local _c=${m};local _bad=false;` +
    `pcall(function() if game==nil then return end;` +
    `if pcall(next,game) then _bad=true end;` +
    `if pcall(rawget,game,"PlaceId") then _bad=true end;` +
    `if type(_G)=="table" then local g=rawget(_G,"game");if g~=nil and g~=game then _bad=true end end;` +
    `end);` +
    `if _bad then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteSentinel(p: RbxAtPlan, o: string): string {
  const m = p.mix[9]! >>> 0;
  return (
    `do local _c=${m};` +
    `pcall(function() local s=setmetatable({},{__tostring=function() return "" end});` +
    `local ok,err=pcall(error,s,0);if (not ok) and err~=s then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end end);` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteVecMt(p: RbxAtPlan, o: string): string {
  const m = p.mix[10]! >>> 0;
  return (
    `do local _c=${m};` +
    `pcall(function() if type(Vector3)~="table" and type(Vector3)~="userdata" then return end;` +
    `local mt=getmetatable(Vector3.new(1,2,3));if type(mt)~="string" then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end end);` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteTostrC(p: RbxAtPlan, o: string): string {
  const m = p.mix[11]! >>> 0;
  const islN = decimalEscLiteral("islclosure");
  return (
    `do local _c=${m};local _bad=false;` +
    `pcall(function() local t=tostring(type);if type(t)~="string" then _bad=true;` +
    `elseif not string.find(t,"function",1,true) then _bad=true;` +
    `elseif string.find(t,"0x",1,true)==nil and string.find(tostring(print) or "","0x",1,true)==nil and #t<10 then _bad=true end;` +
    `local tp=tostring(print);if type(tp)~="string" or not string.find(tp,"function",1,true) then _bad=true end;` +
    `local isl=type(_G)=="table" and _G[${islN}];` +
    `if type(isl)=="function" then local n=0;` +
    `for _,f in ipairs({print,type,tostring,pcall}) do local ok,v=pcall(isl,f);if ok and v==true then n=n+1 end end;` +
    `if n>=3 then _bad=true end end end);` +
    `if _bad then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteBuffer(p: RbxAtPlan, o: string): string {
  const m = p.mix[12]! >>> 0;
  return (
    `do local _c=${m};` +
    `pcall(function() if type(buffer)~="table" or type(buffer.create)~="function" then return end;` +
    `local b=buffer.create(4);if ${tf()}(b)~="buffer" then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end end);` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteRenvOs(p: RbxAtPlan, o: string): string {
  const m = p.mix[13]! >>> 0;
  const grN = decimalEscLiteral("getrenv");
  return (
    `do local _c=${m};local _bad=false;` +
    `pcall(function() if type(getfenv)=="function" then local ok,e=pcall(getfenv,0);` +
    `if ok and type(e)=="table" and e.os==nil then _bad=true end end;` +
    `local gr=type(_G)=="table" and _G[${grN}];` +
    `if type(gr)=="function" then local ok,r=pcall(gr);if ok and type(r)=="table" and r.string==nil then _bad=true end end end);` +
    `if _bad then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteRawsetNil(p: RbxAtPlan, o: string): string {
  const m = p.mix[14]! >>> 0;
  const g = decimalEscLiteral(p.ghost + "_n");
  return (
    `do local _c=${m};` +
    `pcall(function() if type(_G)~="table" or type(rawset)~="function" then return end;` +
    `_G[${g}]=1;if not pcall(rawset,_G,${g},nil) then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    `pcall(rawset,_G,${g},nil) end);` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteExtras(p: RbxAtPlan, o: string): string {
  const m = p.mix[15]! >>> 0;
  const gcN = decimalEscLiteral("getgc");
  const gsN = decimalEscLiteral("getscripts");
  const hpN = decimalEscLiteral("gethiddenproperty");
  const hid = decimalEscLiteral("JobId");
  return (
    `do local _c=${m};local _bad=false;` +
    `pcall(function() local gc=type(_G)=="table" and _G[${gcN}];` +
    `if type(gc)=="function" then local ok,r=pcall(gc,true);if ok and type(r)=="table" and #r==0 then _bad=true end end end);` +
    `pcall(function() local gs=type(_G)=="table" and _G[${gsN}];` +
    `if type(gs)=="function" then local ok,r=pcall(gs);if ok and type(r)=="table" and #r==0 then _bad=true end end end);` +
    `pcall(function() local hp=type(_G)=="table" and _G[${hpN}];` +
    `if type(hp)=="function" and game~=nil then local ok,v=pcall(hp,game,${hid});` +
    `if ok and (type(v)~="string" or #v<10) then _bad=true end end end);` +
    `pcall(function() if type(os)=="table" and type(os.getenv)=="function" then` +
    `local ok,v=pcall(os.getenv,"PATH");if ok and type(v)=="string" and string.find(v,"[PATH]",1,true) then _bad=true end end end);` +
    `pcall(function() if type(DateTime)~="table" then return end;` +
    `local d1=DateTime.now().UnixTimestampMillis;local d2=DateTime.now().UnixTimestampMillis;local d3=DateTime.now().UnixTimestampMillis;` +
    `if d2-d1==1 and d3-d2==1 then _bad=true end end);` +
    `pcall(function() if game==nil then return end;` +
    `local lp=game:GetService("Players").LocalPlayer;` +
    `if lp and lp.UserId==1 and lp.Name=="Player" then _bad=true end end);` +
    `pcall(function() if game==nil then return end;local http=game:GetService("HttpService");` +
    `local a=http:GenerateGUID(false);local b=http:GenerateGUID(false);` +
    `if a==b then _bad=true end;` +
    `local j=http:JSONEncode({x=1});if type(j)~="string" or string.find(j," = ",1,true) then _bad=true end;` +
    `if http:UrlEncode("&=+?")=="&=+?" then _bad=true end end);` +
    `pcall(function() if type(Enum)~="table" or type(Enum.GetEnumItems)~="function" then return end;` +
    `local items=Enum:GetEnumItems();if type(items)~="table" or #items<=2 then _bad=true end end);` +
    `pcall(function() if type(CFrame)~="table" and type(CFrame)~="userdata" then return end;` +
    `local n=select(2,tostring(CFrame.new(1,2,3)):gsub(",",""));if type(n)=="number" and n<5 then _bad=true end end);` +
    `if _bad then _c=bit32.bxor(_c,${emitMixLit(POISON)}) end;` +
    latAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

const SITES = [
  siteEnv,
  siteMeta,
  siteStackC,
  sitePhysics,
  siteHash,
  siteEnvLogSync,
  siteGhost,
  siteStdlib,
  siteGameRaw,
  siteSentinel,
  siteVecMt,
  siteTostrC,
  siteBuffer,
  siteRenvOs,
  siteRawsetNil,
  siteExtras,
];

export function emitRbxAtSites(plan: RbxAtPlan, outName: string): string[] {
  return plan.order.map((idx, i) => {
    const emit = SITES[idx] ?? SITES[0]!;
    const src = emit(plan, outName);
    return buryAtIdents(wrapAtSite(src, ((plan.wrap + i) % AT_WRAP_COUNT) as AtWrapStyle, i + 5));
  });
}

function rbxOuterInc(acc: string, poison: boolean, P: number, form: number): string {
  const ones = ["1", "(2-1)", "(0+1)", "(3-2)", "(4-3)", "(1*1)", "(2*1-1)", "(6-5)", "(8-7)", "(9-8)"];
  const one = ones[form % ones.length]!;
  if (!poison) return `${acc}=${acc}+${one}`;
  return `${acc}=${acc}+${one}+${emitSplitDec(P, form)}`;
}

function rbxKeyInc(key: string | undefined, mixv: number, poison: boolean, P: number, form: number): string {
  if (!key) return "";
  const add = emitSplitDec(mixv & 0xffff, form + 2);
  if (!poison) return `;${key}=${key}+${add}`;
  return `;${key}=${key}+${add}+${emitSplitDec(P & 0xffff, form + 6)}`;
}

/**
 * Bit32-free outer copy. +1 healthy, +1+POISON when fired.
 * Missing Roblox APIs take the healthy path so CLI / fengari still expect 16.
 * Phase 62: family order follows plan.order; CFF state machine hides the list.
 */
export function emitRbxOuterLua(plan: RbxAtPlan, accName: string, keyName?: string): string {
  const g = decimalEscLiteral(plan.ghost);
  const g2 = decimalEscLiteral(plan.ghost + "_n");
  const fake = decimalEscLiteral("FakeClass_AT_NeverExists_999");
  const P = POISON >>> 0;
  const seed = plan.seed >>> 0;
  const a = accName;
  const hit = (form: number) =>
    `if bad then ${rbxOuterInc(a, true, P, form)}${rbxKeyInc(keyName, plan.mix[form] ?? 1, true, P, form)} else ${rbxOuterInc(a, false, P, form)}${rbxKeyInc(keyName, plan.mix[form] ?? 1, false, P, form)} end`;
  const probes: string[] = [
    `do local bad=false;pcall(function() if game==nil then return end;` +
      `local tf=typeof or type;if tf(game)~="Instance" then bad=true end;` +
      `if Instance~=nil then local ok=pcall(Instance.new,${fake});if ok then bad=true end end end);` +
      `${hit(0)} end`,
    `do local bad=false;pcall(function() local locked=setmetatable({},{__metatable="x"});if pcall(setmetatable,locked,{}) then bad=true end end);` +
      `pcall(function() if Instance==nil then return end;local part=Instance.new("Part");if pcall(setmetatable,part,{}) then bad=true end end);` +
      `pcall(function() if type(newproxy)~="function" then return end;local px=newproxy(true);local mt=getmetatable(px);if type(mt)~="table" then bad=true return end;mt.__metatable="locked_at";if pcall(setmetatable,px,{}) then bad=true end end);` +
      `${hit(1)} end`,
    `do local bad=false;pcall(function() local d=debug;if type(d)~="table" then return end;local inf=d.getinfo or d.info;if type(inf)~="function" then return end;` +
      `local function ${mustCName(plan)}(fn) if type(fn)~="function" then return end;local ok,r=pcall(inf,fn,"S");if (not ok) or r==nil then ok,r=pcall(inf,fn,"s") end;` +
      `if ok and type(r)=="table" then if type(r.what)=="string" and r.what~="C" and #r.what==3 then bad=true end;` +
      `elseif ok and type(r)=="string" and r~="[C]" and r~="=[C]" then bad=true end end;` +
      `${mustCName(plan)}(pcall);${mustCName(plan)}(type);${mustCName(plan)}(select);${mustCName(plan)}(getmetatable);${mustCName(plan)}(setmetatable);${mustCName(plan)}(rawget);${mustCName(plan)}(rawset);end);` +
      `${hit(2)} end`,
    `do local bad=false;pcall(function() if Vector3==nil then return end;local v=Vector3.new(5,5,5);if v.X~=5 or v.Y~=5 then bad=true end end);` +
      `pcall(function() if CFrame==nil then return end;local cf=CFrame.new(1,2,3);if cf.X~=1 then bad=true end end);` +
      `pcall(function() if Instance==nil then return end;local ok=pcall(Instance.new,"Folder");end);` +
      `pcall(function() if workspace==nil then return end;local ok=pcall(function() return workspace:FindFirstChild("AT_Should_Not_Exist") end);if not ok then bad=true end end);` +
      `${hit(3)} end`,
    `do local n=0;local function h() n=n+1;return (${seed}+n*1103515245+12345)%2147483647 end;` +
      `if h()==h() then ${rbxOuterInc(a, true, P, 4)}${rbxKeyInc(keyName, plan.mix[4] ?? 1, true, P, 4)} else ${rbxOuterInc(a, false, P, 4)}${rbxKeyInc(keyName, plan.mix[4] ?? 1, false, P, 4)} end end`,
    `do local bad=false;pcall(function() if game==nil or Instance==nil then return end;` +
      `local ok,msg=pcall(function() return game() end);if ok then bad=true elseif type(msg)=="string" and not string.find(msg,"Instance",1,true) then bad=true end end);` +
      `${hit(5)} end`,
    `do local bad=false;pcall(function() if type(_G)~="table" then return end;if rawget(_G,${g})==nil and _G[${g}]~=nil then bad=true end end);` +
      `${hit(6)} end`,
    `do local bad=false;pcall(function() if type(string)~="table" or type(table)~="table" or type(math)~="table" then bad=true end;` +
      `if math.floor(1.5)~=1 or math.abs(-1)~=1 then bad=true end;` +
      `if string.format("%d|%s",7,"x")~="7|x" then bad=true end;` +
      `if ("1" .. "-" .. "2")~="1-2" then bad=true end;` +
      `if tostring(918273645)~="918273645" then bad=true end;` +
      `if tonumber("1337")~=1337 then bad=true end;` +
      `if select("#",1,2,3)~=3 then bad=true end;` +
      `if rawequal(1,1)~=true or rawequal({},{})~=false then bad=true end;` +
      `if type(utf8)=="table" and type(utf8.len)=="function" and utf8.len("hello")~=5 then bad=true end end);` +
      `${hit(7)} end`,
    `do local bad=false;pcall(function() if game==nil then return end;if pcall(next,game) then bad=true end;if pcall(rawget,game,"PlaceId") then bad=true end end);` +
      `${hit(8)} end`,
    `do local bad=false;pcall(function() local s=setmetatable({},{__tostring=function() return "" end});local ok,err=pcall(error,s,0);if (not ok) and err~=s then bad=true end end);` +
      `${hit(9)} end`,
    `do local bad=false;pcall(function() if Vector3==nil then return end;if type(getmetatable(Vector3.new(1,2,3)))~="string" then bad=true end end);` +
      `${hit(10)} end`,
    `do local bad=false;pcall(function() local t=tostring(type);if type(t)~="string" or not string.find(t,"function",1,true) then bad=true end;` +
      `local tp=tostring(print);if type(tp)~="string" or not string.find(tp,"function",1,true) then bad=true end;` +
      `local n=918273645;if tostring(n)~=string.format("%d",n) then bad=true end end);` +
      `${hit(11)} end`,
    `do local bad=false;pcall(function() if type(buffer)~="table" then return end;if type(buffer.create)~="function" then bad=true end end);` +
      `${hit(12)} end`,
    `do local bad=false;pcall(function() if type(getfenv)=="function" then local ok,e=pcall(getfenv,0);if ok and type(e)=="table" and e.os==nil then bad=true end end end);` +
      `${hit(13)} end`,
    `do local bad=false;pcall(function() if type(_G)~="table" then return end;_G[${g2}]=1;if not pcall(rawset,_G,${g2},nil) then bad=true end;pcall(rawset,_G,${g2},nil) end);` +
      `${hit(14)} end`,
    `do local bad=false;pcall(function() if type(os)=="table" and type(os.getenv)=="function" then local ok,v=pcall(os.getenv,"PATH");if ok and type(v)=="string" and string.find(v,"[PATH]",1,true) then bad=true end end end);` +
      `pcall(function() if type(DateTime)~="table" then return end;local a=DateTime.now().UnixTimestampMillis;local b=DateTime.now().UnixTimestampMillis;local c=DateTime.now().UnixTimestampMillis;if b-a==1 and c-b==1 then bad=true end end);` +
      `pcall(function() if game==nil then return end;local hs=game:GetService("HttpService");` +
      `if hs and type(rawget(hs,"RequestAsync"))=="function" then local a=rawget(hs,"RequestAsync");if a~=hs.RequestAsync then bad=true end end end);` +
      `pcall(function() if Color3==nil then return end;local c=Color3.new(0.25,0.5,0.75);if math.abs(c.R-0.25)>0.01 then bad=true end end);` +
      `${hit(15)} end`,
  ];
  const ordered = plan.order.map((idx) => probes[idx] ?? probes[0]!);
  const rng = rngFromSeed((plan.seed ^ plan.latK ^ 0x52b1) >>> 0);
  const decoyN = 3 + Math.floor(rng() * 3);
  const mixed: string[] = [];
  let di = 0;
  for (const p of ordered) {
    if (rng() < 0.4 && di < decoyN) {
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
    dead: 3 + Math.floor(rng() * 3),
    style: rng() < 0.5 ? 0 : 2,
    nops: 1 + Math.floor(rng() * 3),
  });
  return buryAtIdents(`${accName}=0;` + `if (2-1)==1 then ${sm} end`);
}

/**
 * Deferred Roblox-only timing / Heartbeat probes. Spawned so Invoke does not
 * block; missing task/RunService is a no-op. Not lattice-folded (env-dependent).
 */
export function emitRbxDeferredLua(): string {
  return buryAtIdents(
    `pcall(function() if type(task)~="table" or type(task.spawn)~="function" then return end;` +
    `task.spawn(function()` +
    `pcall(function() if type(os)~="table" or type(os.clock)~="function" then return end;` +
    `if type(task.wait)~="function" then return end;` +
    `local t0=os.clock();task.wait(0.2);if os.clock()-t0<0.08 then error() end end);` +
    `pcall(function() if game==nil then return end;local rs=game:GetService("RunService");` +
    `local t0=os.clock();rs.Heartbeat:Wait();if os.clock()-t0<0.004 then error() end end);` +
    `pcall(function() if game==nil or type(task)~="table" or type(task.wait)~="function" then return end;` +
    `local rs=game:GetService("RunService");local c=0;local conn;` +
    `conn=rs.Heartbeat:Connect(function() c=c+1;if c>=10 then pcall(function() conn:Disconnect() end) end end);` +
    `local t=os.clock();while c<9 and os.clock()-t<1.8 do task.wait(0.008) end;if c<9 then error() end end);` +
    `pcall(function() local p0=print;local pc0=pcall;local ts0=tostring;` +
    `if type(task.wait)=="function" then task.wait(0.35) end;` +
    `if p0~=print or pc0~=pcall or ts0~=tostring then error() end end);` +
    `pcall(function() if game==nil then return end;local hs=game:GetService("HttpService");` +
    `local r0=hs and rawget(hs,"RequestAsync") or nil;if type(task.wait)=="function" then task.wait(0.3) end;` +
    `if r0~=nil and rawget(hs,"RequestAsync")~=r0 then error() end end);` +
    `pcall(function() local d=debug;if type(d)~="table" or type(d.traceback)~="function" then return end;` +
    `local ok,tb=pcall(d.traceback);if ok and type(tb)=="string" and #tb>0 and not string.find(tb,"stack traceback",1,true) and not string.find(tb,"traceback",1,true) then error() end end);` +
    `pcall(function() if type(getgc)~="function" then return end;` +
    `local ok,objs=pcall(getgc,true);if not ok or type(objs)~="table" then return end;` +
    `local n=0;for i=1,#objs do n=n+1;if n>4000 then break end;` +
    `local v=objs[i];if type(v)=="function" then local d=debug;if type(d)=="table" then local inf=d.getinfo or d.info;` +
    `if type(inf)=="function" then local o2,nm=pcall(inf,v,"n");if o2 and type(nm)=="string" then ` +
    `if string.find(nm,"RemoteSpy",1,true) or string.find(nm,"HttpSpy",1,true) or string.find(nm,"SimpleSpy",1,true) or string.find(nm,"saveinstance",1,true) then error() end end end end end end end);` +
    `end) end)`
  );
}

export const RBX_POISON = POISON;
