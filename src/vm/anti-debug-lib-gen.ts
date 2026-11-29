import { emitFailStmt } from "./fail-emit.js";
import { emitGlyphConcatPlain } from "./eternal-glyph.js";

function adSc(s: string): string {
  return emitGlyphConcatPlain(s);
}
/**
 * Eternal Protection — Anti-Debug Library (Luraph-class, research-backed)
 *
 * Research sources:
 *  - Luraph "Use Debug Library": sethook / getinfo anti-tamper + anti-beautify
 *  - Prometheus AntiTamper.lua: line-hook count, C-function integrity,
 *    upvalue check, string.dump fail, traceback prefix validation
 *  - ACM malware dynamic-analysis survey: fingerprint → fail-closed
 *  - httplog2 PEAK: sandbox chunk name, print/type Lua wrappers, fenv mt=false
 *
 * Design:
 *  - Method-table object (Luraph surface) + state-machine entry
 *  - Families: Hook, IsC, Timing, Env, Trace, Integrity, httplog2
 *  - Detect → polymorphic fail (silent/loop/opaque; no fixed string)
 *  - Luau-safe: all debug.* behind pcall; no false kill on missing debug
 */

export type ADRng = () => number;

function rn(rng: ADRng, n = 3): string {
  const a = "abcdefghjkmnpqrstuvwxyz";
  const ban = new Set(["do","if","in","or","and","not","end","for","nil","true","false","function","local","return","break","bit32","debug","print","type","error","pcall"]);
  let s = "";
  do {
    s = a[Math.floor(rng() * a.length)]!;
    for (let i = 1; i < n; i++) s += a[Math.floor(rng() * a.length)]!;
  } while (ban.has(s) || s.length < 2);
  return s;
}

function hx(rng: ADRng): string {
  return "0x" + (0x200 + Math.floor(rng() * 0xdff)).toString(16);
}

function opaqueTrue(rng: ADRng): string {
  const a = 2 + Math.floor(rng() * 80);
  const b = 2 + Math.floor(rng() * 80);
  const k = Math.floor(rng() * 5);
  if (k === 0) return `bit32.bxor(${a},${a})==0`;
  if (k === 1) return `bit32.band(${a},${a})==${a}`;
  if (k === 2) return `(${a}+${b})==(bit32.bxor(${a},${b})+2*bit32.band(${a},${b}))`;
  if (k === 3) return `bit32.bor(0,${a})==${a}`;
  return `bit32.band(0xFF,${a & 0xff})==${a & 0xff}`;
}

/** Family: Prometheus-style line hook verification */
function familyLineHook(rng: ADRng, em: () => string): string[] {
  const out: string[] = [];
  for (let i = 0; i < 8; i++) {
    const name = rn(rng, 3);
    const thr = 2 + (i % 3);
    out.push(
      `${name}=function(i,...) ` +
      `local ok,sh=pcall(function() local d=debug;return d and d[${adSc("sethook")}] end);` +
      `if not ok or type(sh)~="function" then return true end;` +
      `local called=0;local al=nil;` +
      `pcall(sh,function(_,line) called=called+1;if al then if al~=line then end else al=line end end,"l",5);` +
      `(function() end)();(function() end)();` +
      `pcall(sh);` +
      `if called<${thr} and ${opaqueTrue(rng)} then ` +
      `local ok2,info=pcall(function() local d=debug;return d and d[${adSc("info")}] and d[${adSc("info")}](1,${adSc("s")}) end);` +
      `if ok2 and type(info)=="string" and #info>0 then ${em()} end end;` +
      `return true end`
    );
  }
  return out;
}

/** Family: C-function integrity (print/type/pcall/getinfo must be C; no upvalues) */
function familyIsC(rng: ADRng, em: () => string): string[] {
  const out: string[] = [];
  const targets = [
    "print", "type", "tostring", "pcall", "xpcall", "error",
    "select", "rawget", "rawset", "setmetatable", "getmetatable",
    "next", "pairs", "ipairs", "tonumber", "assert",
  ];
  for (let i = 0; i < targets.length; i++) {
    const name = rn(rng, 3);
    const t = targets[i]!;
    out.push(
      `${name}=function(i,...) ` +
      `local f=${t};if type(f)~="function" then ${em()} end;` +
      `local ok,s=pcall(function() local d=debug;if d and d[string.char(105,110,102,111)] then return d[string.char(105,110,102,111)](f,"s") end;` +
      `if d and d[string.char(103,101,116,105,110,102,111)] then local i=d[string.char(103,101,116,105,110,102,111)](f,"S");return i and i.what end end);` +
      `if ok and type(s)=="string" then ` +
      `if s=="Lua" then ${em()} end;` +
      `if s~="C" and s~="[C]" and string.sub(s,1,3)~="[C]" then ` +
      `if string.find(s,string.char(115,97,110,100,98,111,120),1,true) or string.find(s,string.char(104,116,116,112,108,111,103),1,true) or string.find(s,string.char(54,57,109,115),1,true) then ${em()} end;` +
      `if #s>2 and s~="[C]" then ${em()} end end end;` +
      `local ok2,uv=pcall(function() local d=debug;if d and d.getupvalue then return d.getupvalue(f,1) end end);` +
      `if ok2 and uv~=nil then ${em()} end;` +
      `return true end`
    );
  }
  return out;
}

/** Family: active debug hook / sethook integrity */
function familyHook(rng: ADRng, em: () => string): string[] {
  const out: string[] = [];
  for (let i = 0; i < 10; i++) {
    const name = rn(rng, 3);
    const v = i % 4;
    if (v === 0) {
      out.push(
        `${name}=function(i,...) local ok,d=pcall(function() return debug end);` +
        `if ok and type(d)=="table" and type(d[string.char(103,101,116,104,111,111,107)])=="function" then local h=d[string.char(103,101,116,104,111,111,107)]();if h~=nil then ${em()} end end;return true end`
      );
    } else if (v === 1) {
      out.push(
        `${name}=function(i,...) local ok,d=pcall(function() return debug end);` +
        `if ok and type(d)=="table" and type(d[string.char(115,101,116,104,111,111,107)])=="function" and type(d[string.char(103,101,116,104,111,111,107)])=="function" then ` +
        `pcall(d[string.char(115,101,116,104,111,111,107)]);local h=d[string.char(103,101,116,104,111,111,107)]();if h~=nil then ${em()} end end;return true end`
      );
    } else if (v === 2) {
      out.push(
        `${name}=function(i,...) local ok,d=pcall(function() return debug end);` +
        `if ok and type(d)=="table" and type(d[string.char(105,110,102,111)])=="function" then ` +
        `for lv=1,5 do local o,s=pcall(d[string.char(105,110,102,111)],lv,"s");` +
        `if o and type(s)=="string" and (string.find(s,string.char(115,97,110,100,98,111,120),1,true) or string.find(s,string.char(104,116,116,112,108,111,103),1,true) or string.find(s,string.char(54,57,109,115),1,true) or string.find(s,string.char(100,117,109,112,101,114),1,true)) then ${em()} end end end;return true end`
      );
    } else {
      out.push(
        `${name}=function(i,...) if ${opaqueTrue(rng)} then ` +
        `local ok,d=pcall(function() return debug end);` +
        `if ok and type(d)=="table" and type(d[string.char(103,101,116,104,111,111,107)])=="function" then local h=d[string.char(103,101,116,104,111,111,107)]();if h~=nil then ${em()} end end end;return true end`
      );
    }
  }
  return out;
}

/** Family: env / fenv spy (httplog2 fenv_mt __metatable=false) */
function familyEnv(rng: ADRng, em: () => string): string[] {
  const out: string[] = [];
  for (let i = 0; i < 12; i++) {
    const name = rn(rng, 3);
    const v = i % 5;
    if (v === 0) {
      out.push(
        `${name}=function(i,...) local ok,ev=pcall(function() return getfenv and getfenv(0) end);` +
        `if ok and type(ev)=="table" then local mt=getmetatable(ev);if mt==false then ${em()} end end;return true end`
      );
    } else if (v === 1) {
      out.push(
        `${name}=function(i,...) local ok,t=pcall(type,{});if ok and t==string.char(99,111,110,116,101,120,116,95,116,121,112,101) then ${em()} end;return true end`
      );
    } else if (v === 2) {
      out.push(
        `${name}=function(i,...) local ok,ev=pcall(function() return getfenv and getfenv(0) end);` +
        `if ok and type(ev)=="table" then local mt=getmetatable(ev);` +
        `if type(mt)=="table" and type(mt.__index)=="function" then ` +
        `local ok2,r=pcall(function() return mt.__metatable end);` +
        `if ok2 and r==false then ${em()} end end end;return true end`
      );
    } else if (v === 3) {
      out.push(
        `${name}=function(i,...) ` +
        `local _t={};setmetatable(_t,{__index=function() ${em()} end,__tostring=function() ${em()} end,__metatable="locked"});` +
        `pcall(function() local ev=getfenv and getfenv(0);if type(ev)=="table" then rawset(ev,"_EP_T",_t) end end);return true end`
      );
    } else {
      out.push(
        `${name}=function(i,...) if type(type)~="function" then ${em()} end;` +
        `if type(print)~="function" then ${em()} end;return true end`
      );
    }
  }
  return out;
}

/** Family: bit32 behavioral integrity (hook returns wrong values) */
function familyBit32(rng: ADRng, em: () => string): string[] {
  const out: string[] = [];
  const vecs: [string, number][] = [
    ["bit32.band(0xFF,0x0F)", 15],
    ["bit32.bxor(0xAA,0x55)", 255],
    ["bit32.bor(0xF0,0x0F)", 255],
    ["bit32.rshift(0x80,3)", 16],
    ["bit32.lshift(3,4)", 48],
    ["bit32.bxor(1,1)", 0],
    ["bit32.band(7,3)", 3],
    ["bit32.bor(1,2)", 3],
    ["bit32.bxor(0xFF,0x0F)", 240],
    ["bit32.band(0x3C,0x0F)", 12],
    ["bit32.rrotate(0x10,1)", 8],
    ["bit32.lrotate(1,3)", 8],
  ];
  for (let i = 0; i < vecs.length; i++) {
    const name = rn(rng, 3);
    const [expr, exp] = vecs[i]!;
    out.push(
      `${name}=function(i,...) local ok,r=pcall(function() return ${expr} end);` +
      `if ok and r~=nil and r~=${exp} then ${em()} end;return true end`
    );
  }
  return out;
}

/** Family: soft timing (extreme reverse only) */
function familyTiming(rng: ADRng, em: () => string): string[] {
  const out: string[] = [];
  for (let i = 0; i < 6; i++) {
    const name = rn(rng, 3);
    out.push(
      `${name}=function(i,...) ` +
      `local ok,t0=pcall(function() return os and os.clock and os.clock() end);` +
      `local s=0;for _=1,20 do s=s+_ end;` +
      `local ok2,t1=pcall(function() return os and os.clock and os.clock() end);` +
      `if ok and ok2 and type(t0)=="number" and type(t1)=="number" and t1+1e6<t0 then ${em()} end;` +
      `return true end`
    );
  }
  return out;
}

/** Family: traceback / getinfo shape */
function familyTrace(rng: ADRng, em: () => string): string[] {
  const out: string[] = [];
  for (let i = 0; i < 8; i++) {
    const name = rn(rng, 3);
    const marker = "EP" + Math.floor(rng() * 1e6);
    out.push(
      `${name}=function(i,...) ` +
      `local ok,tb=pcall(function() local d=debug;if d and d.traceback then return d.traceback("${marker}") end end);` +
      `if ok and type(tb)=="string" then ` +
      `if string.find(tb,string.char(104,116,116,112,108,111,103),1,true) or string.find(tb,string.char(54,57,109,115),1,true) or string.find(tb,string.char(100,117,109,112,101,114),1,true) then ${em()} end end;` +
      `return true end`
    );
  }
  return out;
}

/** Family: pcall integrity */
function familyPcall(rng: ADRng, em: () => string): string[] {
  const out: string[] = [];
  for (let i = 0; i < 8; i++) {
    const name = rn(rng, 3);
    const a = 1 + Math.floor(rng() * 50);
    out.push(
      `${name}=function(i,...) ` +
      `local ok,r=pcall(function() return ${a}+${a} end);` +
      `if not ok or r~=${a * 2} then ${em()} end;` +
      `local ok2=pcall(function() error("x") end);` +
      `if ok2 then ${em()} end;` +
      `return true end`
    );
  }
  return out;
}


/** Family: native core behavior (from Advanced AT vectors 6-15) */
function familyNativeRefs(rng: ADRng, em: () => string): string[] {
  const out: string[] = [];
  out.push(
    `${rn(rng, 3)}=function(i,...) ` +
    `if type(pcall)~="function" or type(error)~="function" then ${em()} end;` +
    `local ok=pcall(function() error("probe") end);if ok then ${em()} end;` +
    `local ok2,err=pcall(function() error("probe") end);if ok2 or type(err)~="string" then ${em()} end;` +
    `return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) ` +
    `if type(1)~="number" or type("x")~="string" or type({})~="table" or type(true)~="boolean" then ${em()} end;` +
    `if tostring(123)~="123" then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) ` +
    `local ok,r=pcall(function() return select("#",1,2,3) end);if ok and r~=3 then ${em()} end;` +
    `return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) ` +
    `if not rawequal(1,1) or rawequal(1,2) then ${em()} end;` +
    `local t={a=1};if rawget(t,"a")~=1 then ${em()} end;` +
    `rawset(t,"b",2);if t.b~=2 then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) ` +
    `local a=function() return 1 end;local b=function() return 1 end;` +
    `if a==b then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) ` +
    `local ok,r=pcall(assert,true);if not ok then ${em()} end;` +
    `local ok2=pcall(assert,false);if ok2 then ${em()} end;return true end`
  );
  return out;
}

/** Family: string library integrity (vectors 46-60) */
function familyStringLib(rng: ADRng, em: () => string): string[] {
  const out: string[] = [];
  const items: Array<{ code: string }> = [
    { code: `local ok,r=pcall(function() return string.len("hello") end);if ok and r~=5 then ${em()} end` },
    { code: `local ok,r=pcall(function() return string.sub("hello",1,2) end);if ok and r~="he" then ${em()} end` },
    { code: `local ok,r=pcall(function() return string.byte("A") end);if ok and r~=65 then ${em()} end` },
    { code: `local ok,r=pcall(function() return string.format("%d",42) end);if ok and r~="42" then ${em()} end` },
    { code: `local ok,r=pcall(function() return string.rep("a",3) end);if ok and r~="aaa" then ${em()} end` },
    { code: `local ok,r=pcall(function() return string.reverse("ab") end);if ok and r~="ba" then ${em()} end` },
    { code: `local ok,r=pcall(function() return string.upper("ab") end);if ok and r~="AB" then ${em()} end` },
    { code: `local ok,r=pcall(function() return string.lower("AB") end);if ok and r~="ab" then ${em()} end` },
    { code: `local ok,r=pcall(function() return string.find("hello","ll") end);if ok and r~=3 then ${em()} end` },
    { code: `local ok,r=pcall(function() return string.gsub("hello","l","x") end);if ok and r~="hexxo" then ${em()} end` },
  ];
  for (const it of items) {
    out.push(`${rn(rng, 3)}=function(i,...) ${it.code};return true end`);
  }
  return out;
}

/** Family: table library integrity (vectors 61-75) */
function familyTableLib(rng: ADRng, em: () => string): string[] {
  const out: string[] = [];
  out.push(
    `${rn(rng, 3)}=function(i,...) local t={};table.insert(t,1);table.insert(t,2);` +
    `if #t~=2 or t[1]~=1 then ${em()} end;table.remove(t,1);` +
    `if #t~=1 or t[1]~=2 then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) local t={3,1,4};table.sort(t);` +
    `if t[1]~=1 or t[3]~=4 then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) local ok,r=pcall(function() return table.concat({1,2,3},",") end);` +
    `if ok and r~="1,2,3" then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) local t={};for j=1,5 do t[j]=j end;if #t~=5 then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) local t={a=1};if t.a~=1 then ${em()} end;t.a=nil;if t.a~=nil then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) local t={1,2};local n=0;for _ in pairs(t) do n=n+1 end;if n~=2 then ${em()} end;return true end`
  );
  return out;
}

/** Family: metatable integrity (vectors 31-45) */
function familyMetatable(rng: ADRng, em: () => string): string[] {
  const out: string[] = [];
  out.push(
    `${rn(rng, 3)}=function(i,...) local t={};local m={__index=function() return 1 end};` +
    `setmetatable(t,m);if getmetatable(t)~=m then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) local t={};setmetatable(t,{__metatable="blocked"});` +
    `if getmetatable(t)~="blocked" then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) local mt=getmetatable(_G);if mt~=nil then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) local t={};setmetatable(t,{__newindex=function() ${em()} end});` +
    `local ok=pcall(function() t.x=1 end);if ok then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) local t=setmetatable({},{__call=function() return 7 end});` +
    `local ok,r=pcall(function() return t() end);if ok and r~=7 then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) local sm=getmetatable("");if sm~=nil and type(sm)=="table" and sm.__metatable~=nil and sm.__metatable~=true then end;return true end`
  );
  return out;
}

/** Family: math integrity (vectors 41-45) */
function familyMathLib(rng: ADRng, em: () => string): string[] {
  const out: string[] = [];
  const vecs: [string, number][] = [
    ["math.abs(-5)", 5],
    ["math.floor(3.7)", 3],
    ["math.ceil(3.2)", 4],
    ["math.max(1,9)", 9],
    ["math.min(1,9)", 1],
    ["math.sqrt(9)", 3],
  ];
  for (let i = 0; i < vecs.length; i++) {
    const [expr, exp] = vecs[i]!;
    out.push(
      `${rn(rng, 3)}=function(i,...) local ok,r=pcall(function() return ${expr} end);` +
      `if ok and r~=${exp} then ${em()} end;return true end`
    );
  }
  return out;
}

/** Family: exploit globals (vectors 92-95, 161-165) — Lua-source inject detection */
function familyExploitGlobals(rng: ADRng, em: () => string): string[] {
  const out: string[] = [];
  const names = [
    "getrawmetatable", "setreadonly", "make_writeable", "hookfunction",
    "replaceclosure", "getscriptbytecode", "getscripthash", "getscriptclosure",
    "decompile", "getgenv", "getrenv", "hookmetamethod", "newcclosure",
    "checkcaller", "isexecutorclosure", "dumpstring",
  ];
  for (const g of names) {
    out.push(
      `${rn(rng, 3)}=function(i,...) ` +
      `local ok,ev=pcall(function() return getfenv and getfenv(0) or _G end);` +
      `if ok and type(ev)=="table" then local v=rawget(ev,"${g}");` +
      `if type(v)=="function" then ` +
      `local o2,s=pcall(function() local d=debug;if d and d[string.char(105,110,102,111)] then return d[string.char(105,110,102,111)](v,"s") end;if d and d[string.char(103,101,116,105,110,102,111)] then local i=d[string.char(103,101,116,105,110,102,111)](v,"S");return i and i.what end end);` +
      `if o2 and type(s)=="string" and s~="[C]" and s~="C" and string.sub(s,1,3)~="[C]" then ${em()} end end end;` +
      `return true end`
    );
  }
  return out;
}

/** Family: coroutine integrity (vectors 76-85) */
function familyCoroutine(rng: ADRng, em: () => string): string[] {
  const out: string[] = [];
  out.push(
    `${rn(rng, 3)}=function(i,...) ` +
    `local ok,co=pcall(function() return coroutine.create(function() return 42 end) end);` +
    `if not ok then return true end;if type(co)~="thread" then ${em()} end;` +
    `local ok2,r=coroutine.resume(co);if not ok2 or r~=42 then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) ` +
    `local ok,co=pcall(function() return coroutine.create(function() end) end);` +
    `if not ok then return true end;if coroutine.status(co)~="suspended" then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) ` +
    `local ok,w=pcall(function() return coroutine.wrap(function() return "w" end) end);` +
    `if not ok then return true end;if w()~="w" then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) ` +
    `local ok,co=pcall(function() return coroutine.create(function() coroutine.yield("y");return "d" end) end);` +
    `if not ok then return true end;local _,yr=coroutine.resume(co);if yr~="y" then ${em()} end;return true end`
  );
  return out;
}

/** Family: Roblox env (vectors 86-95) — skip entirely outside Roblox */
function familyRobloxEnv(rng: ADRng, em: () => string): string[] {
  const out: string[] = [];
  out.push(
    `${rn(rng, 3)}=function(i,...) ` +
    `local ok,g=pcall(function() return game end);if not ok or g==nil then return true end;` +
    `local ot,tn=pcall(typeof,g);if ot and type(tn)=="string" and tn~="Instance" then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) ` +
    `local ok,w=pcall(function() return workspace end);if not ok or w==nil then return true end;` +
    `local ot,tn=pcall(typeof,w);if ot and type(tn)=="string" and tn~="Instance" then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) ` +
    `local ok,g=pcall(function() return game end);if not ok or g==nil then return true end;` +
    `local ok2,rs=pcall(function() return g:GetService("RunService") end);` +
    `if ok2 and rs~=nil then local c=rs:IsClient();local s=rs:IsServer();if c and s then ${em()} end end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) if rawget(_G,"__proto__")~=nil then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) ` +
    `local ok,tk=pcall(function() return tick end);if not ok or type(tk)~="function" then return true end;` +
    `local t1,t2=tk(),tk();if type(t1)=="number" and type(t2)=="number" and t2<t1 then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) ` +
    `local ok,g=pcall(function() return game end);if not ok or g==nil then return true end;` +
    `local ok2=pcall(function() local _=g.Name end);if not ok2 then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) ` +
    `local ok,sc=pcall(function() return script end);if not ok or sc==nil then return true end;` +
    `local ot,tn=pcall(typeof,sc);if ot and type(tn)=="string" and tn~="Instance" then ${em()} end;return true end`
  );
  out.push(
    `${rn(rng, 3)}=function(i,...) ` +
    `local ok,g=pcall(function() return game end);if not ok or g==nil then return true end;` +
    `if type(g.IsA)~="function" and type(g.FindFirstChild)~="function" then end;return true end`
  );
  return out;
}

/**
 * Generate full anti-debug library as Luraph-style method table + state entry.
 * minBytes targets generated Lua size (real methods, not padding).
 */
export function generateAntiDebugLibrary(rng: ADRng, minBytes = 84000): string {
  // em is a per-call polymorphic fail statement (not a fixed message)
  const em = () => emitFailStmt(rng, { at: true });
  const methods: string[] = [];
  methods.push(...familyIsC(rng, em));
  methods.push(...familyHook(rng, em));
  methods.push(...familyEnv(rng, em));
  methods.push(...familyBit32(rng, em));
  methods.push(...familyLineHook(rng, em));
  methods.push(...familyTiming(rng, em));
  methods.push(...familyTrace(rng, em));
  methods.push(...familyPcall(rng, em));
  methods.push(...familyNativeRefs(rng, em));
  methods.push(...familyStringLib(rng, em));
  methods.push(...familyTableLib(rng, em));
  methods.push(...familyMetatable(rng, em));
  methods.push(...familyMathLib(rng, em));
  methods.push(...familyExploitGlobals(rng, em));
  methods.push(...familyCoroutine(rng, em));
  methods.push(...familyRobloxEnv(rng, em));

  // Expand with diversified opaque-wrapped clones until size target
  let guard = 0;
  while (methods.join(",").length < minBytes * 0.7 && guard < 200) {
    guard++;
    const name = rn(rng, 3);
    const pick = Math.floor(rng() * 4);
    if (pick === 0) {
      methods.push(
        `${name}=function(i,...) if ${opaqueTrue(rng)} then ` +
        `local ok,d=pcall(function() return debug end);` +
        `if ok and type(d)=="table" and type(d[string.char(103,101,116,104,111,111,107)])=="function" then local h=d[string.char(103,101,116,104,111,111,107)]();if h~=nil then ${em()} end end end;return true end`
      );
    } else if (pick === 1) {
      methods.push(
        `${name}=function(i,...) local ok,s=pcall(function() local d=debug;return d and d[string.char(105,110,102,111)] and d[string.char(105,110,102,111)](print,string.char(115)) end);` +
        `if ok and type(s)=="string" and s~="[C]" and string.sub(s,1,3)~="[C]" then ${em()} end;return true end`
      );
    } else if (pick === 2) {
      methods.push(
        `${name}=function(i,...) local b=bit32 and bit32.bxor(0xAA,0x55);if b~=nil and b~=255 then ${em()} end;return true end`
      );
    } else {
      methods.push(
        `${name}=function(i,...) local ok,t=pcall(type,{});if ok and t==string.char(99,111,110,116,101,120,116,95,116,121,112,101) then ${em()} end;return true end`
      );
    }
  }

  // Shuffle
  for (let i = methods.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [methods[i], methods[j]] = [methods[j]!, methods[i]!];
  }

  const entry = rn(rng, 3);
  const st = rn(rng, 2);
  const nStates = 8 + Math.floor(rng() * 6);
  const states: string[] = [];
  for (let i = 0; i < nStates; i++) states.push(hx(rng));

  // Build chain: run a subset of methods through state machine
  const runN = Math.min(methods.length, 12 + Math.floor(rng() * 8));
  const runNames = methods.slice(0, runN).map((m) => m.split("=")[0]!);

  let chain = `${entry}=function(i,...) local ${st}=${states[0]}; while true do `;
  for (let i = 0; i < runNames.length; i++) {
    const cur = states[i % states.length]!;
    const next = states[(i + 1) % states.length]!;
    if (i === 0) {
      chain += `if ${st}==${cur} then if not i:${runNames[i]}() then ${em()} end;${st}=${next} `;
    } else {
      chain += `elseif ${st}==${cur} then if not i:${runNames[i]}() then ${em()} end;${st}=${next} `;
    }
  }
  const last = states[runNames.length % states.length]!;
  chain += `elseif ${st}==${last} then break else break end end end`;

  methods.push(chain);

  // Final shuffle keeping entry last
  const entryM = methods[methods.length - 1]!;
  const rest = methods.slice(0, -1);
  for (let i = rest.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [rest[i], rest[j]] = [rest[j]!, rest[i]!];
  }

  return `return({${[...rest, entryM].join(",")}}):${entry}(...)`;
}

export function generateAntiDebugTableOnly(rng: ADRng, minBytes = 84000): string {
  const full = generateAntiDebugLibrary(rng, minBytes);
  return full;
}

export function generateAntiDebugRunner(rng: ADRng, minBytes = 12000): string {
  // Compact runner — stealth names via string.char; semantic bit32 binding.
  const em = () => emitFailStmt(rng, { at: true });
  const ni = adSc("info");
  const ns = adSc("s");
  const gh = adSc("gethook");
  const sb = adSc("sandbox");
  const hl = adSc("httplog");
  const ms = adSc("69ms");
  const ct = adSc("context_type");
  const parts: string[] = [];
  parts.push(`do local _ni=${ni};local _ns=${ns};local _gh=${gh};local _sb=${sb};local _hl=${hl};local _ms=${ms};local _ct=${ct};`);
  parts.push(`local function _ic(f) if type(f)~="function" then return false end local o,s=pcall(function() local d=debug;if d and d[_ni] then return d[_ni](f,_ns) end end) return o and type(s)=="string" and s~="[C]" and string.sub(s,1,3)~="[C]" end`);
  parts.push(`if _ic(print) or _ic(type) or _ic(tostring) then ${em()} end`);
  parts.push(`local ok,d=pcall(function() return debug end)`);
  parts.push(`if ok and type(d)=="table" then if type(d[_gh])=="function" then local h=d[_gh]() if h~=nil then ${em()} end end`);
  parts.push(`if type(d[_ni])=="function" then for lv=1,4 do local o,s=pcall(d[_ni],lv,_ns) if o and type(s)=="string" and (string.find(s,_sb,1,true) or string.find(s,_hl,1,true) or string.find(s,_ms,1,true)) then ${em()} end end end end`);
  parts.push(`local oe,ev=pcall(function() return getfenv and getfenv(0) end) if oe and type(ev)=="table" then local mt=getmetatable(ev) if mt==false then ${em()} end end`);
  parts.push(`local ox,t=pcall(type,{}) if ox and t==_ct then ${em()} end`);
  parts.push(`local b=bit32 and bit32.bxor(0xAA,0x55) if b~=nil and b~=255 then ${em()} end end`);
  return parts.join(" ");
}

/** Full standalone library for external use (Luraph-size target) */
export function generateStandaloneAntiDebugLib(rng: ADRng): string {
  return (
    `--[[ Eternal Protection Anti-Debug Library | Luraph-class ]]\n` +
    `local _EP_AD = (function()\n` +
    generateAntiDebugLibrary(rng, 84000) +
    `\nend)\n` +
    `return _EP_AD\n`
  );
}
