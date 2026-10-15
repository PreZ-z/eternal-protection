#!/usr/bin/env node
/**
 * Fengari check: env-logger outer probes stay silent on a clean env and
 * fire on stub / print-wrap / httplog2 / log-only / getrenv-cloak / warn-wrap.
 */
import { createRequire } from "node:module";
import { createEnvlogAtPlan, emitEnvlogOuterLua, ENVLOG_OUTER_EXPECT } from "../dist/vm/eternal-envlog-at.js";

const require = createRequire("/workspace/package.json");
const fengari = require("fengari");
const { lauxlib, lua, lualib, to_luastring, to_jsstring } = fengari;

function run(src) {
  const L = lauxlib.luaL_newstate();
  lualib.luaL_openlibs(L);
  lua.lua_pushjsfunction(L, (LL) => {
    lua.lua_settop(LL, 0);
    return 0;
  });
  lua.lua_setglobal(L, to_luastring("print"));
  const st = lauxlib.luaL_loadbuffer(L, to_luastring(src), Buffer.byteLength(src), to_luastring("=el"));
  if (st !== lua.LUA_OK) {
    return { ok: false, err: to_jsstring(lua.lua_tostring(L, -1)), n: -1 };
  }
  const rst = lua.lua_pcall(L, 0, 1, 0);
  if (rst !== lua.LUA_OK) {
    return { ok: false, err: to_jsstring(lua.lua_tostring(L, -1)), n: -1 };
  }
  const n = lua.lua_tonumber(L, -1);
  return { ok: true, err: "", n: Number(n) };
}

const STUB = `
local keep = {type=type, setmetatable=setmetatable, math=math, pcall=pcall, xpcall=xpcall, print=print, debug=debug, pairs=pairs, getmetatable=getmetatable, select=select, next=next, tonumber=tonumber, tostring=tostring, assert=assert, error=error, ipairs=ipairs, string=string, table=table, os=os, coroutine=coroutine, _G=_G}
setmetatable(_ENV, { __index = function(_, k) if keep[k] ~= nil then return keep[k] end return function() end end })
`;

const PRINT_WRAP = `local _print = print; print = function(...) return _print(...) end\n`;

const LOG_ONLY = `setmetatable(_ENV, { __index = function(_, k) return nil end })\n`;

const HTTPLOG2 = `
PEAK_OK = true
ED_DUMPER = true
local function spytbl()
  return setmetatable({}, {
    __index=function() return spytbl() end,
    __newindex=function() end,
    __call=function() return spytbl() end,
    __concat=function() return spytbl() end,
    __len=function() return 4321 end,
    __tostring=function() return "<ed>" end,
  })
end
setmetatable(_ENV, {__index=function(_,k)
  if k=="type" or k=="setmetatable" or k=="math" or k=="pcall" or k=="getmetatable" or k=="xpcall" then return _G[k] end
  if k=="print" then return print end
  if k=="debug" then return debug end
  if k=="pairs" then return pairs end
  return spytbl()
end})
`;

const GETRENV_WRAP = `
local _realprint = print
print = function(...) return _realprint(...) end
getrenv = function() return {print = _realprint, error = error} end
`;

const WARN_WRAP = `warn = function() end\n`;

function chunk(env, plan) {
  return `
${env}
local _el
${emitEnvlogOuterLua(plan, "_el")}
return _el
`;
}

function rngFrom(seed) {
  let x = seed >>> 0;
  return () => {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    return x / 0x100000000;
  };
}

const plan = createEnvlogAtPlan(rngFrom(0x54e1_0001));
const expect = ENVLOG_OUTER_EXPECT;

const clean = run(chunk("", plan));
if (!clean.ok) {
  console.error("[envlog-at] CLEAN LOAD FAIL", clean.err);
  process.exit(1);
}
if (clean.n !== expect) {
  console.error("[envlog-at] CLEAN false-positive", clean.n, "want", expect);
  process.exit(1);
}

function mustFire(name, env) {
  const r = run(chunk(env, plan));
  if (!r.ok) {
    console.error("[envlog-at]", name, "LOAD FAIL", r.err);
    process.exit(1);
  }
  if (r.n === expect) {
    console.error("[envlog-at]", name, "PASSED — logger not detected, n=", r.n);
    process.exit(1);
  }
  console.error("[envlog-at]", name, "caught n=", r.n);
}

mustFire("stub", STUB);
mustFire("print-wrap", PRINT_WRAP);
mustFire("log-only", LOG_ONLY);
mustFire("httplog2", HTTPLOG2);
mustFire("getrenv-wrap", GETRENV_WRAP);
mustFire("warn-wrap", WARN_WRAP);

console.error("[envlog-at] PASS clean=", clean.n, "expect=", expect);
