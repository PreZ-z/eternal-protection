#!/usr/bin/env node
/**
 * Fengari: rbx-at outer stays silent on a clean env and fires on stub loggers.
 */
import { createRequire } from "node:module";
import { createRbxAtPlan, emitRbxOuterLua, RBX_OUTER_EXPECT } from "../dist/vm/eternal-rbx-at.js";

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
  const st = lauxlib.luaL_loadbuffer(L, to_luastring(src), Buffer.byteLength(src), to_luastring("=rb"));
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
local keep = {type=type, setmetatable=setmetatable, math=math, pcall=pcall, xpcall=xpcall, print=print, debug=debug, pairs=pairs, getmetatable=getmetatable, select=select, next=next, tonumber=tonumber, tostring=tostring, assert=assert, error=error, ipairs=ipairs, string=string, table=table, os=os, coroutine=coroutine, _G=_G, rawget=rawget, rawset=rawset, bit32=bit32}
setmetatable(_ENV, { __index = function(_, k) if keep[k] ~= nil then return keep[k] end return function() end end })
`;

function chunk(env, plan) {
  return `
${env}
local _rb
${emitRbxOuterLua(plan, "_rb")}
return _rb
`;
}

function rngFrom(seed) {
  let x = seed >>> 0;
  return () => {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    return x / 0x100000000;
  };
}

const plan = createRbxAtPlan(rngFrom(0x56e1_0001));
const expect = RBX_OUTER_EXPECT;

const clean = run(chunk("", plan));
if (!clean.ok) {
  console.error("[rbx-at] CLEAN LOAD FAIL", clean.err);
  process.exit(1);
}
if (clean.n !== expect) {
  console.error("[rbx-at] CLEAN false-positive", clean.n, "want", expect);
  process.exit(1);
}

const stub = run(chunk(STUB, plan));
if (!stub.ok) {
  console.error("[rbx-at] stub LOAD FAIL", stub.err);
  process.exit(1);
}
if (stub.n === expect) {
  console.error("[rbx-at] stub PASSED — logger not detected, n=", stub.n);
  process.exit(1);
}
console.error("[rbx-at] stub caught n=", stub.n);
console.error("[rbx-at] PASS clean=", clean.n, "expect=", expect);
