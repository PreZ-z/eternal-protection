#!/usr/bin/env node
/**
 * Fengari: Lattice-2 + Braid + Helix Lua decoder must open a sealed string.
 * bit32 is injected from JS so u32 ops match Luau/Math.imul.
 */
import { createRequire } from "node:module";
import {
  createLattice2Key,
  lattice2Encrypt,
  sealStringBytes,
  emitLattice2DecoderLua,
} from "../dist/vm/eternal-cipher.js";

const require = createRequire("/workspace/package.json");
const fengari = require("fengari");
const { lauxlib, lua, lualib, to_luastring, to_jsstring } = fengari;

function rngFrom(seed) {
  let x = seed >>> 0;
  return () => {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    return x / 0x100000000;
  };
}

function pushJsFn(L, fn) {
  lua.lua_pushjsfunction(L, fn);
}

function installBit32(L) {
  lua.lua_newtable(L);
  pushJsFn(L, (LL) => {
    const a = lua.lua_tonumber(LL, 1) >>> 0;
    const b = lua.lua_tonumber(LL, 2) >>> 0;
    lua.lua_settop(LL, 0);
    lua.lua_pushnumber(LL, (a & b) >>> 0);
    return 1;
  });
  lua.lua_setfield(L, -2, to_luastring("band"));
  pushJsFn(L, (LL) => {
    const n = lua.lua_gettop(LL);
    let r = 0;
    for (let i = 1; i <= n; i++) r = (r ^ (lua.lua_tonumber(LL, i) >>> 0)) >>> 0;
    lua.lua_settop(LL, 0);
    lua.lua_pushnumber(LL, r);
    return 1;
  });
  lua.lua_setfield(L, -2, to_luastring("bxor"));
  pushJsFn(L, (LL) => {
    let x = lua.lua_tonumber(LL, 1) >>> 0;
    const n = lua.lua_tonumber(LL, 2) & 31;
    if (n) x = ((x << n) | (x >>> (32 - n))) >>> 0;
    lua.lua_settop(LL, 0);
    lua.lua_pushnumber(LL, x);
    return 1;
  });
  lua.lua_setfield(L, -2, to_luastring("lrotate"));
  pushJsFn(L, (LL) => {
    let x = lua.lua_tonumber(LL, 1) >>> 0;
    const n = lua.lua_tonumber(LL, 2) & 31;
    if (n) x = ((x >>> n) | (x << (32 - n))) >>> 0;
    lua.lua_settop(LL, 0);
    lua.lua_pushnumber(LL, x);
    return 1;
  });
  lua.lua_setfield(L, -2, to_luastring("rrotate"));
  pushJsFn(L, (LL) => {
    const x = lua.lua_tonumber(LL, 1) >>> 0;
    const n = lua.lua_tonumber(LL, 2) >>> 0;
    lua.lua_settop(LL, 0);
    lua.lua_pushnumber(LL, n >= 32 ? 0 : x >>> n);
    return 1;
  });
  lua.lua_setfield(L, -2, to_luastring("rshift"));
  pushJsFn(L, (LL) => {
    const x = lua.lua_tonumber(LL, 1) >>> 0;
    const n = lua.lua_tonumber(LL, 2) >>> 0;
    lua.lua_settop(LL, 0);
    lua.lua_pushnumber(LL, n >= 32 ? 0 : (x << n) >>> 0);
    return 1;
  });
  lua.lua_setfield(L, -2, to_luastring("lshift"));
  pushJsFn(L, (LL) => {
    const a = lua.lua_tonumber(LL, 1) >>> 0;
    const b = lua.lua_tonumber(LL, 2) >>> 0;
    lua.lua_settop(LL, 0);
    lua.lua_pushnumber(LL, (a | b) >>> 0);
    return 1;
  });
  lua.lua_setfield(L, -2, to_luastring("bor"));
  lua.lua_setglobal(L, to_luastring("bit32"));
}

function run(src) {
  const L = lauxlib.luaL_newstate();
  lualib.luaL_openlibs(L);
  installBit32(L);
  const st = lauxlib.luaL_loadbuffer(L, to_luastring(src), Buffer.byteLength(src), to_luastring("=br"));
  if (st !== lua.LUA_OK) {
    return { ok: false, err: to_jsstring(lua.lua_tostring(L, -1)), s: "" };
  }
  const rst = lua.lua_pcall(L, 0, 1, 0);
  if (rst !== lua.LUA_OK) {
    return { ok: false, err: to_jsstring(lua.lua_tostring(L, -1)), s: "" };
  }
  return { ok: true, err: "", s: to_jsstring(lua.lua_tostring(L, -1)) };
}

const samples = ["", "a", "hi", "eternal-protection", "x".repeat(33)];
const key = createLattice2Key(rngFrom(0x57e1_0001));
const decoder = emitLattice2DecoderLua(key, "_D");

for (let idx = 0; idx < samples.length; idx++) {
  const raw = [...Buffer.from(samples[idx], "utf8")];
  const sealed = sealStringBytes(raw, key.arx.k0, idx, (b, s) => lattice2Encrypt(b, key, s), key.arx.k1, key.mix, 0);
  const pad = Array.from({ length: idx }, () => "{0}");
  const kLit = `{${pad.concat([`{${sealed.join(",")}}`]).join(",")}}`;
  const src =
    decoder +
    `\nlocal _K=${kLit}\n_D(_K)\nlocal t=_K[${idx + 1}]\nlocal o={}\nfor i=1,#t do o[i]=string.char(t[i]) end\nreturn table.concat(o)\n`;
  const r = run(src);
  if (!r.ok) {
    console.error("[braid-k] LOAD FAIL idx", idx, r.err);
    process.exit(1);
  }
  if (r.s !== samples[idx]) {
    console.error("[braid-k] MISMATCH idx", idx, JSON.stringify(r.s), "want", JSON.stringify(samples[idx]));
    process.exit(1);
  }
}
console.error("[braid-k] PASS lua decoder opened", samples.length, "slots");
