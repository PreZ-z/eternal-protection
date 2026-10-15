#!/usr/bin/env node
/**
 * Phase 65: Aegis SPN is not bit32.bxor — JS roundtrip + Fengari decoder
 * opens sealStringBytes without a generic XOR reverse.
 */
import { createRequire } from "node:module";
import {
  createLattice2Key,
  lattice2Encrypt,
  sealStringBytes,
  emitLattice2DecoderLua,
} from "../dist/vm/eternal-cipher.js";
import {
  aegisEncBytes,
  aegisDecBytes,
  createAegisKeyFromWords,
  fisherYatesSbox,
  emitAegisOpenKLua,
} from "../dist/vm/eternal-aegis.js";
import {
  encodeTypedConst,
  decodeTypedConst,
  packByteFragments,
  flattenFragments,
} from "../dist/vm/typed-const.js";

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
  const ops = {
    band: (a, b) => (a & b) >>> 0,
    bxor: (args) => args.reduce((r, x) => r ^ x, 0) >>> 0,
    bor: (a, b) => (a | b) >>> 0,
  };
  pushJsFn(L, (LL) => {
    const n = lua.lua_gettop(LL);
    let r = 0xffffffff;
    for (let i = 1; i <= n; i++) r = (r & (lua.lua_tonumber(LL, i) >>> 0)) >>> 0;
    lua.lua_settop(LL, 0);
    lua.lua_pushnumber(LL, r >>> 0);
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
    const n = lua.lua_gettop(LL);
    let r = 0;
    for (let i = 1; i <= n; i++) r = (r | (lua.lua_tonumber(LL, i) >>> 0)) >>> 0;
    lua.lua_settop(LL, 0);
    lua.lua_pushnumber(LL, r >>> 0);
    return 1;
  });
  lua.lua_setfield(L, -2, to_luastring("bor"));
  lua.lua_setglobal(L, to_luastring("bit32"));
}

function run(src) {
  const L = lauxlib.luaL_newstate();
  lualib.luaL_openlibs(L);
  installBit32(L);
  const st = lauxlib.luaL_loadbuffer(L, to_luastring(src), Buffer.byteLength(src), to_luastring("=ag"));
  if (st !== lua.LUA_OK) {
    return { ok: false, err: to_jsstring(lua.lua_tostring(L, -1)), s: "" };
  }
  const rst = lua.lua_pcall(L, 0, 1, 0);
  if (rst !== lua.LUA_OK) {
    return { ok: false, err: to_jsstring(lua.lua_tostring(L, -1)), s: "" };
  }
  return { ok: true, err: "", s: to_jsstring(lua.lua_tostring(L, -1)) };
}

const key = createAegisKeyFromWords(0x51a1ce65, 0xa6150001, 0x3c);
const samples = ["", "a", "hi", "eternal-protection", "x".repeat(40)];
for (let i = 0; i < samples.length; i++) {
  const raw = [...Buffer.from(samples[i], "utf8")];
  const enc = aegisEncBytes(raw, key, i);
  const dec = aegisDecBytes(enc, key, i);
  if (enc.length !== raw.length) throw new Error("len");
  if (raw.length > 0 && enc.every((b, j) => b === raw[j])) throw new Error("aegis is identity");
  for (let j = 0; j < raw.length; j++) {
    if (dec[j] !== raw[j]) throw new Error(`js roundtrip idx=${i} j=${j}`);
  }
  const other = createAegisKeyFromWords(0x51a1ce65, 0xa6150001, 0x3d);
  if (raw.length > 2) {
    const wrong = aegisDecBytes(enc, other, i);
    if (wrong.every((b, j) => b === raw[j])) throw new Error("bind ignored");
  }
}
const S = fisherYatesSbox(key.seed, key.mul, key.add);
if (S.length !== 256) throw new Error("sbox len");
const seen = new Set(S);
if (seen.size !== 256) throw new Error("sbox not permutation");

const l2 = createLattice2Key(rngFrom(0x65ae6150));
const decoder = emitLattice2DecoderLua(l2, "_D");
if (/bit32\./.test(decoder.split("local function _D_ag")[1]?.split("local function _D_slot")[0] ?? "bit32.")) {
  // Aegis peel body must be bit32-free
  const peel = decoder.slice(decoder.indexOf("function _D_ag"), decoder.indexOf("function _D_slot"));
  if (/bit32/.test(peel)) throw new Error("aegis peel uses bit32");
}
if (!decoder.includes("_D_slot")) throw new Error("slot decoder missing");
if (!decoder.includes("_D_ag")) throw new Error("aegis peel missing");

for (let idx = 0; idx < samples.length; idx++) {
  const raw = [...Buffer.from(samples[idx], "utf8")];
  const sealed = sealStringBytes(
    raw,
    l2.arx.k0,
    idx,
    (b, s) => lattice2Encrypt(b, l2, s),
    l2.arx.k1,
    l2.mix,
    0
  );
  const pad = Array.from({ length: idx }, () => "{0}");
  const kLit = `{${pad.concat([`{${sealed.join(",")}}`]).join(",")}}`;
  const src =
    decoder +
    `\nlocal _K=${kLit}\n_D(_K)\nlocal t=_K[${idx + 1}]\nlocal o={}\nfor i=1,#t do o[i]=string.char(t[i]) end\nreturn table.concat(o)\n`;
  const r = run(src);
  if (!r.ok) {
    console.error("[aegis] LOAD FAIL idx", idx, r.err);
    process.exit(1);
  }
  if (r.s !== samples[idx]) {
    console.error("[aegis] MISMATCH idx", idx, JSON.stringify(r.s), "want", JSON.stringify(samples[idx]));
    process.exit(1);
  }
}
console.error("[aegis] PASS js SPN + lua decoder opened", samples.length, "slots (no bit32 peel)");

{
  const vals = [0, 42, -7, true, false, "hi", 1.5];
  for (let i = 0; i < vals.length; i++) {
    const tagged = encodeTypedConst(vals[i]);
    if (!tagged) throw new Error("typed encode");
    if (decodeTypedConst(tagged) !== vals[i]) throw new Error("typed roundtrip " + String(vals[i]));
    const sealed = sealStringBytes(
      tagged,
      l2.arx.k0,
      i,
      (b, s) => lattice2Encrypt(b, l2, s),
      l2.arx.k1,
      l2.mix,
      0
    );
    const packed = packByteFragments(sealed, i, l2.arx.k0);
    const flat = flattenFragments(packed);
    if (flat.length !== sealed.length) throw new Error("pack flatten len");
    for (let j = 0; j < sealed.length; j++) if (flat[j] !== sealed[j]) throw new Error("pack flatten");
  }
  const open = emitAegisOpenKLua("_o", "_p", "_m");
  if (!open.includes("tag==2")) throw new Error("openK missing i32 tag");
  if (!open.includes("type(v[1])==\"table\"")) throw new Error("openK missing flatten");
  console.error("[aegis] PASS typed K + fragment pack + openK tags");
}
