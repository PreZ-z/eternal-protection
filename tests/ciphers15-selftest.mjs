import {
  createCiphers15Profile,
  ciphers15Mix,
  ciphers15RoundtripOk,
  emitCiphers15Lua,
  ciphers15EncodedBytes,
  C15_COUNT,
} from "../dist/vm/eternal-ciphers15.js";
import { createCustomBitops } from "../dist/vm/custom-bitops.js";
import { lua, lauxlib, lualib, to_jsstring, to_luastring } from "fengari";

function rng(seed) {
  let x = seed >>> 0;
  return () => {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    return x / 4294967296;
  };
}

const p = createCiphers15Profile(rng(7));
if (!ciphers15RoundtripOk(p) || C15_COUNT !== 15) {
  console.error("roundtrip/count");
  process.exit(1);
}
const bytes = ciphers15EncodedBytes(p);
if (bytes < 20000) {
  console.error("encoding too small", bytes);
  process.exit(1);
}
const bits = createCustomBitops(rng(9));
const raw = emitCiphers15Lua(p, "c") + "return c(305419896,99)";
if (raw.length < 25000) {
  console.error("lua too small", raw.length);
  process.exit(1);
}
const src = bits.emitPreamble() + bits.rewrite(raw);
const L = lauxlib.luaL_newstate();
lualib.luaL_openlibs(L);
if (lauxlib.luaL_loadstring(L, to_luastring(src)) !== lua.LUA_OK) {
  console.error("parse", to_jsstring(lua.lua_tostring(L, -1)));
  process.exit(1);
}
if (lua.lua_pcall(L, 0, 1, 0) !== lua.LUA_OK) {
  console.error("run", to_jsstring(lua.lua_tostring(L, -1)));
  process.exit(1);
}
const got = lua.lua_tonumber(L, -1) >>> 0;
const exp = ciphers15Mix(305419896, 99, p);
if (got !== exp) {
  console.error("lua/js mismatch", got, exp);
  process.exit(1);
}
console.log("ciphers15 PASS bytes", bytes, "lua", raw.length, "mix", got);
