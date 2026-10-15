import {
  createVelumProfile,
  chebyshevT,
  velumMix,
  velumRoundtripOk,
  emitVelumLua,
} from "../dist/vm/eternal-velum.js";
import { lua, lauxlib, lualib, to_jsstring, to_luastring } from "fengari";

function rng(seed) {
  let x = seed >>> 0;
  return () => {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    return x / 4294967296;
  };
}

let fails = 0;
for (let seed = 1; seed <= 24; seed++) {
  const p = createVelumProfile(rng(seed * 19));
  if (!velumRoundtripOk(p)) {
    console.log("roundtrip fail", seed, p);
    fails++;
    continue;
  }
  const t2 = chebyshevT(2, 5, p.p);
  if (t2 !== (2 * 5 * 5 - 1) % p.p) {
    console.log("T2 fail", seed);
    fails++;
  }
}

const p = createVelumProfile(rng(7));
const src = emitVelumLua(p, "v") + "return v(305419896,99)";
const L = lauxlib.luaL_newstate();
lualib.luaL_openlibs(L);
if (lauxlib.luaL_loadstring(L, to_luastring(src)) !== lua.LUA_OK) {
  console.log("lua parse", to_jsstring(lua.lua_tostring(L, -1)));
  fails++;
} else if (lua.lua_pcall(L, 0, 1, 0) !== lua.LUA_OK) {
  console.log("lua run", to_jsstring(lua.lua_tostring(L, -1)));
  fails++;
} else {
  const got = lua.lua_tonumber(L, -1);
  const exp = velumMix(305419896, 99, p);
  if ((got >>> 0) !== (exp >>> 0)) {
    console.log("lua/js mismatch", got >>> 0, exp >>> 0, p);
    fails++;
  }
}

console.log("velum selftest fails", fails);
process.exit(fails ? 1 : 0);
