import {
  createTwelveProfile,
  twelveMix,
  twelveRoundtripOk,
  emitTwelveLua,
} from "../dist/vm/eternal-twelve.js";
import { lua, lauxlib, lualib, to_jsstring, to_luastring } from "fengari";

function rng(seed) {
  let x = seed >>> 0;
  return () => {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    return x / 4294967296;
  };
}

let fails = 0;
for (let seed = 1; seed <= 12; seed++) {
  const p = createTwelveProfile(rng(seed * 23));
  if (!twelveRoundtripOk(p)) {
    console.log("roundtrip fail", seed, p.order);
    fails++;
  }
}

const p = createTwelveProfile(rng(7));
const src = emitTwelveLua(p, "t") + "return t(305419896,99)";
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
  const exp = twelveMix(305419896, 99, p);
  if ((got >>> 0) !== (exp >>> 0)) {
    console.log("lua/js mismatch", got >>> 0, exp >>> 0, "order", p.order.join(","));
    fails++;
  }
}

console.log("twelve selftest fails", fails);
process.exit(fails ? 1 : 0);
