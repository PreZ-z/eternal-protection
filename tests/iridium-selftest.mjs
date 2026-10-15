import { createIridiumProfile, iridiumEncryptU32, iridiumDecryptU32, iridiumMqMix, iridiumRoundtripOk, emitIridiumMqLua } from "../dist/vm/eternal-iridium.js";
import { lua, lauxlib, lualib, to_jsstring, to_luastring } from "fengari";

function rng(seed) {
  let x = seed >>> 0;
  return () => {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    return x / 4294967296;
  };
}

let fails = 0;
for (let seed = 1; seed <= 20; seed++) {
  const p = createIridiumProfile(rng(seed * 17));
  if (!iridiumRoundtripOk(p)) {
    console.log("roundtrip fail", seed);
    fails++;
  }
  const a = iridiumMqMix(0x12345678, 99, p);
  const b = iridiumMqMix(0x12345678, 99, p);
  if (a !== b) {
    console.log("mq not deterministic", seed);
    fails++;
  }
  if (iridiumMqMix(1, 0, p) === iridiumMqMix(2, 0, p) && iridiumMqMix(3, 0, p) === iridiumMqMix(4, 0, p)) {
    console.log("mq collapsed", seed);
    fails++;
  }
}

const p = createIridiumProfile(rng(7));
const src = emitIridiumMqLua(p, "m") + "return m(305419896,99)";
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
  const exp = iridiumMqMix(305419896, 99, p);
  if ((got >>> 0) !== (exp >>> 0)) {
    console.log("lua/js mq mismatch", got >>> 0, exp >>> 0);
    fails++;
  }
}

console.log("iridium selftest fails", fails);
process.exit(fails ? 1 : 0);
