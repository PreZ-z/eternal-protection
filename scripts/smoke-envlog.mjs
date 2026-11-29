import { protect } from "../dist/core/protect.js";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const fengari = require("fengari");
const { lauxlib, lua, lualib, to_luastring } = fengari;

const src = "print(1+2)";
const out = protect(src, { tier: "hostile", seed: 0x33333333 });

const hook = `
string.char = function(...) error("char called") end
error = function(...) error("error called") end
`;

function run(label, extraHook) {
  const L = lua.lua_newstate();
  lualib.luaL_openlibs(L);
  if (extraHook) {
    let st = lauxlib.luaL_loadbuffer(L, to_luastring(extraHook), extraHook.length, to_luastring("hook"));
    if (st !== lua.LUA_OK) {
      console.log(label, "hook load", lua.lua_tojsstring(L, -1));
      lua.lua_close(L);
      return false;
    }
    st = lua.lua_pcall(L, 0, 0, 0);
    if (st !== lua.LUA_OK) {
      console.log(label, "hook run", lua.lua_tojsstring(L, -1));
      lua.lua_close(L);
      return false;
    }
  }
  let st = lauxlib.luaL_loadbuffer(L, to_luastring(out), out.length, to_luastring("script.lua"));
  if (st !== lua.LUA_OK) {
    console.log(label, "load FAIL", lua.lua_tojsstring(L, -1));
    lua.lua_close(L);
    return false;
  }
  st = lua.lua_pcall(L, 0, lua.LUA_MULTRET, 0);
  if (st !== lua.LUA_OK) {
    console.log(label, "run FAIL", lua.lua_tojsstring(L, -1));
    lua.lua_close(L);
    return false;
  }
  console.log(label, "run ok");
  lua.lua_close(L);
  return true;
}

const ok1 = run("clean", null);
const ok2 = run("nochar", hook);
if (!ok1 || !ok2) process.exitCode = 1;
