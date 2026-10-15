import { protect } from "../dist/core/protect.js";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const fengari = require("fengari");
const { lauxlib, lua, lualib, to_luastring } = fengari;

const src = "print(1+2)";
const t0 = Date.now();
const a = protect(src, { tier: "hostile", seed: 0x11111111 });
const t1 = Date.now();
const b = protect(src, { tier: "hostile", seed: 0x22222222 });
const t2 = Date.now();

function scan(s, label) {
  const hits = [];
  if (/\bstring\.char\b/.test(s)) hits.push("string.char");
  if (/\.char\s*\(/.test(s)) hits.push(".char(");
  if (/\berror\s*\(/.test(s)) hits.push("error(");
  if (/\bsetmetatable\b/.test(s)) hits.push("setmetatable");
  if (/do;/.test(s)) hits.push("do;");
  if (/then;/.test(s)) hits.push("then;");
  if (/\bloadstring\b/.test(s)) hits.push("loadstring");
  if (/\bload\s*\(/.test(s)) hits.push("load(");
  if (/0x63,\s*0x7c,\s*0x77/.test(s)) hits.push("nistSbox");
  console.log(label, "len", s.length, "hits", hits.join(",") || "none");
  console.log(label, "head", s.slice(0, 120).replace(/\n/g, "\\n"));
  return hits;
}

const ha = scan(a, "A");
const hb = scan(b, "B");
console.log("poly", a === b ? "SAME_BAD" : "different");
console.log("ms", t1 - t0, t2 - t1);

function parseOk(s) {
  const L = lua.lua_newstate();
  lualib.luaL_openlibs(L);
  const st = lauxlib.luaL_loadbuffer(L, to_luastring(s), s.length, to_luastring("script.lua"));
  const ok = st === lua.LUA_OK;
  if (!ok) {
    const msg = lua.lua_tojsstring(L, -1);
    console.log("parse FAIL", msg);
  }
  lua.lua_close(L);
  return ok;
}

console.log("parseA", parseOk(a) ? "ok" : "FAIL");
console.log("parseB", parseOk(b) ? "ok" : "FAIL");
if (ha.length || hb.length) process.exitCode = 1;
