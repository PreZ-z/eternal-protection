#!/usr/bin/env node
import { writeFileSync } from "fs";
import { createRequire } from "node:module";
import { protect } from "../dist/core/protect.js";
import { lex } from "../dist/lexer/Lexer.js";
import { parseWithErrors } from "../dist/parser/Parser.js";

const require = createRequire("/workspace/package.json");
const fengari = require("fengari");
const { lauxlib, lua, lualib, to_luastring, to_jsstring } = fengari;

const src = process.argv[2] || 'print("hi")';
const t0 = Date.now();
const out = protect(src, { tier: "hostile", seed: 0xe7e2a101 });
const ms = Date.now() - t0;
writeFileSync("/tmp/ep-hi.lua", out);

function outsideStrings(s) {
  let o = "";
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (c === '"' || c === "'") {
      const q = c;
      i++;
      while (i < s.length) {
        if (s[i] === "\\" && i + 1 < s.length) {
          i += 2;
          continue;
        }
        if (s[i++] === q) break;
      }
      continue;
    }
    if (c === "[" && (s[i + 1] === "[" || s[i + 1] === "=")) {
      let k = i + 1;
      let eq = 0;
      while (s[k] === "=") {
        eq++;
        k++;
      }
      if (s[k] === "[") {
        const close = "]" + "=".repeat(eq) + "]";
        const end = s.indexOf(close, k + 1);
        if (end !== -1) {
          i = end + close.length;
          continue;
        }
      }
    }
    o += c;
    i++;
  }
  return o;
}
const code = outsideStrings(out);
const leaks = {
  load: /\bload\s*\(/.test(code) || /\bloadstring\b/.test(code),
  atn: code.includes("_atn") || code.includes("_epn") || /\b_c15\b/.test(code),
  bad: /0x0BADF00D|0x0badf00d|0xF00D0BAD|0xf00d0bad/.test(code),
  hear: /0x48454152/.test(code),
  players: /\bPlayers\b/.test(code),
  getService: /\bGetService\b/.test(code),
  khh: /_khh\s*=/.test(code),
  typeType: /type\s*\(\s*type\s*\)/.test(code),
  pcallFn: /pcall\s*\(\s*function\s*\(/.test(code),
  getinfo: /\bgetinfo\b/.test(code),
  restore: /\brestorefunction\b/.test(code),
  envOrG: /\(_ENV\s+or\s+_G\)/.test(code) || /_ENV\s+or\s+_G/.test(code),
  bareG: /\b_G\b/.test(code),
  fnTable: /=\s*\{\s*\}\s*,\s*\{\s*\}\s*;?\s*\w+\s*\[/.test(code),
};

const lexed = lex(out);
const parsed = parseWithErrors(lexed.tokens);
const luauErr = lexed.errors[0]?.message || parsed.errors[0]?.message;
const parse = !luauErr ? "OK" : luauErr;

const L = lauxlib.luaL_newstate();
lualib.luaL_openlibs(L);
const st = lauxlib.luaL_loadbuffer(L, to_luastring(out), Buffer.byteLength(out), to_luastring("=hi"));
const fengariParse = st === lua.LUA_OK ? "OK" : to_jsstring(lua.lua_tostring(L, -1));
lua.lua_close(L);

console.log(JSON.stringify({ size: out.length, ms, parse, fengariParse, leaks }, null, 2));
if (parse !== "OK" || Object.values(leaks).some(Boolean)) process.exit(1);
if (fengariParse === "OK") {
  console.error("[run-hi] fengari parsed Aether — Luau-only anti-beautifier is missing");
  process.exit(1);
}
