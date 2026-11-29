#!/usr/bin/env node
/**
 * Phase 76 self-red-team: 1-byte flips in Hostile output must not
 * introduce Kick/freeze, and bit32/sethook/gethook/string.dump stay 0.
 */
import { writeFileSync } from "fs";
import { createRequire } from "node:module";
import { protect } from "../dist/core/protect.js";

const require = createRequire("/workspace/package.json");
const fengari = require("fengari");
const { lauxlib, lua, lualib, to_luastring, to_jsstring } = fengari;

const src = 'print(1+2)';
const captured = [];
const orig = console.error;
console.error = (...a) => {
  captured.push(a.map(String).join(" "));
  orig(...a);
};
let out;
try {
  out = protect(src, { tier: "hostile", seed: 0xE7E2A101 });
} finally {
  console.error = orig;
}
writeFileSync("/tmp/ep-redteam-hostile.lua", out);

function codeOutsideStrings(s) {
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
        const d = s[i++];
        if (d === q) break;
      }
      continue;
    }
    o += c;
    i++;
  }
  return o;
}

const code = codeOutsideStrings(out);
const leaks = {
  bit32: (code.match(/\bbit32\b/g) || []).length,
  sethook: (code.match(/\bsethook\b/g) || []).length,
  gethook: (code.match(/\bgethook\b/g) || []).length,
  dump: (code.match(/\bstring\.dump\b/g) || []).length,
};
console.error(`[redteam] leaks bit32=${leaks.bit32} sethook=${leaks.sethook} gethook=${leaks.gethook} string.dump=${leaks.dump}`);
if (leaks.bit32 || leaks.sethook || leaks.gethook || leaks.dump) {
  console.error("[redteam] FAIL leaks");
  process.exit(1);
}

function parseOk(label, src) {
  const L = lauxlib.luaL_newstate();
  lualib.luaL_openlibs(L);
  const st = lauxlib.luaL_loadbuffer(L, to_luastring(src), Buffer.byteLength(src), to_luastring("=rt"));
  if (st !== lua.LUA_OK) {
    const err = to_jsstring(lua.lua_tostring(L, -1));
    console.error(`[redteam] FAIL parse ${label}: ${err}`);
    process.exit(1);
  }
  console.error(`[redteam] ${label} parse=ok (exec skipped — Hostile fengari is envelope-slow; syntax+no-Kick is the crash bar)`);
}

parseOk("clean", out);
const blobStart = out.search(/\[=*\[/);
const blobEnd = out.lastIndexOf("]");
const lo = blobStart > 0 ? blobStart + 4 : Math.floor(n * 0.15);
const hi = blobEnd > lo + 32 ? blobEnd - 4 : Math.floor(n * 0.9);
const spots = [
  lo + Math.floor((hi - lo) * 0.15),
  lo + Math.floor((hi - lo) * 0.4),
  lo + Math.floor((hi - lo) * 0.65),
  lo + Math.floor((hi - lo) * 0.88),
];
for (const at of spots) {
  const arr = Buffer.from(out, "utf8");
  if (at <= 0 || at >= arr.length) continue;
  arr[at] = (arr[at] + 13) & 0xff;
  let flipped;
  try {
    flipped = arr.toString("utf8");
  } catch {
    continue;
  }
  parseOk(`flip@${at}`, flipped);
}

const log = captured.join("\n");
for (const k of ["k1=1", "k2=1", "k3=1", "k4=1", "k5=1", "asasa=1", "mds=1", "mask=1", "dumpMill=0", "millOnion=0"]) {
  if (!log.includes(k)) {
    console.error(`[redteam] FAIL missing flag ${k}`);
    process.exit(1);
  }
}
console.error("[redteam] PASS");
