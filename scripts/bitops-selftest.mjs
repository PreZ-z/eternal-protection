#!/usr/bin/env node
/**
 * Phase 68: arithmetic bit core matches JS uint32 / Lua bit32, and never
 * spells the letters bit32.
 */
import { createRequire } from "node:module";
import { createCustomBitops } from "../dist/vm/custom-bitops.js";
import { emitArithBitPreamble, emitCompactBitOp } from "../dist/vm/arith-bitops.js";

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

function u32(n) {
  return n >>> 0;
}

function ref(op, a, b) {
  a = u32(a);
  b = b === undefined ? 0 : u32(b);
  if (op === "band") return a & b;
  if (op === "bor") return a | b;
  if (op === "bxor") return a ^ b;
  if (op === "bnot") return ~a >>> 0;
  const n = b & 31;
  if (op === "lshift") return n === 0 ? a : ((a << n) >>> 0);
  if (op === "rshift") return a >>> n;
  if (op === "lrotate") return n === 0 ? a : ((a << n) | (a >>> (32 - n))) >>> 0;
  if (op === "rrotate") return n === 0 ? a : ((a >>> n) | (a << (32 - n))) >>> 0;
  throw new Error(op);
}

const CASES = [
  ["band", 0xff00ff00, 0x0ff00ff0],
  ["band", 0xffffffff, 0x000000ff],
  ["band", -1, 255],
  ["bor", 0xf0, 0x0f],
  ["bxor", 0xff00, 0x0ff0],
  ["bxor", 0xffffffff, 0xffffffff],
  ["bnot", 0, 0],
  ["bnot", 1, 0],
  ["lshift", 1, 8],
  ["lshift", 0x80000001, 1],
  ["rshift", 0x80000000, 1],
  ["rshift", 256, 8],
  ["lrotate", 0x80000001, 1],
  ["rrotate", 0x80000001, 1],
  ["lrotate", 0x12345678, 0],
  ["band", 0, 0xffffffff],
];

function runLua(src) {
  const L = lauxlib.luaL_newstate();
  lualib.luaL_openlibs(L);
  const st = lauxlib.luaL_loadbuffer(L, to_luastring(src), Buffer.byteLength(src), to_luastring("=bit"));
  if (st !== lua.LUA_OK) {
    throw new Error(to_jsstring(lua.lua_tostring(L, -1)));
  }
  const rst = lua.lua_pcall(L, 0, 1, 0);
  if (rst !== lua.LUA_OK) {
    throw new Error(to_jsstring(lua.lua_tostring(L, -1)));
  }
  return lua.lua_tointeger(L, -1);
}

function names() {
  return {
    band: "band",
    bor: "bor",
    bxor: "bxor",
    bnot: "bnot",
    lshift: "lshift",
    rshift: "rshift",
    lrotate: "lrotate",
    rrotate: "rrotate",
  };
}

function ids() {
  return {
    tableLocal: "T",
    u32: "U",
    p2: "P",
    disp: "D",
    band2: "ba",
    bor2: "bo",
    bxor2: "bx",
    peel: "pe",
    tAnd: "tA",
    tOr: "tO",
    tXor: "tX",
  };
}

for (const style of [0, 1, 2]) {
  for (const mba of [false, true]) {
    const rng = rngFrom(0x68b10000 + style * 17 + (mba ? 3 : 0));
    const { lua } = emitArithBitPreamble(rng, names(), ids(), {
      style,
      mbaBxor: mba,
      mbaBor: false,
    });
    if (/bit32/.test(lua)) throw new Error("style " + style + " spelled bit32");
    const checks = CASES.map(([op, a, b]) => {
      const want = ref(op, a, b);
      if (op === "bnot") return `if ${op}(${a})~=${want} then error("${op} ${a}") end`;
      return `if ${op}(${a},${b})~=${want} then error("${op} ${a} ${b} got "..tostring(${op}(${a},${b}))) end`;
    }).join(";");
    const src = lua + checks + ";return 1";
    const got = runLua(src);
    if (got !== 1) throw new Error("style " + style + " mba=" + mba + " failed");
  }
  console.error("[bitops] PASS arithmetic style", style);
}

{
  const ops = createCustomBitops(rngFrom(0x68facade));
  const pre = ops.emitPreamble();
  if (/bit32/.test(pre)) throw new Error("preamble spelled bit32");
  const rw = ops.rewrite("local x=bit32.bxor(1,2);local y=bit32.band(x,7);local z=bit32.lrotate(y,3)");
  if (/bit32/.test(rw)) throw new Error("rewrite left bit32");
  if (rw.includes("bit32.bxor")) throw new Error("rewrite missed bxor");
  const compact = emitCompactBitOp("bxor", rngFrom(1));
  if (/bit32/.test(compact)) throw new Error("compact spelled bit32");
  console.error("[bitops] PASS façade rewrite + no bit32 token");
}

console.error("[bitops] PASS all kernel styles vs uint32");
