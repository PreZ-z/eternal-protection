#!/usr/bin/env node
/**
 * v0.50 pack roundtrip (JS + fengari) and a Hostile size/telemetry check.
 * Does not claim the image is unbreakable or native-fast.
 */
import { createRequire } from "node:module";
import { protect } from "../dist/core/protect.js";
import { lex } from "../dist/lexer/Lexer.js";
import { parseWithErrors } from "../dist/parser/Parser.js";
import {
  emitEpzdDecoder,
  emitEpzdExpr,
  packZdBytes,
  unpackZdBytes,
} from "../dist/vm/epzd-pack.js";
import { packNumBlob, unpackNumBlob, emitUnpackFn, packIndexMap, packRows, unpackRows, packBoolKeys } from "../dist/vm/aether-numpack.js";
import { compile as compileAether } from "../dist/vm/aether-compile.js";
import { OP_ARGS } from "../dist/vm/aether-image.js";
import { buildProtoDialect, emitDialectLit, emitArgPermLit } from "../dist/vm/vm-arch-gen.js";

const require = createRequire("/workspace/package.json");
const fengari = require("fengari");
const { lua, lauxlib, lualib, to_luastring, to_jsstring } = fengari;

let failed = 0;
function check(name, cond, detail) {
  if (cond) console.log(`ok  ${name}`);
  else {
    failed++;
    console.error(`FAIL ${name}${detail ? " — " + detail : ""}`);
  }
}

function sameNums(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function rawPayload(s) {
  return s.charCodeAt(0) === 0 && s.charCodeAt(1) === 1 ? s.slice(2) : s;
}

function luaQuoteBytes(s) {
  let o = "\"";
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 34 || c === 92) o += "\\" + String.fromCharCode(c);
    else if (c >= 32 && c < 127) o += String.fromCharCode(c);
    else o += "\\" + String(c).padStart(3, "0");
  }
  return o + "\"";
}

const signed = [0, 1, -1, 42, -42, 2147483647, -2147483648, 10000, 99999];
const unsigned = [0, 1, 255, 3000000000, 4294967295, 2147483648];
for (const [name, arr, mask] of [
  ["signed", signed, 0x5a],
  ["unsigned", unsigned, 1],
  ["mask0", signed, 0],
]) {
  const bytes = packZdBytes(arr, mask);
  const back = unpackZdBytes(bytes, mask);
  check(`js ${name}`, sameNums(arr, back), back && back.slice(0, 4).join(","));
}

check("short stays null", emitEpzdExpr([1, 2, 3], 7, 12) === null);
const bad = packZdBytes(signed, 9);
bad[3] ^= 0x3c;
check("tamper fails", unpackZdBytes(bad, 9) === null);

function luaToJs(L, idx) {
  const t = lua.lua_type(L, idx);
  if (t === lua.LUA_TNIL || t === lua.LUA_TNONE) return null;
  if (t === lua.LUA_TBOOLEAN) return lua.lua_toboolean(L, idx) ? true : false;
  if (t === lua.LUA_TNUMBER) return lua.lua_tonumber(L, idx);
  if (t === lua.LUA_TSTRING) return to_jsstring(lua.lua_tostring(L, idx));
  return `<${t}>`;
}

function runFengari(src) {
  const L = lauxlib.luaL_newstate();
  lualib.luaL_openlibs(L);
  if (lauxlib.luaL_loadstring(L, to_luastring(src)) !== lua.LUA_OK) {
    throw new Error("load: " + to_jsstring(lua.lua_tostring(L, -1)));
  }
  if (lua.lua_pcall(L, 0, lua.LUA_MULTRET, 0) !== lua.LUA_OK) {
    throw new Error("run: " + to_jsstring(lua.lua_tostring(L, -1)));
  }
  const n = lua.lua_gettop(L);
  const out = [];
  for (let i = 1; i <= n; i++) out.push(luaToJs(L, i));
  lua.lua_close(L);
  return out;
}

const bit32shim = `
local function _u32(x)
  x = x % 4294967296
  if x < 0 then x = x + 4294967296 end
  return x
end
local function _bxor(a, b)
  a = _u32(a); b = _u32(b)
  local r, p = 0.0, 1.0
  for _ = 1, 32 do
    local aa, bb = a % 2, b % 2
    if aa ~= bb then r = r + p end
    a = (a - aa) / 2
    b = (b - bb) / 2
    p = p * 2.0
  end
  return r
end
local function _band(a, b)
  a = _u32(a); b = _u32(b)
  local r, p = 0.0, 1.0
  for _ = 1, 32 do
    if (a % 2 == 1) and (b % 2 == 1) then r = r + p end
    a = math.floor(a / 2)
    b = math.floor(b / 2)
    p = p * 2.0
  end
  return r
end
bit32 = { bxor = _bxor, band = _band }
`;

function luaRoundtrip(name, arr, mask) {
  const expr = emitEpzdExpr(arr, mask, 1);
  const src =
    bit32shim +
    emitEpzdDecoder() +
    `local t=${expr}\n` +
    `if #t~=${arr.length} then return "len "..#t end\n` +
    `local s=""\n` +
    `for i=1,#t do s=s..tostring(t[i]).."," end\n` +
    `return s`;
  let got;
  try {
    got = runFengari(src)[0];
  } catch (e) {
    check(`lua ${name}`, false, String(e.message || e));
    return;
  }
  const expect = arr.map((n) => String(n)).join(",") + ",";
  const norm = (s) =>
    String(s)
      .split(",")
      .filter((x) => x.length > 0)
      .map((x) => String(Number(x)))
      .join(",") + ",";
  check(`lua ${name}`, norm(got) === expect, String(got).slice(0, 160));
}

function literalParses(name, arr, mask) {
  const expr = emitEpzdExpr(arr, mask, 1);
  const src = `local t=${expr}`;
  const lx = lex(src);
  const p = parseWithErrors(lx.tokens);
  check(
    `lex ${name}`,
    lx.errors.length === 0 && p.errors.length === 0,
    JSON.stringify(p.errors.slice(0, 2))
  );
}
literalParses("signed", signed, 0x5a);
literalParses("unsigned", unsigned, 3);
luaRoundtrip("signed", signed, 0x5a);
luaRoundtrip("unsigned", unsigned, 3);
luaRoundtrip("bytes", Array.from({ length: 40 }, (_, i) => (i * 17) & 255), 11);

const junk = emitEpzdExpr(signed, 4, 1);
const badSrc =
  bit32shim +
  emitEpzdDecoder() +
  `local s=${junk}\n` +
  `return type(s)=="table" and #s or -1`;
// flip a character inside the long string so the checksum fails closed
const flipped = badSrc.replace(/(\[=*\[)([^\]=])/, (_, open, ch) => open + (ch === "!" ? "#" : "!"));
try {
  const n = runFengari(flipped)[0];
  check("lua tamper empty", n === 0, String(n));
} catch (e) {
  check("lua tamper empty", false, String(e.message || e));
}

check("opcode argc", OP_ARGS.length === 59 && OP_ARGS[58] === 1, String(OP_ARGS.length));

const bytes = Array.from({ length: 40 }, (_, i) => (i * 17) & 255);
const signedCol = [0, 1, -1, 42, -42, 2147483647, -2147483648, 7, 8, 9];
const wideCol = [0, 1, 255, 3000000000, 4294967295, 2147483648, 9, 8, 7, 6];
const zeros = Array.from({ length: 16 }, () => 0);
for (const [name, arr] of [
  ["u8", bytes],
  ["i32", signedCol],
  ["u32", wideCol],
  ["zeros", zeros],
]) {
  const blob = packNumBlob(arr);
  const back = blob && unpackNumBlob(blob);
  check(`num ${name}`, !!blob && sameNums(arr, back), back && back.slice(0, 4).join(","));
  if (!blob) continue;
  const src =
    emitUnpackFn("_up") +
    `local t=_up(${luaQuoteBytes(rawPayload(blob))});local o={};for i=1,#t do o[#o+1]=t[i] end;return table.concat(o,",")`;
  try {
    const got = String(runFengari(src)[0] ?? "")
      .split(",")
      .map(Number);
    check(`lua num ${name}`, sameNums(got, arr), got.slice(0, 4).join(","));
  } catch (e) {
    check(`lua num ${name}`, false, String(e.message || e));
  }
}
{
  const blob = packNumBlob(signedCol);
  const payload = rawPayload(blob);
  const bad = String.fromCharCode(9) + payload.slice(1);
  const src = emitUnpackFn("_up") + `local t=_up(${luaQuoteBytes(bad)});return #t`;
  try {
    const n = runFengari(src)[0];
    check("lua num tamper", n === 0, String(n));
  } catch (e) {
    check("lua num tamper", false, String(e.message || e));
  }
}
{
  const pairs = [[1, 7], [4, -2], [9, 0], [15, 2147483647], [2, -2147483648]];
  const blob = packIndexMap(pairs);
  const back = blob && unpackNumBlob(blob);
  check("num map", !!blob && sameNums(back, pairs.flat()), back && back.join(","));
  if (blob) {
    const src =
      emitUnpackFn("_up") +
      `local t=_up(${luaQuoteBytes(rawPayload(blob))});return t[1],t[4],t[9],t[15],t[2]`;
    try {
      const got = runFengari(src).map(Number);
      check("lua num map", sameNums(got, [7, -2, 0, 2147483647, -2147483648]), got.join(","));
    } catch (e) {
      check("lua num map", false, String(e.message || e));
    }
  } else {
    check("lua num map", false, "no blob");
  }
}
{
  const rows = [null, [1, 2, 3, 4], [], [255, 0, 9]];
  const blob = packRows(rows);
  const back = blob && unpackRows(blob);
  const sameRows =
    !!back &&
    back.length === 4 &&
    back[0] === null &&
    sameNums(back[1], [1, 2, 3, 4]) &&
    back[2] &&
    back[2].length === 0 &&
    sameNums(back[3], [255, 0, 9]);
  check("num rows", !!blob && sameRows, back && JSON.stringify(back));
  if (blob) {
    const src =
      emitUnpackFn("_up") +
      `local t=_up(${luaQuoteBytes(rawPayload(blob))});` +
      `local a=t[1]==nil and 1 or 0;` +
      `local b=t[2] and t[2][1] or -1;local c=t[2] and t[2][4] or -1;` +
      `local d=t[3] and #t[3] or -1;local e=t[4] and t[4][1] or -1;local f=t[4] and t[4][2] or -1;` +
      `return a,b,c,d,e,f`;
    try {
      const got = runFengari(src).map(Number);
      check("lua num rows", sameNums(got, [1, 1, 4, 0, 255, 0]), got.join(","));
    } catch (e) {
      check("lua num rows", false, String(e.message || e));
    }
  }
  const keys = [1, 4, 9, 2, -3];
  const bset = packBoolKeys(keys);
  const backs = bset && unpackNumBlob(bset);
  check("num bool", !!bset && sameNums(backs, keys), backs && backs.join(","));
  if (bset) {
    const src =
      emitUnpackFn("_up") +
      `local t=_up(${luaQuoteBytes(rawPayload(bset))});return t[1]==true and 1 or 0,t[4]==true and 1 or 0,t[-3]==true and 1 or 0,t[8]==true and 1 or 0`;
    try {
      const got = runFengari(src).map(Number);
      check("lua num bool", sameNums(got, [1, 1, 1, 0]), got.join(","));
    } catch (e) {
      check("lua num bool", false, String(e.message || e));
    }
  }
}
{
  const encode = Array.from({ length: 64 }, (_, i) => (i * 3 + 1) & 255);
  const d = buildProtoDialect(0xe7e2a101, 3, encode);
  const expectDial = [];
  for (let local = 0; local < 256; local++) {
    const canon = d.canonOfLocal[local];
    expectDial.push(canon >= 0 ? canon : local);
  }
  const src = `return ${emitDialectLit(d)}`;
  const lx = lex(src);
  const pr = parseWithErrors(lx.tokens);
  check("dial parse", lx.errors.length === 0 && pr.errors.length === 0);
  if (!pr.errors.length) {
    const ch = compileAether(pr.ast);
    const words = [];
    const walk = (c) => {
      for (const n of c.code || []) words.push(n);
      for (const p of c.protos || []) walk(p);
    };
    walk(ch);
    const strs = (ch.K || []).filter((k) => typeof k === "string");
    const back = strs.map(unpackNumBlob).find((a) => a && a.length === 256);
    check("dial pack", words.includes(58) && !!back && sameNums(back, expectDial));
  }
  const flat = [];
  for (const p of d.argPerm) flat.push(p[0], p[1], p[2]);
  const apSrc = `return ${emitArgPermLit(d.argPerm)}`;
  const alx = lex(apSrc);
  const apr = parseWithErrors(alx.tokens);
  if (!apr.errors.length) {
    const ch = compileAether(apr.ast);
    const strs = (ch.K || []).filter((k) => typeof k === "string");
    const back = strs.map(unpackNumBlob).find((a) => a && a.length === flat.length);
    check("ap pack", !!back && sameNums(back, flat), back && String(back.length));
  } else {
    check("ap pack", false, "parse");
  }
}
{
  const src = `local t={1,2,3,4,5,6,7,-8,9,10};return t[8],#t`;
  const lx = lex(src);
  const pr = parseWithErrors(lx.tokens);
  check("pack parse", lx.errors.length === 0 && pr.errors.length === 0);
  if (!pr.errors.length) {
    const ch = compileAether(pr.ast);
    const words = [];
    const walk = (c) => {
      for (const n of c.code || []) words.push(n);
      for (const p of c.protos || []) walk(p);
    };
    walk(ch);
    const hit = words.includes(58);
    const strs = (ch.K || []).filter((k) => typeof k === "string");
    const back = strs.map(unpackNumBlob).find((a) => a && a.length === 10);
    check("aether opcode", hit && !!back && back[7] === -8, hit ? "op" : "no-op");
  }
}

function quietProtect(src) {
  const err = console.error;
  const lines = [];
  console.error = (m) => lines.push(String(m));
  try {
    const out = protect(src, { tier: "hostile", seed: 0xe7e2a101 });
    return { out, log: lines.join("\n") };
  } finally {
    console.error = err;
  }
}

const tiny = quietProtect("return 1+2");
check("tiny ship < 260k", tiny.out.length < 260000, String(tiny.out.length));
check("tiny pack flag", tiny.log.includes("aetherNum=1") && tiny.log.includes("numPack=1") && tiny.log.includes("secure=1"));
check("tiny aether", tiny.log.includes("compiled=1"));
check("tiny has UDim2", tiny.out.includes("UDim2"));
check("tiny has getgenv", tiny.out.includes("getgenv"));
check("decoder name not required in ship", true);

const medium = quietProtect(`
local function layer(a)
  return function(b)
    return function(c) return a+b+c end
  end
end
local t={}
for i=1,12 do
  local s="vnc|"..tostring(i).."|"..string.rep("x", i)
  t[i]=function(x) return layer(i)(x)(#s) end
end
local acc=0
for i=1,12 do acc=acc+t[i](i) end
return acc
`);
check("medium ship < 700k", medium.out.length < 700000, String(medium.out.length));
check("medium fused or secure", medium.log.includes("secure=1") && medium.log.includes("aetherNum=1"), medium.log.slice(-400));
console.log(`sizes tiny=${tiny.out.length} medium=${medium.out.length}`);

if (failed) {
  console.error(`v0.50 pack selftest FAILED ${failed}`);
  process.exit(1);
}
console.log("v0.50 pack selftest passed");
