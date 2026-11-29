#!/usr/bin/env node
/**
 * v0.49 structural + differential selftest.
 * Fengari is Lua 5.3, not Luau. Generic/class sources are interpreter-only.
 * This does not claim the Hostile image is unbreakable.
 */
import { createRequire } from "node:module";
import { lex } from "../dist/lexer/Lexer.js";
import { parseWithErrors } from "../dist/parser/Parser.js";
import { regCompile } from "../dist/vm/RegCompiler.js";
import { interpretChunk, multiReturn } from "../dist/vm/reg-interpret.js";
import { compileSuperops } from "../dist/vm/superop-compiler.js";
import { buildUsedChain } from "../dist/vm/semantic-ir.js";
import { buildProtoDialect } from "../dist/vm/vm-arch-gen.js";
import { diversityScore } from "../dist/vm/diversity-score.js";
import { sealWord, openWord } from "../dist/vm/secure-trampoline.js";
import { emitBenignCover, benignCoverLength, BENIGN_COVER_CAP } from "../dist/vm/benign-cover.js";
import { emitSemanticDecoy } from "../dist/vm/semantic-decoy.js";
import { rewriteCursorAdvances } from "../dist/vm/cursor-split.js";
import { emitAddFamily } from "../dist/vm/handler-families.js";
import { createRegChunk, regEmit, RK_OFFSET } from "../dist/vm/bytecode.js";

const require = createRequire("/workspace/package.json");
const fengari = require("fengari");
const { lua, lauxlib, lualib, to_luastring, to_jsstring } = fengari;

let failed = 0;
function check(name, cond, detail) {
  if (cond) {
    console.log(`ok  ${name}`);
  } else {
    failed++;
    console.error(`FAIL ${name}${detail ? " — " + detail : ""}`);
  }
}

function compileSrc(src) {
  const lx = lex(src);
  check(`lex ${src.slice(0, 32).replace(/\n/g, " ")}`, lx.errors.length === 0, JSON.stringify(lx.errors));
  const parsed = parseWithErrors(lx.tokens);
  check(`parse ${src.slice(0, 32).replace(/\n/g, " ")}`, parsed.errors.length === 0, JSON.stringify(parsed.errors));
  return regCompile(parsed.ast);
}

function jsVal(v) {
  if (v === undefined) return null;
  if (typeof v === "number" && Number.isNaN(v)) return "nan";
  return v;
}

function luaType(v) {
  if (v === null || v === undefined) return "nil";
  if (typeof v === "number") return "number";
  if (typeof v === "string") return "string";
  if (typeof v === "boolean") return "boolean";
  if (typeof v === "function") return "function";
  return "table";
}

function runInterp(src, globals = {}) {
  const chunk = compileSrc(src);
  return interpretChunk(chunk, {
    globals: {
      type: luaType,
      setmetatable: (t, mt) => {
        if (t && typeof t === "object") t.__mt = mt;
        return t;
      },
      ...globals,
    },
  }).values.map(jsVal);
}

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
  const wrapped = src.trimStart().startsWith("return") ? src : src;
  if (lauxlib.luaL_loadstring(L, to_luastring(wrapped)) !== lua.LUA_OK) {
    const msg = to_jsstring(lua.lua_tostring(L, -1));
    throw new Error("load: " + msg);
  }
  if (lua.lua_pcall(L, 0, lua.LUA_MULTRET, 0) !== lua.LUA_OK) {
    const msg = to_jsstring(lua.lua_tostring(L, -1));
    throw new Error("run: " + msg);
  }
  const n = lua.lua_gettop(L);
  const out = [];
  for (let i = 1; i <= n; i++) out.push(luaToJs(L, i));
  lua.lua_close(L);
  return out;
}

function same(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (typeof a[i] === "number" && typeof b[i] === "number") {
      if (Math.abs(a[i] - b[i]) > 1e-9) return false;
    } else if (a[i] !== b[i]) return false;
  }
  return true;
}

const corpus = [
  ["arith", "return 1+2*3-4"],
  ["concat", "return 'a'..'b'"],
  ["if", "local x=1 if x<2 then return 7 else return 8 end"],
  ["for", "local s=0 for i=1,4 do s=s+i end return s"],
  ["vararg", "local function f(a, ...) local x,y=... return a,x,y end return f(1,2,3)"],
  ["multi", "local function p() return 4,5 end local a,b=p() return a,b"],
  ["upvalue", "local x=1 local function inc() x=x+1 return x end return inc()"],
  ["pcall-ok", "local ok,a,b=pcall(function() return 8,9 end) return ok,a,b"],
  ["pcall-err", "local ok,e=pcall(function() error('boom') end) return ok, type(e)=='string'"],
  ["iter", "local function it(s,v) v=(v or 0)+1 if v>s then return nil end return v end local n=0 for i in it,3 do n=n+i end return n"],
];

const pcallJs = (fn, ...args) => {
  try {
    const r = fn(...args);
    if (r && typeof r === "object" && Array.isArray(r.values) && r.values) {
      return multiReturn([true, ...r.values]);
    }
    if (r === undefined) return multiReturn([true]);
    return multiReturn([true, r]);
  } catch (e) {
    return multiReturn([false, e instanceof Error ? e.message : String(e)]);
  }
};

for (const [name, src] of corpus) {
  let luaVals;
  let jsVals;
  try {
    luaVals = runFengari(src);
  } catch (e) {
    check(`fengari ${name}`, false, String(e));
    continue;
  }
  try {
    jsVals = runInterp(src, { pcall: pcallJs, error: (m) => { throw new Error(String(m)); } });
  } catch (e) {
    check(`interp ${name}`, false, String(e));
    continue;
  }
  check(`diff ${name}`, same(jsVals, luaVals), `lua=${JSON.stringify(luaVals)} js=${JSON.stringify(jsVals)}`);
}

// Opcode-level PCALL / XPCALL / VARARG / ITERPREP (compiler emits CALL for pcall()).
{
  const ch = createRegChunk();
  ch.K = ["fn"];
  regEmit(ch, 5, 0, 0, 0); // GETGLOBAL
  regEmit(ch, 40, 0, 1, 0); // PCALL, 0 args, all rets
  regEmit(ch, 29, 0, 0, 0); // RETURN
  const got = interpretChunk(ch, {
    globals: { fn: () => multiReturn([2, 3]) },
  }).values;
  check("op pcall multi", same(got.map(jsVal), [true, 2, 3]), JSON.stringify(got));
}
{
  const ch = createRegChunk();
  ch.K = ["boom", "eh"];
  regEmit(ch, 5, 0, 0, 0);
  regEmit(ch, 5, 1, 1, 0);
  regEmit(ch, 41, 0, 2, 0); // XPCALL
  regEmit(ch, 29, 0, 0, 0);
  const got = interpretChunk(ch, {
    globals: {
      boom: () => { throw new Error("nope"); },
      eh: (m) => multiReturn(["saw:" + m]),
    },
  }).values.map(jsVal);
  check("op xpcall handler", got[0] === false && String(got[1]).includes("nope"), JSON.stringify(got));
}
{
  const ch = createRegChunk();
  ch.isVararg = true;
  ch.nParams = 1;
  regEmit(ch, 35, 1, 0, 0); // VARARG all → R1..
  regEmit(ch, 29, 1, 0, 0);
  const got = interpretChunk(ch, { globals: {} }, [10, 20, 30]).values.map(jsVal);
  check("op vararg list", same(got, [20, 30]), JSON.stringify(got));
}
{
  const ch = createRegChunk();
  const fn = function keep() {};
  ch.K = [];
  // stash fn by abusing a global
  ch.K = ["f", "next"];
  regEmit(ch, 5, 0, 0, 0);
  regEmit(ch, 42, 0, 0, 0); // ITERPREP function stays
  regEmit(ch, 29, 0, 2, 0);
  const got = interpretChunk(ch, { globals: { f: fn, next: function nxt() {} } }).values;
  check("op iter function", got[0] === fn, typeof got[0]);
  const ch2 = createRegChunk();
  ch2.K = ["t", "next"];
  regEmit(ch2, 5, 0, 0, 0);
  regEmit(ch2, 42, 0, 0, 0);
  regEmit(ch2, 29, 0, 4, 0); // 3 results
  const nxt = function nxt() {};
  const table = { 1: "a" };
  const got2 = interpretChunk(ch2, { globals: { t: table, next: nxt } }).values;
  check("op iter table", got2[0] === nxt && got2[1] === table && got2[2] == null, JSON.stringify(got2.map((v) => typeof v)));
}

// Class lowering + generics (Luau; not fengari).
{
  const src = `class Box
  public n: number
  function get(self, n)
    return n + 1
  end
end
return Box.get(nil, 4)`;
  const got = runInterp(src);
  check("class method", same(got, [5]), JSON.stringify(got));
}
{
  const src = `local function id<a>(x: a): a
  return x
end
return id(9)`;
  const got = runInterp(src);
  check("generic fn", same(got, [9]), JSON.stringify(got));
}
{
  const src = `local function id<a>(x: a) -> a
  return x
end
return id(2)`;
  const got = runInterp(src);
  check("arrow return", same(got, [2]), JSON.stringify(got));
}
{
  const src = `export open class Child extends Base
  function __init(self, n)
    return n
  end
end
return Child.__init(nil, 6)`;
  const got = runInterp(src);
  check("export open extends __init", same(got, [6]), JSON.stringify(got));
}
{
  const src = `local function compose<a...>(...: a...): (a...)
  return ...
end
return compose(1, 2)`;
  const got = runInterp(src);
  check("type pack", same(got, [1, 2]), JSON.stringify(got));
}

// Fusion roundtrip: expand SUPER payloads and interpret.
{
  const src = "local a=1 local b=2 local c=a+b return c+4";
  const chunk = compileSrc(src);
  const before = chunk.code.slice();
  const fusion = compileSuperops(chunk, "hostile");
  check("fusion count", fusion.fused > 0, String(fusion.fused));
  const expanded = chunk.code.slice();
  const n = (expanded.length / 4) | 0;
  for (let i = 0; i < n; i++) {
    if (expanded[i * 4] === 63) {
      const steps = fusion.payloads[expanded[i * 4 + 1]];
      check("fusion payload", !!steps && steps.length >= 2, String(steps && steps.length));
      for (let k = 0; k < steps.length; k++) {
        const at = (i + k) * 4;
        expanded[at] = steps[k].op;
        expanded[at + 1] = steps[k].a;
        expanded[at + 2] = steps[k].b;
        expanded[at + 3] = steps[k].c;
      }
    }
  }
  const a = interpretChunk({ ...chunk, code: before }, { globals: {} }).values;
  const b = interpretChunk({ ...chunk, code: expanded }, { globals: {} }).values;
  check("fusion semantic", same(a.map(jsVal), b.map(jsVal)), JSON.stringify([a, b]));
  const chain = buildUsedChain(chunk, fusion.components);
  check("used has SUPER", chain.semantic.includes(63), chain.semantic.join(","));
  const onlyRet = createRegChunk();
  regEmit(onlyRet, 29, 0, 1, 0);
  const dead = buildUsedChain(onlyRet, []);
  check("dead ADD not forced", !dead.semantic.includes(10), dead.semantic.join(","));
}

// Dialect distance + seal + cover + cursor + families.
{
  const encode = Array.from({ length: 64 }, (_, i) => i);
  const d1 = buildProtoDialect(0x11111111, 0, encode);
  const d2 = buildProtoDialect(0x22222222, 1, encode);
  const localOf = (d) => encode.map((c) => d.localOfCanon[c]);
  const score = diversityScore(
    {
      localBySem: localOf(d1),
      handlerSrc: emitAddFamily(d1.addFamily, { R: "R", RK: "RK", vip: "v" }),
      dispatch: d1.dispatch,
      operandFormat: d1.operandFormat,
      state: d1.state,
      argPerm: d1.argPerm,
    },
    {
      localBySem: localOf(d2),
      handlerSrc: emitAddFamily(d2.addFamily, { R: "R", RK: "RK", vip: "v" }),
      dispatch: d2.dispatch,
      operandFormat: d2.operandFormat,
      state: d2.state,
      argPerm: d2.argPerm,
    }
  );
  check("diversity mean", score.mean > 0 && score.isa > 0, JSON.stringify(score));
  let sealOk = true;
  for (let i = 1; i <= 8; i++) {
    const p = (i * 99) >>> 0;
    if (openWord(sealWord(p, 0xabc, i), 0xabc, i) !== p) sealOk = false;
  }
  check("seal roundtrip", sealOk);
  const cover = emitBenignCover();
  check("cover cap", benignCoverLength() <= BENIGN_COVER_CAP && cover.includes("function M.pad") && cover.includes("_epSink"));
  const decoy = emitSemanticDecoy(3);
  check("decoy graph", decoy.includes("_epDec") && !decoy.includes("_epDec("));
  const rewritten = rewriteCursorAdvances("vip=next[vip];vip=b-_CFK", "vip", "next", "_CFK");
  check("cursor split", rewritten.includes("_adv(1)") && rewritten.includes("_jmp(b-_CFK)") && !rewritten.includes("vip=next[vip]"));
  const fam = [0, 1, 2, 3].map((id) => emitAddFamily(id, { R: "R", RK: "RK", vip: "v" }));
  check("add families differ", new Set(fam).size === 4, fam.join("|"));
  void RK_OFFSET;
}

if (failed) {
  console.error(`v0.49 selftest FAILED ${failed}`);
  process.exit(1);
}
console.log("v0.49 selftest passed");
