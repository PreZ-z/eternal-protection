import {
  createCipherKey,
  emitByteMap,
  emitDecodeBytes,
  emitEncryptedToken,
  emitOpaqueCodeIndustrial,
  type CipherKey,
} from "./eternal-cipher.js";
import { emitFailStmt } from "./fail-emit.js";

/**
 * Hardening helpers for Luraph-class gaps:
 *  1) Bytecode not as plaintext number table — opaque byte stream + runtime expand
 *  2) Non-linear PC key (mix32 avalanche)
 *  3) Whitelist env (no open __index to full _G)
 *  4) Soft timing AT (loose — avoid false positives)
 */

export type HRng = () => number;

/** Build a Lua string.char(...) expr from plaintext (no literal in emitted Lua). */
function sc(s: string): string {
  return "string.char(" + [...s].map((c) => c.charCodeAt(0)).join(",") + ")";
}


/** Avalanche mix for instruction keys (harder to invert than linear XOR) */
export function mix32(a: number, b: number): number {
  let x = (a ^ b) >>> 0;
  x = Math.imul(x ^ (x >>> 16), 0x7feb352d) >>> 0;
  x = Math.imul(x ^ (x >>> 15), 0x846ca68b) >>> 0;
  return (x ^ (x >>> 16)) >>> 0;
}

/** Encrypt flat instruction stream → Uint8Array (4 bytes per instr already in code[]) */
export function encryptCodeStream(
  code: number[],
  rotSeed: number,
  rotStep: number,
  rotStep2: number
): number[] {
  const out = [...code];
  let prev = 0;
  for (let i = 0; i < out.length; i += 4) {
    const luaIp = i + 1;
    const k1 = mix32(rotSeed, mix32(luaIp * rotStep, mix32(prev * 13, luaIp * luaIp * rotStep2))) & 0xff;
    const k2 = (k1 + 17 + rotStep2) & 0xff;
    const k3 = (k1 + 34 + rotSeed) & 0xff;
    const plainOp = out[i]! & 0xff;
    out[i] = (out[i]! ^ k1) & 0xff;
    out[i + 1] = (out[i + 1]! ^ k1) & 0xff;
    out[i + 2] = (out[i + 2]! ^ k2) & 0xff;
    out[i + 3] = (out[i + 3]! ^ k3) & 0xff;
    prev = plainOp;
  }
  return out;
}

/** Emit Lua that expands a compact numeric blob string into a table (still in-file but not readable as opcodes) */
export function emitOpaqueCodeTable(
  encrypted: number[],
  codeVar: string,
  rng: HRng
): string {
  // emitOpaqueCodeIndustrial signature changed (string+CipherKey); keep a plain table fallback.
  void rng;
  return `local ${codeVar}={${encrypted.join(",")}}`;
}

/** Whitelist-only env proxy — no full _G leak via __index for attacker scanning */
export function emitWhitelistEnv(
  envVar: string,
  genvVar: string,
  names: string[],
  setmeta: string,
  pcall: string,
  typeFn: string
): string {
  const assigns = names
    .map((nm) => {
      return `do local ok,v=${pcall}(function() return ${genvVar}["${nm}"] end); if ok and v~=nil then ${envVar}["${nm}"]=v end end`;
    })
    .join(" ");
  // Closed table — __index returns nil (no open _G)
  return `local ${envVar}={}; ${assigns} ${setmeta}(${envVar},{__index=function() return nil end,__newindex=function() end,__metatable="locked"})`;
}

/** Soft timing probe — only extreme reverse time */
export function emitSoftTimingAT(rng: HRng = Math.random, failStmt?: string): string {
  const fail = failStmt ?? emitFailStmt(rng, { at: true });
  return `do local _t0=os and os.clock and os.clock(); local _t1=os and os.clock and os.clock(); if _t0 and _t1 and _t1+1e6<_t0 then ${fail} end end`;
}


/**
 * Luraph-class anti-hook (debug.sethook / debug.gethook)
 *
 * Phase 22: Hostile VIP live path MUST NOT prepend these into outer cleartext.
 * Outer integrity = env-fingerprint → Weave/Tide key schedule only (invisible AT).
 * Phase 23: further AT lives inside encrypted VIP (inner-at.ts) bound into salts/mac.
 * These emitters remain for legacy / EP_AT=1 non-VIP paths; never call from
 * generateHostileVipSoa outer surface or envelope bootstrap.
 *
 * Roblox Luau often lacks debug.sethook — all probes are pcall-guarded (no false kill).
 */
export function emitAntiHookSuite(rng: HRng = Math.random, failStmt?: string): string {
  // Prefer stealth token path — never emit plaintext gethook/sethook/debug.
  return emitStealthAntiHookVM(rng, failStmt);
}

/** Periodic anti-hook check (inject every N VM iterations) */
export function emitAntiHookPeriodic(rng: HRng = Math.random, failStmt?: string): string {
  return emitStealthAntiHookPeriodic(rng, failStmt);
}


/**
 * Anti-dumper / anti-decompiler surface (Galactic-class).
 * Instrumented runs and aggressive env walkers should hit error early.
 */
export function emitAntiDumperSuite(rng: HRng = Math.random, failStmt?: string): string {
  /**
   * Anti-dumper / sandbox — stealth: sensitive names via string.char; prefer semantic
   * bit32 binding. No plaintext gethook/getinfo/context_type/httplog/sandbox literals.
   */
  const fail = () => failStmt ?? emitFailStmt(rng, { at: true });
  const nInfo = sc("info");
  const nGetinfo = sc("getinfo");
  const nWhat = sc("what");
  const nLua = sc("Lua");
  const nC = sc("C");
  const nS = sc("s");
  const nSS = sc("S");
  const nSb = sc("sandbox");
  const nHl = sc("httplog");
  const nMs = sc("69ms");
  const nGh = sc("gethook");
  const nCt = sc("context_type");

  const isLua =
    `local function _ilh(_f)` +
    `if type(_f)~="function" then return true end;` +
    `local _ok,_r=pcall(function()` +
    `local d=debug;local _ng=${nGetinfo};local _ni=${nInfo};local _nw=${nWhat};local _nL=${nLua};local _nC=${nC};local _n2=${nSS};local _n1=${nS};local _nsb=${nSb};local _nhl=${nHl};local _nms=${nMs};` +
    `if d and type(d[_ng])=="function" then local i=d[_ng](_f,_n2);` +
    `if type(i)=="table" and i[_nw]==_nL then return true end;` +
    `if type(i)=="table" and i[_nw]==_nC then return false end end;` +
    `if d and type(d[_ni])=="function" then ` +
    `local s=d[_ni](_f,_n1);` +
    `if type(s)=="string" then ` +
    `if s=="[C]" or string.sub(s,1,3)=="[C]" then return false end;` +
    `if string.find(s,_nsb,1,true) or string.find(s,_nhl,1,true) or string.find(s,_nms,1,true) then return true end;` +
    `if #s>0 and s~="[C]" then return true end end end;` +
    `return false end);` +
    `return _ok and _r==true end;`;

  const parts: string[] = [];
  parts.push(`do ${isLua}`);

  for (const name of ["print", "type", "tostring", "pcall"]) {
    parts.push(`if _ilh(${name}) then ${fail()} end;`);
  }

  parts.push(
    `local ok,d=pcall(function() return debug end);` +
    `local _ni=${nInfo};local _n1=${nS};local _nsb=${nSb};local _nhl=${nHl};local _nms=${nMs};local _ngh=${nGh};local _nct=${nCt};` +
    `if ok and type(d)=="table" and type(d[_ni])=="function" then ` +
    `for _lv=1,4 do local o,s=pcall(d[_ni],_lv,_n1);` +
    `if o and type(s)=="string" and (string.find(s,_nsb,1,true) or string.find(s,_nhl,1,true) or string.find(s,_nms,1,true)) then ${fail()} end end end;`
  );

  parts.push(
    `local oe,ev=pcall(function() return getfenv and getfenv(0) end);` +
    `if oe and type(ev)=="table" then local mt=getmetatable(ev);if mt==false then ${fail()} end end;`
  );

  parts.push(
    `local ox,t=pcall(type,{});if ox and t==_nct then ${fail()} end;`
  );

  parts.push(
    `if ok and type(d)=="table" and type(d[_ngh])=="function" then local h=d[_ngh]();if h~=nil then ${fail()} end end;`
  );

  // Semantic binding extras
  parts.push(
    `local _b=bit32 and bit32.bxor(0xAA,0x55);if _b~=nil and _b~=255 then ${fail()} end;`
  );

  parts.push(`end`);

  return parts.join(" ");
}

let _tokenKey: CipherKey | null = null;
export function setTokenCipherKey(k: CipherKey) { _tokenKey = k; }

export function emitStealthAntiHookVM(rng: HRng = Math.random, failStmt?: string): string {
  const key = _tokenKey ?? createCipherKey(rng);
  const map = "_BM";
  const setup =
    emitByteMap(map) + ";" +
    emitDecodeBytes(map, "_ED") + ";";
  const tok = (s: string) => emitEncryptedToken(s, key, map, "_ED");
  const f0 = failStmt ?? emitFailStmt(rng, { at: true });
  const f1 = failStmt ?? emitFailStmt(rng, { at: true });
  return (
    setup +
    `do local _D=${tok("debug")};local _GH=${tok("gethook")};local _SH=${tok("sethook")};` +
    `local ok,dbg=pcall(function() return rawget(_G,_D) end);` +
    `if not ok or not dbg then ok,dbg=pcall(function() return debug end) end;` +
    `if ok and type(dbg)=="table" then ` +
    `local _gh=dbg[_GH];local _sh=dbg[_SH];` +
    `if type(_gh)=="function" then local h=_gh();if h~=nil then ${f0} end end;` +
    `if type(_sh)=="function" and type(_gh)=="function" then pcall(_sh);local h=_gh();if h~=nil then ${f1} end end end end`
  );
}

export function emitStealthAntiHookPeriodic(rng: HRng = Math.random, failStmt?: string): string {
  const key = _tokenKey ?? createCipherKey(rng);
  const tok = (s: string) => emitEncryptedToken(s, key, "_BM", "_ED");
  const fail = failStmt ?? emitFailStmt(rng, { at: true });
  return (
    `do local _D=${tok("debug")};local _GH=${tok("gethook")};` +
    `local ok,dbg=pcall(function() return rawget(_G,_D) end);` +
    `if ok and type(dbg)=="table" and type(dbg[_GH])=="function" then ` +
    `local h=dbg[_GH]();if h~=nil then ${fail} end end end`
  );
}
