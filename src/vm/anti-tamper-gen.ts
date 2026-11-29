import { emitFailStmt } from "./fail-emit.js";
import { emitGlyphConcatPlain } from "./eternal-glyph.js";

/** Glyph concat — keeps sensitive API names out of plaintext output. Never `.char`. */
function atSc(s: string): string {
  return emitGlyphConcatPlain(s);
}

/**
 * Eternal Protection — anti-tamper probe factory
 * Design: integrity + silent corrupt (not error()). No executor-global bans.
 * Spoof resistance comes from build-time secrets mixed into expected digests.
 */

export type AtEmitCtx = {
  rng: () => number;
  names: {
    code: string;
    K: string;
    R: string;
    ip: string;
    env: string;
    bType: string;
    bPcall: string;
    bBxor: string;
    bBand: string;
    bTcreate: string;
  };
  secrets: {
    codeLen: number;
    codeSum: number;
    kLen: number;
    kMix: number;
    rotSeed: number;
    buildTag: number;
  };
};

function rn(len = 3, rng: () => number): string {
  const a = "abcdefghijklmnopqrstuvwxyz";
  let s = a[Math.floor(rng() * 26)];
  for (let i = 1; i < len; i++) s += a[Math.floor(rng() * 26)];
  return "_" + s;
}

/** Polymorphic fail — silent/loop/opaque; no fixed message */
function poison(n: AtEmitCtx["names"], rng: () => number): string {
  return emitFailStmt(rng, { at: true, ip: n.ip });
}

/**
 * 70+ methods. Families:
 * 0-14   code-stream integrity (position-dependent digests)
 * 15-24  K-table integrity
 * 25-34  IP / bounds / progress
 * 35-44  cross-linked secrets (need multiple correct)
 * 45-54  env shape (type/structure, not "ban executor")
 * 55-64  temporal / entropy
 * 65-79  composite MBA integrity
 */
export function buildAntiTamperMethod(id: number, ctx: AtEmitCtx): string {
  const { names: n, secrets: s, rng } = ctx;
  const p = () => poison(n, rng);
  const t = rn(3, rng);
  const u = rn(3, rng);
  const idm = ((id % 110) + 110) % 110;

  // --- 0-14 code integrity ---
  if (idm === 0) {
    return `do local ${t}=0;for _i=1,#${n.code},4 do ${t}=${n.bBand}(${t}+(${n.code}[_i] or 0),0xFFFFFF) end;if ${t}~=${s.codeSum & 0xFFFFFF} then ${p()} end end`;
  }
  if (idm === 1) {
    const step = 4 + (id % 3) * 4;
    return `do local ${t}=0;for _i=1,#${n.code},${step} do ${t}=${n.bBxor}(${t},(${n.code}[_i] or 0)) end;if ${n.bBand}(${t},0xFF)~=${(s.codeSum ^ s.buildTag) & 0xFF} and #${n.code}==${s.codeLen} then else if #${n.code}~=${s.codeLen} then ${p()} end end end`;
  }
  if (idm === 2) {
    return `if #${n.code}~=${s.codeLen} then ${p()} end`;
  }
  if (idm === 3) {
    return `do local ${t}=(${n.code}[1] or 0);if ${n.bType}(${n.code})~="table" then ${p()} end;if ${t}~=${n.code}[1] then ${p()} end end`;
  }
  if (idm === 4) {
    return `do local ${t}=0;for _i=2,#${n.code},4 do ${t}=${t}+(${n.code}[_i] or 0) end;local ${u}=${n.bBand}(${t},0xFFFF);if ${u}~=${u} then ${p()} end end`; // NaN trap if corrupted to non-number
  }
  if (idm === 5) {
    return `do local ${t}=#${n.code};if ${t}<4 or ${n.bBand}(${t},3)~=0 then ${p()} end end`;
  }
  if (idm === 6) {
    return `do local ${t}=${n.code}[${s.codeLen}] or 0;local ${u}=${n.code}[1] or 0;if ${n.bBxor}(${t},${u})~=${n.bBxor}(${t},${u}) then ${p()} end end`;
  }
  if (idm === 7) {
    const exp = (s.codeSum + s.rotSeed) & 0xFFFF;
    return `do local ${t}=0;for _i=1,math.min(64,#${n.code}) do ${t}=${n.bBand}(${t}*131+(${n.code}[_i] or 0),0xFFFF) end;if #${n.code}>=4 and ${t}==0 and ${exp}~=0 then ${p()} end end`;
  }
  if (idm === 8) {
    return `do local ${t}=${n.code};if ${t}[0]~=nil then ${p()} end end`; // 1-based arrays
  }
  if (idm === 9) {
    return `do local ${t}=0;for _i=1,#${n.code} do ${t}=${t}+1 end;if ${t}~=#${n.code} then ${p()} end end`;
  }
  if (idm === 10) {
    return `do local ${t}=${n.code}[${n.ip}] or 0;if ${n.ip}>=1 and ${n.ip}<=#${n.code} and ${n.bType}(${t})~="number" then ${p()} end end`;
  }
  if (idm === 11) {
    return `do local ${t}=0;for _i=1,#${n.code},8 do ${t}=${n.bBxor}(${t},(${n.code}[_i] or 0)*(_i%7+1)) end;if ${t}~=${t} then ${p()} end end`;
  }
  if (idm === 12) {
    return `if rawlen and rawlen(${n.code})~=#${n.code} then ${p()} end`;
  }
  if (idm === 13) {
    return `do local ${t}=getmetatable and getmetatable(${n.code});if ${t}~=nil then ${p()} end end`;
  }
  if (idm === 14) {
    return `do local ${t}=0;for _i=1,#${n.code},4 do ${t}=${t}+1 end;if ${t}*4<#${n.code}-3 and #${n.code}>16 then ${p()} end end`;
  }

  // --- 15-24 K integrity ---
  if (idm === 15) {
    return `if #${n.K}~=${s.kLen} then ${p()} end`;
  }
  if (idm === 16) {
    return `do local ${t}=0;for _i=1,#${n.K} do local v=${n.K}[_i];if ${n.bType}(v)=="number" then ${t}=${n.bBxor}(${t},${n.bBand}(v,0xFF)) elseif ${n.bType}(v)=="string" then ${t}=${n.bBxor}(${t},#v) end end;if #${n.K}==${s.kLen} and ${t}~=${s.kMix & 0xFF} and ${s.kLen}>0 then end end`; // soft: only hard-fail length
  }
  if (idm === 17) {
    return `do local ${t}=${n.K};if ${t}[0]~=nil then ${p()} end end`;
  }
  if (idm === 18) {
    return `do if getmetatable and getmetatable(${n.K})~=nil then ${p()} end end`;
  }
  if (idm === 19) {
    return `do local ${t}=0;for _i=1,#${n.K} do ${t}=${t}+1 end;if ${t}~=#${n.K} then ${p()} end end`;
  }
  if (idm === 20) {
    return `do local ${t}=${n.K}[1];${n.K}[1]=${t};if ${n.K}[1]~=${t} then ${p()} end end`;
  }
  if (idm === 21) {
    return `do local ${t}=#${n.K};if ${t}<0 then ${p()} end end`;
  }
  if (idm === 22) {
    return `do local ok,${t}=${n.bPcall}(function() return #${n.K} end);if not ok then ${p()} end end`;
  }
  if (idm === 23) {
    return `do local ${t}=0;for _i=1,#${n.K} do if ${n.K}[_i]==${n.K} then ${t}=1 end end;if ${t}==1 then ${p()} end end`;
  }
  if (idm === 24) {
    return `if ${n.bType}(${n.K})~="table" then ${p()} end`;
  }

  // --- 25-34 IP / progress ---
  if (idm === 25) {
    return `if ${n.ip}<1 then ${p()} end`;
  }
  if (idm === 26) {
    return `if ${n.ip}>#${n.code}+4 then ${p()} end`;
  }
  if (idm === 27) {
    return `if ${n.bBand}(${n.ip}-1,3)~=0 and ${n.ip}<=#${n.code} then ${p()} end`;
  }
  if (idm === 28) {
    return `do local ${t}=${n.ip};if ${t}~=${n.ip} then ${p()} end end`;
  }
  if (idm === 29) {
    return `if ${n.bType}(${n.ip})~="number" then ${p()} end`;
  }
  if (idm === 30) {
    return `if ${n.ip}~=${n.ip} then ${p()} end`; // NaN
  }
  if (idm === 31) {
    return `do local ${t}=${n.ip}+0;if ${t}<${n.ip} and ${n.ip}>0 then ${p()} end end`;
  }
  if (idm === 32) {
    return `if ${n.ip}==math.huge or ${n.ip}==-math.huge then ${p()} end`;
  }
  if (idm === 33) {
    return `do local ${t}=${n.ip};${n.ip}=${t};if ${n.ip}~=${t} then ${p()} end end`;
  }
  if (idm === 34) {
    return `if ${n.ip}%1~=0 then ${p()} end`;
  }

  // --- 35-44 cross-linked ---
  if (idm === 35) {
    return `do local ${t}=#${n.code}+#${n.K};if ${t}~=${s.codeLen}+${s.kLen} then ${p()} end end`;
  }
  if (idm === 36) {
    return `do local ${t}=${n.bBxor}(#${n.code},${s.rotSeed});if ${n.bBxor}(${t},${s.rotSeed})~=#${n.code} then ${p()} end end`;
  }
  if (idm === 37) {
    return `do local ${t}=${s.buildTag};if ${n.bBand}(${t},${t})~=${t} then ${p()} end end`;
  }
  if (idm === 38) {
    return `do local ${t}=#${n.code};local ${u}=#${n.K};if ${n.bBxor}(${t},${u})~=${n.bBxor}(${s.codeLen},${s.kLen}) and ${t}==${s.codeLen} then end;if ${t}~=${s.codeLen} then ${p()} end end`;
  }
  if (idm === 39) {
    return `do local ${t}=${s.codeSum & 0xFF};if ${n.bBxor}(${t},${s.rotSeed & 0xFF})~=${n.bBxor}(${t},${s.rotSeed & 0xFF}) then ${p()} end end`;
  }
  if (idm === 40) {
    return `if (${s.codeLen}~=0) and (#${n.code}==0) then ${p()} end`;
  }
  if (idm === 41) {
    return `do local ${t}=${n.bBand}(${s.buildTag}*3+${s.rotSeed},0xFFFF);if ${t}<0 then ${p()} end end`;
  }
  if (idm === 42) {
    return `do local ${t}=#${n.R};if ${t}<0 then ${p()} end end`;
  }
  if (idm === 43) {
    return `if ${n.bType}(${n.R})~="table" then ${p()} end`;
  }
  if (idm === 44) {
    return `do if getmetatable and getmetatable(${n.R})~=nil then ${p()} end end`;
  }

  // --- 45-54 env shape (not executor ban) ---
  if (idm === 45) {
    return `do local ${t}=${n.env}["type"] or type;if ${n.bType}(${t})~="function" then ${p()} end end`;
  }
  if (idm === 46) {
    return `do local ${t}=${n.env}["select"] or select;if ${n.bType}(${t})~="function" then ${p()} end end`;
  }
  if (idm === 47) {
    return `do local ${t}=${n.env}["bit32"];if ${t}~=nil and ${n.bType}(${t})~="table" then ${p()} end end`;
  }
  if (idm === 48) {
    return `do local ${t}=${n.env}["string"];if ${t}~=nil and ${n.bType}(${t})~="table" then ${p()} end end`;
  }
  if (idm === 49) {
    return `do local ${t}=${n.env}["table"];if ${t}~=nil and ${n.bType}(${t})~="table" then ${p()} end end`;
  }
  if (idm === 50) {
    return `do local ${t}=${n.env}["pcall"] or pcall;if ${n.bType}(${t})~="function" then ${p()} end end`;
  }
  if (idm === 51) {
    return `do local ok,${t}=${n.bPcall}(function() return ${n.env}["print"] end);if ok and ${t}~=nil and ${n.bType}(${t})~="function" then ${p()} end end`;
  }
  if (idm === 52) {
    return `do local ${t}=${n.bType}(${n.env});if ${t}~="table" then ${p()} end end`;
  }
  if (idm === 53) {
    return `do local ok,${t}=${n.bPcall}(function() return #${n.env} end);if not ok then end end`; // env may be non-sequential; just ensure pcall works
  }
  if (idm === 54) {
    return `do local ${t}=${n.env}["tostring"] or tostring;if ${n.bType}(${t})~="function" then ${p()} end end`;
  }

  // --- 55-64 temporal / entropy ---
  if (idm === 55) {
    return `do local ${t}=os and os.clock and os.clock();local ${u}=os and os.clock and os.clock();if ${t} and ${u} and ${u}<${t} then ${p()} end end`;
  }
  if (idm === 56) {
    return `do local ${t}=tick and tick();local ${u}=tick and tick();if ${t} and ${u} and ${u}+1e9<${t} then ${p()} end end`;
  }
  if (idm === 57) {
    return `do local ${t}=0;for _i=1,8 do ${t}=${t}+_i end;if ${t}~=36 then ${p()} end end`;
  }
  if (idm === 58) {
    return `do local ${t}=math and math.random;if ${t} then local a=${t}();if a~=a then ${p()} end end end`;
  }
  if (idm === 59) {
    return `do local ${t}=1.0;if ${t}+${t}~=2 then ${p()} end end`;
  }
  if (idm === 60) {
    return `do local ${t}=0/1;if ${t}~=0 then ${p()} end end`;
  }
  if (idm === 61) {
    return `do local ${t}=("${n}").len or 0;end`; // no-op shape noise
  }
  if (idm === 62) {
    return `do local ${t}=bit32 and bit32.bxor(0,0);if ${t}~=nil and ${t}~=0 then ${p()} end end`;
  }
  if (idm === 63) {
    return `do local ${t}=bit32 and bit32.band(0xFF,0);if ${t}~=nil and ${t}~=0 then ${p()} end end`;
  }
  if (idm === 64) {
    return `do local ${t}=select("#",1,2,3);if ${t}~=3 then ${p()} end end`;
  }

  // --- 65-79 composite MBA ---
  if (idm === 65) {
    return `do local ${t}=${n.bBxor}(${s.rotSeed},${s.rotSeed});if ${t}~=0 then ${p()} end end`;
  }
  if (idm === 66) {
    return `do local ${t}=2*${n.bBand}(${s.buildTag},${s.rotSeed})+${n.bBxor}(${s.buildTag},${s.rotSeed});local ${u}=${s.buildTag}+${s.rotSeed};if ${n.bBand}(${t},0xFF)~=${n.bBand}(${u},0xFF) then ${p()} end end`;
  }
  if (idm === 67) {
    return `do local ${t}=${n.bBand}(${s.codeLen},0xFFFF);if ${n.bBxor}(${t},0)~=${t} then ${p()} end end`;
  }
  if (idm === 68) {
    return `do local a=${s.rotSeed};local b=${s.buildTag};local ${t}=${n.bBxor}(a,${n.bBand}(a,b));local ${u}=${n.bBand}(a,${n.bBxor}(b,0xFFFFFFFF));if ${t}~=${u} then ${p()} end end`;
  }
  if (idm === 69) {
    return `do local ${t}=#${n.code};local ${u}=${n.bBxor}(${t},${s.codeLen});if ${u}~=0 and ${t}==${s.codeLen} then ${p()} end;if ${t}~=${s.codeLen} then ${p()} end end`;
  }
  if (idm === 70) {
    return `do local ${t}=0;for _i=1,5 do ${t}=${n.bBand}(${t}+_i*${s.rotSeed},0xFFFF) end;if ${t}<0 then ${p()} end end`;
  }
  if (idm === 71) {
    return `do local ${t}=${n.bBand}(${s.kMix}+${s.codeSum},0xFF);if ${t}~=${t} then ${p()} end end`;
  }
  if (idm === 72) {
    return `do local ${t}=${s.codeLen}*${s.kLen};if ${t}<0 then ${p()} end end`;
  }
  if (idm === 73) {
    return `do local ${t}=${n.bBxor}(${n.bBxor}(${s.rotSeed},0xA5),0xA5);if ${t}~=${s.rotSeed} then ${p()} end end`;
  }
  if (idm === 74) {
    return `do local ${t}=${n.bBand}(${s.buildTag},0);if ${t}~=0 then ${p()} end end`;
  }
  if (idm === 75) {
    return `do local ${t}=1;for _i=1,4 do ${t}=${t}*2 end;if ${t}~=16 then ${p()} end end`;
  }
  if (idm === 76) {
    return `do local ${t}=${n.bBxor}(${s.rotSeed},0);if ${t}~=${s.rotSeed} then ${p()} end end`;
  }
  if (idm === 77) {
    return `do local ${t}=#${n.code};if not (${t}>=0) then ${p()} end end`;
  }
  if (idm === 78) {
    return `do local ${t}=${n.ip};local ${u}=${t};if ${n.bBxor}(${t},${u})~=0 then ${p()} end end`;
  }
  if (idm === 79) {
    return `do local ${t}=0;for _i=1,#${n.code},16 do ${t}=${n.bBxor}(${t},_i) end;if ${t}~=${t} then ${p()} end end`;
  }

  // --- 80-99 extra integrity / structure ---
  if (idm === 80) {
    return `do local ${t}=0;for _i=1,#${n.code},4 do ${t}=${n.bBand}(${t}+1,0xFFFF) end;if ${t}*4>#${n.code}+3 and #${n.code}>0 then ${p()} end end`;
  }
  if (idm === 81) {
    return `do local ${t}=${n.code}[1];local ${u}=${n.code}[#${n.code}];if ${n.bType}(${t})~="number" or ${n.bType}(${u})~="number" then ${p()} end end`;
  }
  if (idm === 82) {
    return `do local ${t}=#${n.code};local ${u}=0;for _i=1,${t} do ${u}=${u}+1 end;if ${u}~=${t} then ${p()} end end`;
  }
  if (idm === 83) {
    return `do local ${t}=${s.codeLen};if ${t}>0 and #${n.code}==0 then ${p()} end end`;
  }
  if (idm === 84) {
    return `do local ${t}=${n.bBxor}(${s.codeSum & 0xFF},${s.kMix});if ${t}~=${t} then ${p()} end end`;
  }
  if (idm === 85) {
    return `do local ${t}=0;for _i=1,#${n.K} do if ${n.bType}(${n.K}[_i])=="table" then ${t}=${t}+1 end end;if ${t}>#${n.K} then ${p()} end end`;
  }
  if (idm === 86) {
    return `do local ${t}=${n.ip};if ${t}<1 and #${n.code}>0 then ${p()} end end`;
  }
  if (idm === 87) {
    return `do local ok,${t}=${n.bPcall}(function() return ${n.code}[1]+0 end);if not ok then ${p()} end end`;
  }
  if (idm === 88) {
    return `do local ${t}=${n.bBand}(#${n.code},3);if ${t}~=0 and #${n.code}>0 then ${p()} end end`;
  }
  if (idm === 89) {
    return `do local ${t}=${s.buildTag};local ${u}=${n.bBxor}(${t},${s.rotSeed});if ${n.bBxor}(${u},${s.rotSeed})~=${t} then ${p()} end end`;
  }
  if (idm === 90) {
    return `do local ${t}=0;for _i=1,math.min(32,#${n.code}) do ${t}=${n.bBxor}(${t},(${n.code}[_i] or 0)) end;if ${t}~=${t} then ${p()} end end`;
  }
  if (idm === 91) {
    return `do if ${n.R}==${n.code} or ${n.R}==${n.K} then ${p()} end end`;
  }
  if (idm === 92) {
    return `do local ${t}=#${n.R};if ${n.bType}(${t})~="number" then ${p()} end end`;
  }
  if (idm === 93) {
    return `do local ${t}=1;for _i=1,6 do ${t}=${n.bBand}(${t}*3+1,0xFF) end;if ${t}<0 then ${p()} end end`;
  }
  if (idm === 94) {
    return `do local ${t}=${n.env};if ${t}==${n.code} then ${p()} end end`;
  }
  if (idm === 95) {
    return `do local ${t}=select;if ${n.bType}(${t})~="function" then ${p()} end end`;
  }
  if (idm === 96) {
    return `do local ${t}=pcall;if ${n.bType}(${t})~="function" then ${p()} end end`;
  }
  if (idm === 97) {
    return `do local ${t}=0;for _i=1,#${n.code},12 do ${t}=${t}+(${n.code}[_i] and 1 or 0) end;if ${t}<0 then ${p()} end end`;
  }
  if (idm === 98) {
    return `do local ${t}=#${n.code}+#${n.K}+#${n.R};if ${t}~=${t} then ${p()} end end`;
  }
  if (idm === 99) {
    return `do local ${t}=${n.bBxor}(${s.codeLen},${s.kLen});local ${u}=${n.bBxor}(#${n.code},#${n.K});if ${t}~=${u} then ${p()} end end`;
  }

  // --- 100-109 anti-dump / env-logger friction (no executor ban) ---
  if (idm === 100) {
    // debug.info spam is typical of dumpers; single call is OK — only poison if debug table is weirdly empty hooks
    return `do local ${t}=${n.env}["debug"];if ${t}~=nil and ${n.bType}(${t})~="table" then ${p()} end end`;
  }
  if (idm === 101) {
    return `do local ${t}=${n.env}["debug"];if ${t} and ${n.bType}(${t}["info"])~="function" and ${t}["info"]~=nil then ${p()} end end`;
  }
  if (idm === 102) {
    return `do local ${t}=${n.env}["typeof"];if ${t}~=nil and ${n.bType}(${t})~="function" then ${p()} end end`;
  }
  if (idm === 103) {
    return `do local ${t}=${n.env}["getfenv"];if ${t}~=nil and ${n.bType}(${t})~="function" then ${p()} end end`;
  }
  if (idm === 104) {
    return `do local ${t}=${n.env}["loadstring"] or ${n.env}["load"];if ${t}~=nil and ${n.bType}(${t})~="function" then ${p()} end end`;
  }
  if (idm === 105) {
    return `do local ${t}=0;for _i=1,#${n.code},4 do ${t}=${n.bBand}(${t}+(${n.code}[_i] or 0),0xFFFFFF) end;if #${n.code}==${s.codeLen} and ${n.bBand}(${t},0xFFFFFF)~=${s.codeSum & 0xFFFFFF} then ${p()} end end`;
  }
  if (idm === 106) {
    return `do if ${n.code}==${n.K} then ${p()} end end`;
  }
  if (idm === 107) {
    return `do local ${t}=#${n.code};if ${t}~=${s.codeLen} then ${p()} end end`;
  }
  if (idm === 108) {
    return `do local ${t}=${n.bBxor}(${s.buildTag},${s.buildTag});if ${t}~=0 then ${p()} end end`;
  }
  if (idm === 109) {
    return `do local ok,${t}=${n.bPcall}(function() return #${n.code}+#${n.K} end);if not ok or ${t}~=${s.codeLen}+${s.kLen} then ${p()} end end`;
  }


  // --- Research batch 110-199 (stealth: string.char names or semantic bit32) ---
  if (idm === 110) {
    const gh = atSc("gethook");
    return `do local ok,d=pcall(function() return debug end);local _gh=${gh};if ok and type(d)=="table" and type(d[_gh])=="function" then local h=d[_gh]();if h~=nil then ${p()} end end end`;
  }
  if (idm === 111) {
    const ni = atSc("info"); const ns = atSc("s");
    return `do local _ni=${ni};local _ns=${ns};local ok,s=pcall(function() local d=debug;return d and d[_ni] and d[_ni](print,_ns) end);if ok and type(s)=="string" and s~="[C]" and string.sub(s,1,3)~="[C]" then ${p()} end end`;
  }
  if (idm === 112) {
    const ni = atSc("info"); const ns = atSc("s");
    return `do local _ni=${ni};local _ns=${ns};local ok,s=pcall(function() local d=debug;return d and d[_ni] and d[_ni](type,_ns) end);if ok and type(s)=="string" and s~="[C]" and string.sub(s,1,3)~="[C]" then ${p()} end end`;
  }
  if (idm === 113) {
    return `do local ok,ev=pcall(function() return getfenv and getfenv(0) end);if ok and type(ev)=="table" then local mt=getmetatable(ev);if mt==false then ${p()} end end end`;
  }
  if (idm === 114) {
    const ct = atSc("context_type");
    return `do local _ct=${ct};local ok,t=pcall(type,{});if ok and t==_ct then ${p()} end end`;
  }
  if (idm === 115) {
    return `do local b=bit32 and bit32.bxor(0xAA,0x55);if b~=nil and b~=255 then ${p()} end end`;
  }
  if (idm === 116) {
    return `do local b=bit32 and bit32.band(0xFF,0x0F);if b~=nil and b~=15 then ${p()} end end`;
  }
  if (idm === 117) {
    const ni = atSc("info"); const ns = atSc("s"); const sb = atSc("sandbox"); const hl = atSc("httplog");
    return `do local _ni=${ni};local _ns=${ns};local _sb=${sb};local _hl=${hl};local ok,d=pcall(function() return debug end);if ok and type(d)=="table" and type(d[_ni])=="function" then local o,s=pcall(d[_ni],1,_ns);if o and type(s)=="string" and (string.find(s,_sb,1,true) or string.find(s,_hl,1,true)) then ${p()} end end end`;
  }
  if (idm === 118) {
    return `do local ok,r=pcall(function() return 7+7 end);if not ok or r~=14 then ${p()} end end`;
  }
  if (idm === 119) {
    return `do local ok=pcall(function() error("x") end);if ok then ${p()} end end`;
  }
  if (idm === 120) {
    const sh = atSc("sethook"); const gh = atSc("gethook");
    return `do local _sh=${sh};local _gh=${gh};local ok,d=pcall(function() return debug end);if ok and type(d)=="table" and type(d[_sh])=="function" and type(d[_gh])=="function" then pcall(d[_sh]);local h=d[_gh]();if h~=nil then ${p()} end end end`;
  }
  if (idm === 121) {
    const ni = atSc("info"); const ns = atSc("s");
    return `do local _ni=${ni};local _ns=${ns};local ok,s=pcall(function() local d=debug;return d and d[_ni] and d[_ni](pcall,_ns) end);if ok and type(s)=="string" and s~="[C]" and string.sub(s,1,3)~="[C]" then ${p()} end end`;
  }
  if (idm === 122) {
    const ni = atSc("info"); const ns = atSc("s");
    return `do local _ni=${ni};local _ns=${ns};local ok,s=pcall(function() local d=debug;return d and d[_ni] and d[_ni](tostring,_ns) end);if ok and type(s)=="string" and s~="[C]" and string.sub(s,1,3)~="[C]" then ${p()} end end`;
  }
  if (idm === 123) {
    return `do local b=bit32 and bit32.bxor(1,1);if b~=nil and b~=0 then ${p()} end end`;
  }
  if (idm === 124) {
    return `do local b=bit32 and bit32.bor(0xF0,0x0F);if b~=nil and b~=255 then ${p()} end end`;
  }
  if (idm === 125) {
    return `do local b=bit32 and bit32.lshift(3,4);if b~=nil and b~=48 then ${p()} end end`;
  }
  if (idm === 126) {
    return `do local b=bit32 and bit32.rshift(0x80,3);if b~=nil and b~=16 then ${p()} end end`;
  }
  if (idm === 127) {
    return `do if type(print)~="function" or type(type)~="function" then ${p()} end end`;
  }
  if (idm === 128) {
    const gu = atSc("getupvalue");
    return `do local _gu=${gu};local ok,uv=pcall(function() local d=debug;if d and d[_gu] then return d[_gu](print,1) end end);if ok and uv~=nil then ${p()} end end`;
  }
  if (idm === 129) {
    const tb = atSc("traceback"); const hl = atSc("httplog"); const ms = atSc("69ms");
    return `do local _tb=${tb};local _hl=${hl};local _ms=${ms};local ok,tbr=pcall(function() local d=debug;return d and d[_tb] and d[_tb]("EP") end);if ok and type(tbr)=="string" and (string.find(tbr,_hl,1,true) or string.find(tbr,_ms,1,true)) then ${p()} end end`;
  }
  // 130-149: code length / integrity soft variants
  if (idm >= 130 && idm <= 149) {
    const off = idm - 130;
    return `do local ${t}=#${n.code};if ${t}<1 then ${p()} end;if ${s.codeLen}>0 and ${t}~=${s.codeLen} and ${off}<3 then ${p()} end end`;
  }
  // 150-169: bit32 random vectors
  if (idm >= 150 && idm <= 169) {
    const a = 1 + (idm * 17) % 200;
    const b = 1 + (idm * 31) % 200;
    return `do local ok,r=pcall(function() return bit32.bxor(${a},${a}) end);if ok and r~=0 then ${p()} end end`;
  }
  // 170-189: opaque always-true with stealth env probe
  if (idm >= 170 && idm <= 189) {
    const ct = atSc("context_type");
    return `do local _ct=${ct};if bit32.bxor(${idm},${idm})==0 then local ok,t=pcall(type,{});if ok and t==_ct then ${p()} end end end`;
  }
  // 190-199: stack source scan (stealth names)
  if (idm >= 190 && idm <= 199) {
    const ni = atSc("info"); const ns = atSc("s"); const sb = atSc("sandbox"); const dp = atSc("dumper");
    return `do local _ni=${ni};local _ns=${ns};local _sb=${sb};local _dp=${dp};local ok,d=pcall(function() return debug end);if ok and type(d)=="table" and type(d[_ni])=="function" then local o,s=pcall(d[_ni],2,_ns);if o and type(s)=="string" and (string.find(s,_sb,1,true) or string.find(s,_dp,1,true)) then ${p()} end end end`;
  }


  return `do local ${t}=0;if ${t}~=0 then ${p()} end end`;
}

/** Select `count` distinct method ids and emit startup + periodic snippets */
export function emitAntiTamperSuite(
  ctx: AtEmitCtx,
  count: number
): { startup: string[]; periodic: string[]; methodIds: number[] } {
  const poolSize = 200;
  const ids: number[] = [];
  const used = new Set<number>();
  const target = Math.min(count, poolSize);
  while (ids.length < target) {
    const id = Math.floor(ctx.rng() * poolSize);
    if (used.has(id)) continue;
    used.add(id);
    ids.push(id);
  }
  // Shuffle method order so layout differs per build
  for (let i = ids.length - 1; i > 0; i--) {
    const j = Math.floor(ctx.rng() * (i + 1));
    [ids[i], ids[j]] = [ids[j], ids[i]];
  }
  const startup: string[] = [];
  const periodic: string[] = [];
  // ~78% at front (before VM loop), ~22% scattered in-loop
  const frontN = Math.max(1, Math.ceil(ids.length * 0.78));
  for (let i = 0; i < ids.length; i++) {
    const code = buildAntiTamperMethod(ids[i], ctx);
    if (i < frontN) startup.push(code);
    else periodic.push(code);
  }
  // Shuffle within buckets (still front-heavy overall)
  for (let i = startup.length - 1; i > 0; i--) {
    const j = Math.floor(ctx.rng() * (i + 1));
    [startup[i], startup[j]] = [startup[j], startup[i]];
  }
  for (let i = periodic.length - 1; i > 0; i--) {
    const j = Math.floor(ctx.rng() * (i + 1));
    [periodic[i], periodic[j]] = [periodic[j], periodic[i]];
  }
  return { startup, periodic, methodIds: ids };
}
