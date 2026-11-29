/**
 * Outermost optional wrap: Vesper-CTR (custom SPN, not NIST AES) of the inner program.
 * Outer surface is decoder + base85 ciphertext — no AT, no names, no debug.
 */
import { createCustomBitops, densifyLuaOneLine } from "./custom-bitops.js";
import { lockHostileSurface } from "./custom-strings.js";
import { base85Encode } from "./eternal-envelope.js";
import { emitGlyphLutLua, glyphIndex } from "./eternal-glyph.js";
import {
  createAesProfile,
  aes128CtrEncrypt,
  emitAes128CtrLua,
  type AesRng,
} from "./aes-ctr.js";

function emitD85Lua(fn: string): string {
  return (
    `local function ${fn}(_s)` +
    `local _o={};local _i=1;local _p=52200625;_s=_s:gsub("z","!!!!!");local _n=#_s;` +
    `while _i<=_n do ` +
    `if _i+4<=_n then ` +
    `local _v=0;for _j=0,4 do _v=_v*85+(_s:byte(_i+_j)-33) end;` +
    `_o[#_o+1]=bit32.band(bit32.rshift(_v,24),255);_o[#_o+1]=bit32.band(bit32.rshift(_v,16),255);` +
    `_o[#_o+1]=bit32.band(bit32.rshift(_v,8),255);_o[#_o+1]=bit32.band(_v,255);_i=_i+5;` +
    ` else break end end;return _o end;`
  );
}

function longBracket(s: string): string {
  let eq = 0;
  while (s.includes("]" + "=".repeat(eq) + "]")) eq++;
  const bar = "=".repeat(eq);
  return `[${bar}[${s}]${bar}]`;
}

export function wrapAesShip(inner: string, rng: AesRng): string {
  const src = inner.startsWith("return") ? inner : `return ${inner}`;
  const profile = createAesProfile(rng);
  const plain = Buffer.from(src, "utf8");
  const ct = Buffer.from(aes128CtrEncrypt(plain, profile.key, profile.iv));
  const packed = Buffer.concat([profile.iv, ct]);
  const b85 = base85Encode(packed);
  const ctLen = ct.length;
  const bits = createCustomBitops(rng);
  const mask = 1 + Math.floor(rng() * 200);
  const keyLits = [...profile.key].map((b, i) => (b + mask + i * 9) & 255).join(",");
  const loadCt = aes128CtrEncrypt(Buffer.from("load"), profile.key, profile.iv);
  const loadLits = [...loadCt].join(",");
  const aesFn = "_a" + Math.floor(rng() * 90 + 10);
  const d85Fn = "_b" + Math.floor(rng() * 90 + 10);
  const body =
    `local _Gref=_ENV;` +
    emitGlyphLutLua("_gly") +
    bits.emitPreamble() +
    bits.rewrite(
      emitAes128CtrLua(aesFn, mask) +
        emitD85Lua(d85Fn) +
        `local _raw=${d85Fn}(${longBracket(b85)});` +
        `local _iv={};for _i=1,16 do _iv[_i]=_raw[_i] or 0 end;` +
        `local _ct={};for _i=1,${ctLen} do _ct[_i]=_raw[16+_i] or 0 end;` +
        `local _ak={${keyLits}};for _i=1,16 do _ak[_i]=bit32.band(_ak[_i]-${mask}-(_i-1)*9+512,255) end;` +
        `local _ptb=${aesFn}(_ct,_ak,_iv);` +
        `local _pt="";for _i=1,#_ptb do _pt=_pt..${glyphIndex("_gly", "_ptb[_i]")} end;` +
        `local _lb=${aesFn}({${loadLits}},_ak,_iv);` +
        `local _ln="";for _i=1,#_lb do _ln=_ln..${glyphIndex("_gly", "_lb[_i]")} end;` +
        `local _ld=_Gref[_ln];` +
        `local _fn=_ld(_pt);` +
        `if _fn then return _fn(...) end`
    );
  return densifyLuaOneLine(lockHostileSurface(`return(function(...)${body} end)()`));
}

export function looksLikeAesShip(src: string): boolean {
  return /_Gref/.test(src) && /\[=*\[/.test(src);
}