/**
 * Mixer: Ciphers15 ∘ Twelve ∘ Velum ∘ Iridium-MQ ∘ ASASA
 * Velum/Twelve/C15 Lua is emitted once by the VIP body (mangled names).
 * This prelude only emits ASASA + Iridium and the mix trampoline.
 */

import { asasaEncrypt, emitAsasaLua, type AsasaProfile } from "./whitebox-asasa.js";
import {
  iridiumMqMix,
  emitIridiumMqLua,
  type IridiumProfile,
} from "./eternal-iridium.js";
import { velumMix, type VelumProfile } from "./eternal-velum.js";
import { twelveMix, type TwelveProfile } from "./eternal-twelve.js";
import { ciphers15Mix, type Ciphers15Profile } from "./eternal-ciphers15.js";
import { depthWord } from "./eternal-depth.js";

export type KChainNames = {
  hist: string;
  shadow: string;
  ds: string;
  asasa: string;
  ird: string;
  velum: string;
  twelve: string;
  vault: string;
  mix: string;
  tick: string;
};

export function emitKChainPrelude(
  p: AsasaProfile,
  iatExpected: number,
  names: KChainNames,
  ird?: IridiumProfile,
  velum?: VelumProfile,
  twelve?: TwelveProfile,
  vault?: Ciphers15Profile
): { prelude: string; realIdx: number } {
  const asasa = emitAsasaLua(p, names.asasa);
  const iv = p.iv >>> 0;
  let mixed = asasaEncrypt(iatExpected, p, p.kSel);
  if (ird) mixed = iridiumMqMix(mixed, p.kSel, ird);
  if (velum) mixed = velumMix(mixed, p.kSel, velum);
  if (twelve) mixed = twelveMix(mixed, p.kSel, twelve);
  if (vault) mixed = ciphers15Mix(mixed, p.kSel, vault);
  mixed = (mixed ^ depthWord(14)) >>> 0;
  const realIdx = (1 + (mixed & 3)) | 0;
  const irdLua = ird
    ? emitIridiumMqLua(ird, names.ird)
    : `local function ${names.ird}(_x,_h) return _x end;`;
  const velLua = velum
    ? ""
    : `local function ${names.velum}(_x,_h) return _x end;`;
  const twLua = twelve
    ? ""
    : `local function ${names.twelve}(_x,_h) return _x end;`;
  const vtLua = vault
    ? ""
    : `local function ${names.vault}(_x,_h) return _x end;`;
  const prelude =
    asasa.prelude +
    irdLua +
    velLua +
    twLua +
    vtLua +
    `local function ${names.mix}(_x,_h) return ${names.vault}(${names.twelve}(${names.velum}(${names.ird}(${names.asasa}(_x,_h),_h),_h),_h),_h) end;` +
    `local ${names.hist}=${iv};local ${names.shadow}=${iv};` +
    `local ${names.ds};local ${names.tick}=0;`;
  return { prelude, realIdx: realIdx === 0 ? 1 : realIdx };
}

export function emitK2Dispatchers(
  skin0: string,
  skin1: string,
  p: AsasaProfile,
  iatName: string,
  opVar: string,
  vipAdvance: string,
  names: KChainNames,
  realIdx: number
): { prelude: string; call: string } {
  const idx = ((realIdx - 1) & 3) + 1;
  const fns = ["_kdA", "_kdB", "_kdC", "_kdD"];
  const k1 =
    `do local _hs=${names.mix}(${opVar},${names.hist})%2;` +
    `if _hs==0 then ${skin0} else ${skin1} end end`;
  const fake =
    `do ${names.shadow}=${names.mix}(${names.shadow},(${p.kSel >>> 0}+7)%4294967296);` +
    `${vipAdvance} end`;
  const bodies = fns.map((_, i) => (i + 1 === idx ? k1 : fake));
  const decls = fns
    .map((n, i) => `local function ${n}() ${bodies[i]} end`)
    .join(";");
  // realIdx was derived as 1+((mix(iat,kSel)^depthWord(14))&3). Runtime must
  // apply the same depth fold or the live path always lands on a decoy bank
  // (silent PC walk, no handlers) when iat is correct.
  const depthFold = depthWord(14) >>> 0;
  return {
    prelude: decls + ";",
    call:
      `local _kix=1+(bit32.band(bit32.bxor(${names.mix}((${iatName} or 0),${p.kSel >>> 0}),${depthFold}),3));` +
      `if _kix==1 then ${fns[0]}() elseif _kix==2 then ${fns[1]}() elseif _kix==3 then ${fns[2]}() else ${fns[3]}() end`,
  };
}

export function emitK1K3Step(op: string, vip: string, A: string, names: KChainNames): string {
  return (
    `do local _km=${op}+${vip}*131+(${A}[${vip}] or 0);` +
    `${names.hist}=${names.mix}(${names.hist},_km);` +
    `${names.shadow}=${names.mix}(${names.shadow},_km);` +
    `${names.tick}=${names.tick}+1;` +
    `if ${names.tick}%8==0 and ${names.hist}~=${names.shadow} then _VR={};_VN=0;${vip}=0 end;` +
    `end;`
  );
}

export function emitK3ResultMix(A: string, vip: string, R: string, names: KChainNames): string {
  return (
    `pcall(function() local _rv=${R}[(${A}[${vip}] or 0)+1];_rv=_rv+0;` +
    `${names.hist}=${names.mix}(${names.hist},_rv);` +
    `${names.shadow}=${names.mix}(${names.shadow},_rv);end);`
  );
}

export function emitK5Epilogue(names: KChainNames): string {
  return `if ${names.hist}~=${names.shadow} then _VR={};_VN=0 end;`;
}
