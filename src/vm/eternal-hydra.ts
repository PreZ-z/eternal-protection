/**
 * Hydra-15 — fifteen VIP-buried protections (Phase 76).
 *
 * Not 15 copies of one LUT. Each skin is a distinct residue / bait / probe
 * that folds into iat → mill salts. Eternal shield stays here. The outer
 * hull never emits these sites.
 *
 * Same source + different seed ⇒ different mix, names, CFF, predicates.
 */

import { emitCffMachine, type CffStyle } from "./cff-state-machine.js";
import {
  opaqueTrueArith,
  opaqueTrueIeee,
  opaqueTrueQuad,
  opaqueTrueCubic,
} from "./opaque-pred.js";
import { emitFailStmt } from "./fail-emit.js";

export type HydraRng = () => number;

export type Hydra15Profile = {
  mix: number[];
  cff: CffStyle;
  liftOp: number;
  jmpOp: number;
  callOp: number;
  railOdd: number;
  railAdd: number;
};

const STYLES: CffStyle[] = [0, 2, 3, 4, 5];

export function createHydra15Profile(rng: HydraRng): Hydra15Profile {
  const mix: number[] = [];
  for (let i = 0; i < 15; i++) mix.push((1 + Math.floor(rng() * 0xfffffffe)) >>> 0);
  return {
    mix,
    cff: STYLES[Math.floor(rng() * STYLES.length)]!,
    liftOp: 10 + Math.floor(rng() * 80),
    jmpOp: 100 + Math.floor(rng() * 80),
    callOp: 180 + Math.floor(rng() * 40),
    railOdd: 1 + 2 * Math.floor(rng() * 90),
    railAdd: 1 + Math.floor(rng() * 0x0fff),
  };
}

export function expectedHydraContrib(p: Hydra15Profile): number {
  let x = 0;
  for (const m of p.mix) x = (x + (m >>> 0)) >>> 0;
  return x === 0 ? 1 : x;
}

export function mixSaltWithHydra(salt: number, p: Hydra15Profile): number {
  let x = salt >>> 0;
  for (const m of p.mix) x = (Math.imul(x, 33) + (m >>> 0)) >>> 0;
  return x === 0 ? 1 : x;
}

function ident(rng: HydraRng, used: Set<string>, n = 2): string {
  const a = "abcdefghjkmnpqrstuvwxyz";
  for (let t = 0; t < 80; t++) {
    let s = "_";
    const len = n + (t > 40 ? 1 : 0);
    for (let i = 0; i < len; i++) s += a[Math.floor(rng() * a.length)]!;
    if (!used.has(s)) {
      used.add(s);
      return s;
    }
  }
  const fb = "_" + Math.floor(rng() * 1e9).toString(36);
  used.add(fb);
  return fb;
}

/**
 * Fifteen VIP-only skins:
 *  0 cubic opaque residue
 *  1 pascal / binomial residue
 *  2 triangular env mix
 *  3 anti-lifter fake LOADK handler
 *  4 anti-analyzer fake JMP net
 *  5 phantom CALL/RETURN pair
 *  6 const-key avalanche marker
 *  7 string-key avalanche marker
 *  8 table-key permutation residue
 *  9 ident-pack salt
 * 10 dual-rail iat checksum
 * 11 IEEE NaN identity
 * 12 fresh-string length
 * 13 dense vs hash `#`
 * 14 buried shield residue
 */
export function emitHydra15Lua(
  p: Hydra15Profile,
  rng: HydraRng,
  iatName: string
): { lua: string; contrib: number } {
  const used = new Set<string>(["end", "and", "or", "not", "do", "if", "function", "return"]);
  const id = (n = 2) => ident(rng, used, n);
  const lift = id(3);
  const jmp = id(3);
  const call = id(3);
  const keys = id(2);
  const rail = id(2);
  const cub = id(2);
  const pv = id(2);
  const tv = id(2);
  const cav = id(2);
  const sav = id(2);
  const ipk = id(3);
  const shn = id(2);
  const nan = id(2);
  const sl = id(2);
  const dt = id(2);
  const ht = id(2);
  const fail = emitFailStmt(rng, { at: true });
  const m = p.mix;


  const cubic =
    `do local ${cub}=0;` +
    `if ${opaqueTrueCubic(rng)} then ${cub}=1 end;` +
    `${iatName}=(${iatName}+${m[0]!})%4294967296 end;`;

  const pascalN = 6 + (m[1]! % 5);
  const pascalExpect = (pascalN * (pascalN - 1)) / 2;
  const pascal =
    `do local ${pv}=0;for _i=1,${pascalN - 1} do ${pv}=${pv}+_i end;` +
    `if ${pv}==${pascalExpect} then ${iatName}=(${iatName}+${m[1]!})%4294967296 ` +
    `else ${fail} end end;`;

  const triN = 5 + (m[2]! % 6);
  const triExpect = (triN * (triN + 1)) / 2;
  const triangular =
    `do local ${tv}=0;for _i=1,${triN} do ${tv}=${tv}+_i end;` +
    `if ${tv}==${triExpect} then ${iatName}=(${iatName}+${m[2]!})%4294967296 end end;`;

  const liftFn = id(2);
  const antiLift =
    `local ${lift}={};` +
    `${lift}[${p.liftOp}]=function() ` +
    `local ${liftFn}=${1 + (m[3]! % 90)};${liftFn}=${liftFn}*${liftFn}-${liftFn}*(${liftFn}-1);` +
    `${fail} end;` +
    `if ${lift}[0] then ${lift}[0]() end;` +
    `${iatName}=(${iatName}+${m[3]!})%4294967296;`;

  const antiAnalyze =
    `local ${jmp}={};` +
    `${jmp}[${p.jmpOp}]=function() if ${opaqueTrueIeee(rng)} then return end;${fail} end;` +
    `${jmp}[${p.jmpOp + p.railOdd}]=function() if ${opaqueTrueQuad(rng)} then return end;${fail} end;` +
    `if ${jmp}[0] then ${jmp}[0]() end;` +
    `${iatName}=(${iatName}+${m[4]!})%4294967296;`;

  const phantomCall =
    `local ${call}={};` +
    `${call}[${p.callOp}]=function() local _=1;_=nil;${fail} end;` +
    `${call}[${p.callOp + 1}]=function() return end;` +
    `if ${call}[0] then ${call}[0]() end;` +
    `${iatName}=(${iatName}+${m[5]!})%4294967296;`;

  const cAv =
    `do local ${cav}=${m[6]!};${cav}=${cav}+0;` +
    `${iatName}=(${iatName}+${m[6]!})%4294967296 end;`;
  const sAv =
    `do local ${sav}=${m[7]!};${sav}=${sav}+0;` +
    `${iatName}=(${iatName}+${m[7]!})%4294967296 end;`;

  const keyRows: string[] = [];
  for (let i = 1; i <= 5; i++) {
    const slot = (Math.imul(p.railOdd, i) + p.railAdd) >>> 0;
    keyRows.push(`${keys}[${slot}]=${1 + (i * p.railAdd) % 90}`);
  }
  const tableKeys =
    `local ${keys}={};${keyRows.join(";")};` +
    `if ${keys}[0] then ${fail} end;` +
    `${iatName}=(${iatName}+${m[8]!})%4294967296;`;

  const identPack =
    `do local ${ipk}=${m[9]!};` +
    `if ${opaqueTrueArith(rng)} then ${ipk}=${ipk}+0 end;` +
    `${iatName}=(${iatName}+${m[9]!})%4294967296 end;`;

  const expectRail = ((m[10]! * p.railOdd + p.railAdd) % 4294967296) >>> 0;
  const dualRail =
    `do local ${rail}=(${m[10]!}*${p.railOdd}+${p.railAdd})%4294967296;` +
    `if ${rail}==${expectRail} then ${iatName}=(${iatName}+${m[10]!})%4294967296 else ${fail} end end;`;

  const nanId =
    `do local ${nan}=0/0;` +
    `if ${nan}~=${nan} then ${iatName}=(${iatName}+${m[11]!})%4294967296 end end;`;

  const strLen =
    `do local ${sl}="xy";` +
    `if #${sl}==2 and #""==0 then ${iatName}=(${iatName}+${m[12]!})%4294967296 end end;`;

  const densHash =
    `do local ${dt}={1,2,3};local ${ht}={a=1,b=2};` +
    `if #${dt}==3 and #${ht}==0 then ${iatName}=(${iatName}+${m[13]!})%4294967296 end end;`;

  const shield =
    `do local ${shn}=${m[14]!};` +
    `if ${opaqueTrueIeee(rng)} then ${shn}=${shn}+0 end;` +
    `${iatName}=(${iatName}+${m[14]!})%4294967296 end;`;


  const bait = emitCffMachine(
    rng,
    [antiLift, antiAnalyze, phantomCall].map((b) => `(function() ${b} end)()`),
    { bit32Free: true, dead: 2 + Math.floor(rng() * 3), style: p.cff === 1 ? 0 : p.cff, nops: Math.floor(rng() * 2) }
  );

  const lua =
    `do ` +
    cubic +
    pascal +
    triangular +
    bait +
    cAv +
    sAv +
    tableKeys +
    identPack +
    dualRail +
    nanId +
    strLen +
    densHash +
    shield +
    `end`;

  return { lua, contrib: expectedHydraContrib(p) };
}
