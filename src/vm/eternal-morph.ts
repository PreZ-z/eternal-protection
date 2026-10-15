/**
 * Morph-15 — per-build polymorphism / metamorphism inside the VIP.
 *
 * Fifteen distinct skins, not 15 copies of one LUT. Compact emit (tens of KB,
 * not 300). Same source + different seed ⇒ different names, keys, CFF, predicates.
 * Eternal shield stays here (buried), never on the outer hull.
 */

import { emitCffMachine, type CffStyle } from "./cff-state-machine.js";
import { opaqueTrueArith, opaqueTrueIeee, opaqueTrueQuad } from "./opaque-pred.js";
import { emitFailStmt } from "./fail-emit.js";

export type MorphRng = () => number;

export type Morph15Profile = {
  avalanche: number;
  identPack: number;
  keyOdd: number;
  keyAdd: number;
  phantomOps: number[];
  hullSkin: number;
  cffBias: CffStyle;
  aux0: number;
  mix: number[];
};

const IDENT_PACKS = [
  "abcdefghjkmnpqrstuvwxyz",
  "qwertyuiopasdfghjklzxcvbnm",
  "zyxwvutsrqponmlkjihgfedcba",
  "mnopqrstuvwxyzabcdefghijkl",
] as const;

export function createMorph15Profile(rng: MorphRng): Morph15Profile {
  const mix: number[] = [];
  for (let i = 0; i < 15; i++) mix.push((1 + Math.floor(rng() * 0xfffffffe)) >>> 0);
  const phantomOps: number[] = [];
  const used = new Set<number>();
  while (phantomOps.length < 8) {
    const n = 200 + Math.floor(rng() * 40);
    if (used.has(n)) continue;
    used.add(n);
    phantomOps.push(n);
  }
  const styles: CffStyle[] = [0, 2, 3, 4, 5];
  return {
    avalanche: mix[0]!,
    identPack: Math.floor(rng() * IDENT_PACKS.length),
    keyOdd: 1 + 2 * Math.floor(rng() * 90),
    keyAdd: 1 + Math.floor(rng() * 0x0fff),
    phantomOps,
    hullSkin: Math.floor(rng() * 8),
    cffBias: styles[Math.floor(rng() * styles.length)]!,
    aux0: 1 + Math.floor(rng() * 0x7fff),
    mix,
  };
}

export function morphIdent(rng: MorphRng, pack: number, used: Set<string>, n = 3): string {
  const alpha = IDENT_PACKS[pack % IDENT_PACKS.length]!;
  for (let t = 0; t < 80; t++) {
    let s = "_";
    const len = n + (t > 40 ? 1 : 0);
    for (let i = 0; i < len; i++) s += alpha[Math.floor(rng() * alpha.length)]!;
    if (!used.has(s)) {
      used.add(s);
      return s;
    }
  }
  const fb = "_" + Math.floor(rng() * 1e9).toString(36);
  used.add(fb);
  return fb;
}

function dummyArith(rng: MorphRng, id: string): string {
  const n = 1 + Math.floor(rng() * 90);
  const k = Math.floor(rng() * 4);
  if (k === 0) return `do local ${id}=${n};${id}=${id}*${id}-${id}*(${id}-1) end`;
  if (k === 1) return `do local ${id}=0;for _i=1,${2 + (n % 3)} do ${id}=${id}+_i*_i end end`;
  if (k === 2) return `if ${opaqueTrueQuad(rng)} then local ${id}=${n} end`;
  return `if ${opaqueTrueIeee(rng)} then local ${id}=${n}+0 end`;
}

/**
 * Fifteen VIP-buried skins:
 *  0 glyphChar marker (actual LUT lives in strings/pool/hull)
 *  1 hullSkin id (consumed by chaos-hull)
 *  2 envMix avalanche (consumed by salt mix)
 *  3 cffAffine bias
 *  4 cffProduct bias
 *  5 quadratic predicates
 *  6 IEEE predicates
 *  7 phantom ISA table (never dispatched)
 *  8 table-key morph
 *  9 ident pack marker
 * 10 const avalanche (mix[10])
 * 11 string avalanche (mix[11])
 * 12 anti-lifter CFG bait
 * 13 anti-analyzer fake handler net
 * 14 buried shield — AT residue mixed into iat (never on the outer surface)
 */
export function emitMorph15Lua(
  p: Morph15Profile,
  rng: MorphRng,
  iatName: string
): { lua: string; buriedContrib: number } {
  const used = new Set<string>(["end", "and", "or", "not", "do", "if"]);
  const id = (n = 2) => morphIdent(rng, p.identPack, used, n);
  const g = id(2);
  const phantom = id(3);
  const keys = id(2);
  const bait = id(3);
  const net = id(3);
  const shield = id(2);

  const buried = p.mix[14]!;
  const fail = emitFailStmt(rng, { at: true });

  const phantomRows = p.phantomOps
    .map((op, i) => {
      const fn = id(2);
      return (
        `${phantom}[${op}]=function() ` +
        dummyArith(rng, fn) +
        `;local _=${i + p.keyAdd};_=nil;end`
      );
    })
    .join(";");

  const keyRows: string[] = [];
  for (let i = 1; i <= 6; i++) {
    const slot = (Math.imul(p.keyOdd, i) + p.keyAdd) >>> 0;
    keyRows.push(`${keys}[${slot}]=${1 + (i * p.keyAdd) % 90}`);
  }

  const liftBlocks = [
    dummyArith(rng, id(2)),
    dummyArith(rng, id(2)),
    `if ${opaqueTrueArith(rng)} then local ${id(2)}=1 end`,
  ];
  const liftCff = emitCffMachine(rng, liftBlocks, {
    bit32Free: true,
    dead: 4 + Math.floor(rng() * 6),
    style: p.cffBias,
    nops: 1 + Math.floor(rng() * 3),
  });

  const analyzeNet =
    `local ${net}={};` +
    `${net}[${p.aux0}]=function() if ${opaqueTrueIeee(rng)} then return end;${fail} end;` +
    `${net}[${p.aux0 + p.keyOdd}]=function() if ${opaqueTrueQuad(rng)} then return end;${fail} end;` +
    `if ${net}[0] then ${net}[0]() end;`;

  const lua =
    `do local ${g}=${p.hullSkin};${g}=${g}+0;` +
    `local ${phantom}={};${phantomRows};` +
    `local ${keys}={};${keyRows.join(";")};` +
    `local ${bait};${bait}=${p.mix[12]!};` +
    liftCff +
    analyzeNet +
    `do local ${shield}=${buried};` +
    `if ${opaqueTrueIeee(rng)} then ${shield}=${shield}+0 end;` +
    `if ${opaqueTrueQuad(rng)} then ${shield}=${shield}+0 end;` +
    `${iatName}=(${iatName}+${shield})%4294967296 end;` +
    `if ${phantom}[0] then ${phantom}[0]() end;` +
    `if ${keys}[0] then ${bait}=${keys}[0] end;` +
    `end`;

  return { lua, buriedContrib: buried };
}

export function expectedMorphBuried(p: Morph15Profile): number {
  return p.mix[14]! >>> 0;
}

export function mixSaltWithMorph(salt: number, p: Morph15Profile): number {
  return (salt ^ p.avalanche ^ p.mix[10]! ^ p.mix[11]!) >>> 0;
}
