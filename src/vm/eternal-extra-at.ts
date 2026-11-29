/**
 * Extra inner-AT residues (ported from Eternal 5.x extra-at)
 *
 * Loom / nexus / rivet / kite / lintel / spire / vault over Z/2^32Z.
 * Skip/patch garbles Weave/Tide/mac because residue is XOR-folded into
 * the inner-AT acc. ZERO outer islands — envelope-only.
 */

import { emitLuaImulU32 } from "./lua-imul.js";

export type ExtraAtRng = () => number;

export type ExtraAtPlan = {
  loomMul: number;
  loomAdd: number;
  loomN: number;
  loomX0: number;
  nexusOdd: number;
  nexusN: number;
  nexusX0: number;
  rivetA: number;
  rivetB: number;
  kiteMul: number;
  kiteCross: number;
  kiteN: number;
  kiteX0: number;
  lintelAdd: number;
  lintelN: number;
  lintelX0: number;
  spireK: number;
  spireN: number;
  spireX0: number;
  vaultAdd: number;
  vaultXor: number;
  vaultN: number;
  vaultX0: number;
  residue: number;
};

function u32(n: number): number {
  return n >>> 0;
}

function rotl32(x: number, n: number): number {
  n &= 31;
  return u32((x << n) | (x >>> (32 - n)));
}

export function createExtraAtPlan(rng: ExtraAtRng): ExtraAtPlan {
  const loomMul = (1 + Math.floor(rng() * 0xfffe)) | 1;
  const loomAdd = 1 + Math.floor(rng() * 0xffff);
  const loomN = 2 + Math.floor(rng() * 3);
  const loomX0 = 1 + Math.floor(rng() * 0xffff);
  let loom = loomX0 >>> 0;
  for (let i = 0; i < loomN; i++) loom = u32(Math.imul(loom, loomMul) + loomAdd);

  const nexusOdd = (1 + Math.floor(rng() * 0xfffe)) | 1;
  const nexusN = 2 + Math.floor(rng() * 3);
  const nexusX0 = 1 + Math.floor(rng() * 0xffff);
  let nexus = nexusX0 >>> 0;
  for (let i = 0; i < nexusN; i++) {
    nexus = u32(Math.imul(nexus, nexusOdd) ^ (nexus + i + 1));
  }

  const rivetA = (1 + Math.floor(rng() * 0xfffe)) | 1;
  const rivetB = (1 + Math.floor(rng() * 0xfffe)) | 1;
  const rivet = u32(Math.imul(rivetA, rivetB) ^ Math.imul(rivetB, rivetA) ^ rivetA);

  const kiteMul = (1 + Math.floor(rng() * 0xfffe)) | 1;
  const kiteCross = 1 + Math.floor(rng() * 0xffff);
  const kiteN = 2 + Math.floor(rng() * 3);
  const kiteX0 = 1 + Math.floor(rng() * 0xffff);
  let kite = kiteX0 >>> 0;
  for (let i = 0; i < kiteN; i++) {
    kite = u32(Math.imul(kite, kiteMul) ^ (kite + kiteCross));
  }

  const lintelAdd = 1 + Math.floor(rng() * 0xffff);
  const lintelN = 2 + Math.floor(rng() * 3);
  const lintelX0 = 1 + Math.floor(rng() * 0xffff);
  let lintel = lintelX0 >>> 0;
  for (let i = 0; i < lintelN; i++) {
    lintel = u32(rotl32(lintel, 3) + lintelAdd);
  }

  const spireK = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const spireN = 2 + Math.floor(rng() * 3);
  const spireX0 = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  let spire = spireX0;
  for (let i = 0; i < spireN; i++) {
    spire = u32(spire ^ (spire << 7) ^ (spire >>> 9) ^ spireK);
  }

  const vaultAdd = 1 + Math.floor(rng() * 0xffff);
  const vaultXor = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const vaultN = 2 + Math.floor(rng() * 3);
  const vaultX0 = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  let vault = vaultX0;
  for (let i = 0; i < vaultN; i++) {
    vault = u32(rotl32(u32(vault + vaultAdd), 5) ^ vaultXor);
  }

  const mix =
    (loomN * 19 +
      nexusN * 23 +
      kiteN * 29 +
      lintelN * 31 +
      spireN * 37 +
      vaultN * 41) >>>
    0;
  const residue =
    (loom ^ nexus ^ rivet ^ kite ^ lintel ^ spire ^ vault ^ mix) >>> 0;
  return {
    loomMul,
    loomAdd,
    loomN,
    loomX0,
    nexusOdd,
    nexusN,
    nexusX0,
    rivetA,
    rivetB,
    kiteMul,
    kiteCross,
    kiteN,
    kiteX0,
    lintelAdd,
    lintelN,
    lintelX0,
    spireK,
    spireN,
    spireX0,
    vaultAdd,
    vaultXor,
    vaultN,
    vaultX0,
    residue: residue === 0 ? 1 : residue,
  };
}

export function emitExtraAtSite(plan: ExtraAtPlan, outName: string): string {
  const mix =
    (plan.loomN * 19 +
      plan.nexusN * 23 +
      plan.kiteN * 29 +
      plan.lintelN * 31 +
      plan.spireN * 37 +
      plan.vaultN * 41) >>>
    0;
  return (
    `do local _lx=${plan.loomX0 >>> 0};` +
    `for _=1,${plan.loomN} do _lx=bit32.band(${emitLuaImulU32("_lx", String(plan.loomMul >>> 0))}+${plan.loomAdd >>> 0},0xFFFFFFFF);end;` +
    `local _nx=${plan.nexusX0 >>> 0};` +
    `for _i=1,${plan.nexusN} do _nx=bit32.bxor(${emitLuaImulU32("_nx", String(plan.nexusOdd >>> 0))},bit32.band(_nx+_i,0xFFFFFFFF));end;` +
    `local _ra=${plan.rivetA >>> 0};local _rb=${plan.rivetB >>> 0};` +
    `local _rv=bit32.bxor(${emitLuaImulU32("_ra", "_rb")},${emitLuaImulU32("_rb", "_ra")},_ra);` +
    `local _kx=${plan.kiteX0 >>> 0};` +
    `for _=1,${plan.kiteN} do _kx=bit32.bxor(${emitLuaImulU32("_kx", String(plan.kiteMul >>> 0))},bit32.band(_kx+${plan.kiteCross >>> 0},0xFFFFFFFF));end;` +
    `local _ln=${plan.lintelX0 >>> 0};` +
    `for _=1,${plan.lintelN} do _ln=bit32.lrotate(_ln,3);_ln=bit32.band(_ln+${plan.lintelAdd >>> 0},0xFFFFFFFF);end;` +
    `local _sp=${plan.spireX0 >>> 0};` +
    `for _=1,${plan.spireN} do _sp=bit32.bxor(_sp,bit32.lshift(_sp,7),bit32.rshift(_sp,9),${plan.spireK >>> 0});end;` +
    `local _va=${plan.vaultX0 >>> 0};` +
    `for _=1,${plan.vaultN} do _va=bit32.bxor(bit32.lrotate(bit32.band(_va+${plan.vaultAdd >>> 0},0xFFFFFFFF),5),${plan.vaultXor >>> 0});end;` +
    `local _er=bit32.bxor(_lx,_nx,_rv,_kx,_ln,_sp,_va,${mix});` +
    `if _er==0 then _er=1 end;` +
    `${outName}=bit32.bxor(${outName},_er);end`
  );
}
