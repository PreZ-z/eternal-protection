/**
 * Sponge keyed tag — Hostile VIP-MAC integrity (Move B / CHUNK #2)
 *
 * Duplex sponge over u32 words under bit32: absorb AAD
 *   cipherDigest ∥ layoutId ∥ envFp ∥ blobLen
 * then squeeze tagWords. Replaces plaintext macSoaColumns Adler/soft
 * expect path on Hostile. Coil still hides the squeezed tag.
 *
 * ZERO S-box. ZERO AES. Not a vanity Eternal-* mixer onion.
 */

import { emitLuaImulU32 as emitImulU32 } from "./lua-imul.js";
import { SPONGE_ROUNDS, depthWord } from "./eternal-depth.js";

export type SpongeRng = () => number;

export interface SpongeTagProfile {
  rateWords: number; // e.g. 4
  capWords: number; // e.g. 4
  tagWords: number; // 1..2
  macKey: Uint32Array; // from domain "mac"
  /** Domain-separation constants (build-unique) */
  iv: number;
  rot: number;
  oddMul: number;
}

function u32(x: number): number {
  return x >>> 0;
}

function rotl32(x: number, r: number): number {
  r &= 31;
  if (r === 0) return u32(x);
  return u32((x << r) | (x >>> (32 - r)));
}

function oddU32(rng: SpongeRng): number {
  return (1 + Math.floor(rng() * 0x7ffffffe) * 2) >>> 0;
}

/** Create Hostile sponge tag profile (small rate/cap; 1 tag word default). */
export function createSpongeTagProfile(rng: SpongeRng): SpongeTagProfile {
  const rateWords = 4;
  const capWords = 4;
  const tagWords = 1;
  const macKey = new Uint32Array(rateWords + capWords);
  for (let i = 0; i < macKey.length; i++) {
    macKey[i] = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  }
  return {
    rateWords,
    capWords,
    tagWords,
    macKey,
    iv: (0x53504e47 ^ Math.floor(rng() * 0xffffffff) ^ depthWord(9)) >>> 0,
    rot: 1 + Math.floor(rng() * 31),
    oddMul: (oddU32(rng) ^ (depthWord(15) & 0xfffffffe)) | 1,
  };
}

/** Fold SoA ciphertext columns into one u32 digest (build + Lua mirror). */
export function foldSoaCipherDigest(soa: {
  O: number[];
  A: number[];
  B: number[];
  C: number[];
}): number {
  let h = 0x811c9dc5; // FNV-ish offset, ARX-mixed
  const n = soa.O.length;
  for (let i = 0; i < n; i++) {
    const vip = i + 1;
    h = u32(h ^ (soa.O[i]! >>> 0));
    h = rotl32(h, 5);
    h = u32(Math.imul(h, 0x01000193) + (soa.A[i]! >>> 0));
    h = u32(h ^ u32((soa.B[i]! >>> 0) + Math.imul(vip, 0x9e3779b9)));
    h = rotl32(h, 9);
    h = u32(h + (soa.C[i]! >>> 0));
  }
  h = u32(h ^ n);
  if (h === 0) h = 1;
  return h >>> 0;
}

/** ARX duplex permute over state (rate+cap words). */
function spongePermute(state: Uint32Array, oddMul: number, rot: number): void {
  const n = state.length;
  for (let round = 0; round < SPONGE_ROUNDS; round++) {
    for (let i = 0; i < n; i++) {
      const a = state[i]!;
      const b = state[(i + 1) % n]!;
      const c = state[(i + 3) % n]!;
      let x = u32(a + b + Math.imul(round, 0x9e3779b9));
      x = rotl32(x, rot);
      x = u32(x ^ Math.imul(c, oddMul));
      x = rotl32(x, (rot + 7 + (i & 3)) & 31 || 1);
      x = u32(x + b);
      state[i] = x >>> 0;
    }
    // light feed-forward
    let mix = 0;
    for (let i = 0; i < n; i++) mix = u32(mix ^ state[i]!);
    for (let i = 0; i < n; i++) {
      state[i] = u32(state[i]! + rotl32(mix, (i * 3 + round) & 31));
    }
  }
}

function initState(profile: SpongeTagProfile): Uint32Array {
  const n = profile.rateWords + profile.capWords;
  const state = new Uint32Array(n);
  for (let i = 0; i < n; i++) {
    state[i] = u32(profile.macKey[i]! ^ profile.iv ^ Math.imul(i, 0x85ebca6b));
  }
  spongePermute(state, profile.oddMul, profile.rot);
  return state;
}

/**
 * Absorb AAD then squeeze tagWords.
 * AAD order: cipherDigest ∥ layoutId ∥ envFp ∥ blobLen
 */
export function spongeAbsorbTag(
  cipherDigest: number,
  layoutId: number,
  envFp: number,
  blobLen: number,
  profile: SpongeTagProfile
): number[] {
  const state = initState(profile);
  const aad = [
    cipherDigest >>> 0,
    layoutId >>> 0,
    envFp >>> 0,
    blobLen >>> 0,
  ];
  // pad domain: length of AAD in words
  const rate = profile.rateWords;
  let off = 0;
  while (off < aad.length) {
    for (let i = 0; i < rate && off < aad.length; i++, off++) {
      state[i] = u32(state[i]! ^ aad[off]!);
    }
    // domain sep nibble in capacity
    state[rate] = u32(state[rate]! ^ 0x01);
    spongePermute(state, profile.oddMul, profile.rot);
  }
  // squeeze
  const out: number[] = [];
  state[rate] = u32(state[rate]! ^ 0x02); // squeeze domain
  spongePermute(state, profile.oddMul, profile.rot);
  for (let t = 0; t < profile.tagWords; t++) {
    let w = state[t % rate]!;
    if (w === 0) w = 1;
    out.push(w >>> 0);
    if (t + 1 < profile.tagWords) {
      spongePermute(state, profile.oddMul, profile.rot);
    }
  }
  return out;
}

export function spongeVerifyTag(
  got: number[],
  expect: number[],
  _profile: SpongeTagProfile
): boolean {
  if (got.length !== expect.length) return false;
  let diff = 0;
  for (let i = 0; i < got.length; i++) {
    diff |= (got[i]! ^ expect[i]!) >>> 0;
  }
  return diff === 0;
}

/** Emit Lua that folds live SoA columns into _cd (mirrors foldSoaCipherDigest). */
export function emitFoldSoaCipherDigestLua(names: {
  O: string;
  A: string;
  B: string;
  C: string;
  out: string;
}): string {
  const { O, A, B, C, out } = names;
  // Accumulator must not collide with polymorphic SoA column names (_h/_a/_s/…).
  return (
    `do local _spH=2166136261;` +
    `for _i=1,#${O} do ` +
    `local _vip=_i;` +
    `_spH=bit32.bxor(_spH,${O}[_i]);` +
    `do local _rr=5;local _sh=bit32.band(32-_rr,31);` +
    `if _sh==0 then _spH=bit32.band(bit32.lshift(_spH,_rr),0xFFFFFFFF) ` +
    `else _spH=bit32.band(bit32.bor(bit32.lshift(_spH,_rr),bit32.rshift(_spH,_sh)),0xFFFFFFFF) end end;` +
    `_spH=bit32.band(${emitImulU32("_spH", "16777619")}+${A}[_i],0xFFFFFFFF);` +
    `_spH=bit32.bxor(_spH,bit32.band(${B}[_i]+${emitImulU32("_vip", "2654435769")},0xFFFFFFFF));` +
    `do local _rr=9;local _sh=bit32.band(32-_rr,31);` +
    `if _sh==0 then _spH=bit32.band(bit32.lshift(_spH,_rr),0xFFFFFFFF) ` +
    `else _spH=bit32.band(bit32.bor(bit32.lshift(_spH,_rr),bit32.rshift(_spH,_sh)),0xFFFFFFFF) end end;` +
    `_spH=bit32.band(_spH+${C}[_i],0xFFFFFFFF);` +
    `end;` +
    `_spH=bit32.bxor(_spH,#${O});if _spH==0 then _spH=1 end;${out}=_spH;end;`
  );
}

/**
 * Emit Lua that absorbs AAD + squeezes one tag into outVar.
 * Mirrors spongeAbsorbTag (tagWords===1 path used on Hostile).
 */
export function emitSpongeAbsorbTagLua(
  outs: { cipherDigest: string; layoutId: string; envFp: string; blobLen: string; out: string },
  profile: SpongeTagProfile
): string {
  const n = profile.rateWords + profile.capWords;
  const keyLits = Array.from(profile.macKey)
    .map((k) => (k >>> 0).toString())
    .join(",");
  const rot = profile.rot;
  const odd = profile.oddMul >>> 0;
  const iv = profile.iv >>> 0;
  const rate = profile.rateWords;

  // Locals: _spSt (state), _spa/_spb/_spc (permute temps). Never mix _st/_a leftovers.
  return (
    `do local _spSt={${keyLits}};` +
    `for _i=1,${n} do _spSt[_i]=bit32.bxor(_spSt[_i],${iv},bit32.band((_i-1)*2246822507,0xFFFFFFFF)) end;` +
    `local function _spPerm() ` +
    `for _r=0,${SPONGE_ROUNDS - 1} do ` +
    `for _i=1,${n} do ` +
    `local _spa=_spSt[_i];local _spb=_spSt[_i%${n}+1];local _spc=_spSt[(_i+2)%${n}+1];` +
    `local _x=bit32.band(_spa+_spb+_r*2654435769,0xFFFFFFFF);` +
    `do local _rr=${rot};local _sh=bit32.band(32-_rr,31);` +
    `if _sh==0 then _x=bit32.band(bit32.lshift(_x,_rr),0xFFFFFFFF) ` +
    `else _x=bit32.band(bit32.bor(bit32.lshift(_x,_rr),bit32.rshift(_x,_sh)),0xFFFFFFFF) end end;` +
    `_x=bit32.bxor(_x,${emitImulU32("_spc", String(odd))});` +
    `do local _rr=bit32.band(${rot}+7+bit32.band(_i-1,3),31);if _rr==0 then _rr=1 end;local _sh=bit32.band(32-_rr,31);` +
    `if _sh==0 then _x=bit32.band(bit32.lshift(_x,_rr),0xFFFFFFFF) ` +
    `else _x=bit32.band(bit32.bor(bit32.lshift(_x,_rr),bit32.rshift(_x,_sh)),0xFFFFFFFF) end end;` +
    `_spSt[_i]=bit32.band(_x+_spb,0xFFFFFFFF);` +
    `end;` +
    `local _mix=0;for _i=1,${n} do _mix=bit32.bxor(_mix,_spSt[_i]) end;` +
    `for _i=1,${n} do ` +
    `local _rr=bit32.band((_i-1)*3+_r,31);local _m=_mix;` +
    `if _rr~=0 then local _sh=bit32.band(32-_rr,31);` +
    `if _sh==0 then _m=bit32.band(bit32.lshift(_mix,_rr),0xFFFFFFFF) ` +
    `else _m=bit32.band(bit32.bor(bit32.lshift(_mix,_rr),bit32.rshift(_mix,_sh)),0xFFFFFFFF) end end;` +
    `_spSt[_i]=bit32.band(_spSt[_i]+_m,0xFFFFFFFF);` +
    `end;end;end;` +
    `_spPerm();` +
    // absorb 4 AAD words (rate=4 → one block)
    `_spSt[1]=bit32.bxor(_spSt[1],${outs.cipherDigest});` +
    `_spSt[2]=bit32.bxor(_spSt[2],${outs.layoutId});` +
    `_spSt[3]=bit32.bxor(_spSt[3],${outs.envFp});` +
    `_spSt[4]=bit32.bxor(_spSt[4],${outs.blobLen});` +
    `_spSt[${rate + 1}]=bit32.bxor(_spSt[${rate + 1}],1);_spPerm();` +
    `_spSt[${rate + 1}]=bit32.bxor(_spSt[${rate + 1}],2);_spPerm();` +
    `local _t=_spSt[1];if _t==0 then _t=1 end;${outs.out}=_t;` +
    `_spSt=nil;_spPerm=nil;end;`
  );
}

/**
 * One-shot Hostile verify before SoA decrypt: fold ciphertext → sponge → compare expect.
 * Fail-closed (no soft Adler fallback).
 */
/**
 * Pre-decrypt Hostile gate: live-fold ciphertext SoA → sponge(AAD) vs expect.
 * Writes live digest into digestOutVar (kept for mid-run re-verify). Fail-closed.
 */
export function emitSpongePreDecryptVerifyLua(
  names: { O: string; A: string; B: string; C: string },
  aad: {
    layoutId: number;
    blobLen: number;
    envFpName: string;
    /** Lua lvalue/expr for expected tag (Coil-opened or build literal) */
    expectName: string;
    /** Outer local that receives live cipher digest for mid-run */
    digestOutVar?: string;
  },
  profile: SpongeTagProfile,
  failStmt: string
): string {
  const dig = aad.digestOutVar ?? "_spCd";
  const fold = emitFoldSoaCipherDigestLua({
    O: names.O,
    A: names.A,
    B: names.B,
    C: names.C,
    out: dig,
  });
  const absorb = emitSpongeAbsorbTagLua(
    {
      cipherDigest: dig,
      layoutId: String(aad.layoutId >>> 0),
      envFp: aad.envFpName,
      blobLen: String(aad.blobLen >>> 0),
      out: "_spTg",
    },
    profile
  );
  return (
    `do local _spTg=0;${fold}${absorb}` +
    `if _spTg~=${aad.expectName} then ${failStmt} end;` +
    `_spTg=nil;end;`
  );
}
