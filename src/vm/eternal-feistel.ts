/**
 * Unbalanced Feistel payload (CHUNK #3)
 *
 * Split |L|!=|R| (default 1|3): each SoA row (O,A,B,C) is one block.
 * F = ARX + T-function; round keys from KSA domain "payload".
 * Sits beside Lattice (K) and Weave/stream — additional payload wrap.
 *
 * ZERO S-box. ZERO AES. Not a vanity Eternal-* mixer.
 */

import { tFunctionU32, type KsaSeed, ksaExpand } from "./eternal-ksa.js";
import { emitLuaImulU32 as emitImulU32 } from "./lua-imul.js";
import { FEISTEL_ROUNDS, depthWord } from "./eternal-depth.js";

export type FeistelSplit = { leftWords: number; rightWords: number };

export type FeistelKey = {
  rounds: number;
  roundKeys: Uint32Array;
  split: FeistelSplit;
  /** Build-unique rotates for F */
  rotA: number;
  rotB: number;
  oddMul: number;
};

export type FeistelRng = () => number;

function u32(x: number): number {
  return x >>> 0;
}

function rotl32(x: number, r: number): number {
  r &= 31;
  if (r === 0) return u32(x);
  return u32((x << r) | (x >>> (32 - r)));
}

/** Default Hostile split: 1|3 over SoA row words. */
export const FEISTEL_SPLIT_1_3: FeistelSplit = { leftWords: 1, rightWords: 3 };

/**
 * F: ARX + T-fn; |out| = |L| (=1 for 1|3).
 * Mixes all R words into one u32 for L.
 */
export function feistelF(
  R: Uint32Array,
  rk: number,
  key: Pick<FeistelKey, "rotA" | "rotB" | "oddMul">
): Uint32Array {
  let x = u32(rk);
  for (let i = 0; i < R.length; i++) {
    x = u32(x + (R[i]! >>> 0));
    x = rotl32(x, key.rotA);
    x = u32(x ^ Math.imul(R[i]! >>> 0, key.oddMul));
    x = u32(x + tFunctionU32(x ^ (R[i]! >>> 0)));
    x = rotl32(x, key.rotB);
  }
  x = u32(x ^ rk);
  if (x === 0) x = 1;
  const out = new Uint32Array(1);
  out[0] = x >>> 0;
  return out;
}

export function createFeistelKeyFromKsa(
  seed: KsaSeed,
  rng: FeistelRng,
  split: FeistelSplit = FEISTEL_SPLIT_1_3,
  rounds = FEISTEL_ROUNDS
): FeistelKey {
  const roundKeys = ksaExpand(seed, "payload", rounds);
  return {
    rounds,
    roundKeys,
    split,
    rotA: 1 + Math.floor(rng() * 15),
    rotB: 1 + Math.floor(rng() * 15),
    oddMul: ((1 + Math.floor(rng() * 0x7ffffffe) * 2) ^ depthWord(8)) | 1,
  };
}

function applyFToL(
  L: Uint32Array,
  R: Uint32Array,
  rk: number,
  key: FeistelKey
): void {
  const f = feistelF(R, rk, key);
  for (let i = 0; i < L.length; i++) {
    L[i] = u32((L[i]! >>> 0) ^ (f[i % f.length]! >>> 0));
  }
}

/**
 * Encrypt one block in-place conceptually; returns new buffer.
 * Block length = leftWords + rightWords.
 */
export function feistelEncrypt(
  plaintext: Uint32Array,
  split: FeistelSplit,
  key: FeistelKey,
  F: typeof feistelF = feistelF
): Uint32Array {
  const n = split.leftWords + split.rightWords;
  if (plaintext.length % n !== 0) {
    throw new Error("[EP-Feistel] plaintext length not multiple of block");
  }
  const out = new Uint32Array(plaintext.length);
  out.set(plaintext);
  for (let off = 0; off < out.length; off += n) {
    const L = out.subarray(off, off + split.leftWords);
    const R = out.subarray(off + split.leftWords, off + n);
    for (let r = 0; r < key.rounds; r++) {
      const rk = key.roundKeys[r]! >>> 0;
      // unbalanced: only L ^= F(R); then swap via rotate of halves
      const f = F(R, rk, key);
      for (let i = 0; i < L.length; i++) {
        L[i] = u32((L[i]! >>> 0) ^ (f[i % f.length]! >>> 0));
      }
      // swap L|R for next round (copy)
      const tmp = Uint32Array.from(L);
      // For 1|3: after L^=F(R), rotate: newL = R[0..L.len), newR = R[L.len..) || oldL
      // Standard unbalanced Feistel (Schneier): encrypt: L' = R[0:|L|], R' = (R << |L|) || (L XOR F(R))
      // Simpler 1|3: L_new = R[0], R_new = [R[1], R[2], L_xor]
      if (split.leftWords === 1 && split.rightWords === 3) {
        const l0 = L[0]!;
        const r0 = R[0]!;
        const r1 = R[1]!;
        const r2 = R[2]!;
        L[0] = r0;
        R[0] = r1;
        R[1] = r2;
        R[2] = l0;
      } else {
        // generic: rotate left by |L| across L||R
        const block = new Uint32Array(n);
        block.set(L, 0);
        block.set(R, split.leftWords);
        const rot = new Uint32Array(n);
        for (let i = 0; i < n; i++) {
          rot[i] = block[(i + split.leftWords) % n]!;
        }
        L.set(rot.subarray(0, split.leftWords));
        R.set(rot.subarray(split.leftWords));
        void tmp;
      }
    }
  }
  return out;
}

export function feistelDecrypt(
  ciphertext: Uint32Array,
  split: FeistelSplit,
  key: FeistelKey,
  F: typeof feistelF = feistelF
): Uint32Array {
  const n = split.leftWords + split.rightWords;
  if (ciphertext.length % n !== 0) {
    throw new Error("[EP-Feistel] ciphertext length not multiple of block");
  }
  const out = new Uint32Array(ciphertext.length);
  out.set(ciphertext);
  for (let off = 0; off < out.length; off += n) {
    const L = out.subarray(off, off + split.leftWords);
    const R = out.subarray(off + split.leftWords, off + n);
    for (let r = key.rounds - 1; r >= 0; r--) {
      const rk = key.roundKeys[r]! >>> 0;
      // inverse swap then L ^= F(R)
      if (split.leftWords === 1 && split.rightWords === 3) {
        const l0 = L[0]!;
        const r0 = R[0]!;
        const r1 = R[1]!;
        const r2 = R[2]!;
        // forward: L'=r0, R'=[r1,r2,l0] → inverse: L=r2, R=[l0,r0,r1]
        L[0] = r2;
        R[0] = l0;
        R[1] = r0;
        R[2] = r1;
      } else {
        const block = new Uint32Array(n);
        block.set(L, 0);
        block.set(R, split.leftWords);
        const rot = new Uint32Array(n);
        for (let i = 0; i < n; i++) {
          rot[i] = block[(i - split.leftWords + n) % n]!;
        }
        L.set(rot.subarray(0, split.leftWords));
        R.set(rot.subarray(split.leftWords));
      }
      const f = F(R, rk, key);
      for (let i = 0; i < L.length; i++) {
        L[i] = u32((L[i]! >>> 0) ^ (f[i % f.length]! >>> 0));
      }
    }
  }
  return out;
}

/** In-place Feistel over SoA rows (O,A,B,C) — encrypt. */
export function feistelEncryptSoa(
  soa: { O: number[]; A: number[]; B: number[]; C: number[] },
  key: FeistelKey
): void {
  const n = soa.O.length;
  for (let i = 0; i < n; i++) {
    const block = new Uint32Array([
      soa.O[i]! >>> 0,
      soa.A[i]! >>> 0,
      soa.B[i]! >>> 0,
      soa.C[i]! >>> 0,
    ]);
    const enc = feistelEncrypt(block, key.split, key);
    soa.O[i] = enc[0]! | 0;
    soa.A[i] = enc[1]! | 0;
    soa.B[i] = enc[2]! | 0;
    soa.C[i] = enc[3]! | 0;
  }
}

/** Emit Lua that decrypts SoA rows in-place (mirrors feistelDecrypt 1|3). */
export function emitFeistelSoaDecryptLua(
  names: { O: string; A: string; B: string; C: string },
  key: FeistelKey,
  roundKeysVar: string
): string {
  const { O, A, B, C } = names;
  const rotA = key.rotA;
  const rotB = key.rotB;
  const odd = key.oddMul >>> 0;
  const rounds = key.rounds;

  // All temps prefixed _fe* to avoid clashing with poly SoA names (_r/_g/_m/…).
  const emitF = (a: string, b: string, c: string, rk: string, out: string) =>
    `do local _feX=${rk};` +
    `_feX=bit32.band(_feX+${a},0xFFFFFFFF);` +
    `do local _feRr=${rotA};local _feSh=bit32.band(32-_feRr,31);` +
    `if _feSh==0 then _feX=bit32.band(bit32.lshift(_feX,_feRr),0xFFFFFFFF) else _feX=bit32.band(bit32.bor(bit32.lshift(_feX,_feRr),bit32.rshift(_feX,_feSh)),0xFFFFFFFF) end end;` +
    `_feX=bit32.bxor(_feX,${emitImulU32(a, String(odd))});` +
    `do local _feT=bit32.bxor(_feX,${a});local _feB=bit32.band(_feT+bit32.band(bit32.lshift(_feT,1),0xFFFFFFFF),0xFFFFFFFF);` +
    `local _feRr=7;local _feSh=25;local _feRo=bit32.band(bit32.bor(bit32.lshift(_feT,_feRr),bit32.rshift(_feT,_feSh)),0xFFFFFFFF);` +
    `_feX=bit32.band(_feX+bit32.bxor(_feB,_feRo,bit32.band(bit32.lshift(_feT,3),0xFFFFFFFF)),0xFFFFFFFF);end;` +
    `do local _feRr=${rotB};local _feSh=bit32.band(32-_feRr,31);` +
    `if _feSh==0 then _feX=bit32.band(bit32.lshift(_feX,_feRr),0xFFFFFFFF) else _feX=bit32.band(bit32.bor(bit32.lshift(_feX,_feRr),bit32.rshift(_feX,_feSh)),0xFFFFFFFF) end end;` +
    `_feX=bit32.band(_feX+${b},0xFFFFFFFF);` +
    `do local _feRr=${rotA};local _feSh=bit32.band(32-_feRr,31);` +
    `if _feSh==0 then _feX=bit32.band(bit32.lshift(_feX,_feRr),0xFFFFFFFF) else _feX=bit32.band(bit32.bor(bit32.lshift(_feX,_feRr),bit32.rshift(_feX,_feSh)),0xFFFFFFFF) end end;` +
    `_feX=bit32.bxor(_feX,${emitImulU32(b, String(odd))});` +
    `do local _feT=bit32.bxor(_feX,${b});local _feB=bit32.band(_feT+bit32.band(bit32.lshift(_feT,1),0xFFFFFFFF),0xFFFFFFFF);` +
    `local _feRr=7;local _feSh=25;local _feRo=bit32.band(bit32.bor(bit32.lshift(_feT,_feRr),bit32.rshift(_feT,_feSh)),0xFFFFFFFF);` +
    `_feX=bit32.band(_feX+bit32.bxor(_feB,_feRo,bit32.band(bit32.lshift(_feT,3),0xFFFFFFFF)),0xFFFFFFFF);end;` +
    `do local _feRr=${rotB};local _feSh=bit32.band(32-_feRr,31);` +
    `if _feSh==0 then _feX=bit32.band(bit32.lshift(_feX,_feRr),0xFFFFFFFF) else _feX=bit32.band(bit32.bor(bit32.lshift(_feX,_feRr),bit32.rshift(_feX,_feSh)),0xFFFFFFFF) end end;` +
    `_feX=bit32.band(_feX+${c},0xFFFFFFFF);` +
    `do local _feRr=${rotA};local _feSh=bit32.band(32-_feRr,31);` +
    `if _feSh==0 then _feX=bit32.band(bit32.lshift(_feX,_feRr),0xFFFFFFFF) else _feX=bit32.band(bit32.bor(bit32.lshift(_feX,_feRr),bit32.rshift(_feX,_feSh)),0xFFFFFFFF) end end;` +
    `_feX=bit32.bxor(_feX,${emitImulU32(c, String(odd))});` +
    `do local _feT=bit32.bxor(_feX,${c});local _feB=bit32.band(_feT+bit32.band(bit32.lshift(_feT,1),0xFFFFFFFF),0xFFFFFFFF);` +
    `local _feRr=7;local _feSh=25;local _feRo=bit32.band(bit32.bor(bit32.lshift(_feT,_feRr),bit32.rshift(_feT,_feSh)),0xFFFFFFFF);` +
    `_feX=bit32.band(_feX+bit32.bxor(_feB,_feRo,bit32.band(bit32.lshift(_feT,3),0xFFFFFFFF)),0xFFFFFFFF);end;` +
    `do local _feRr=${rotB};local _feSh=bit32.band(32-_feRr,31);` +
    `if _feSh==0 then _feX=bit32.band(bit32.lshift(_feX,_feRr),0xFFFFFFFF) else _feX=bit32.band(bit32.bor(bit32.lshift(_feX,_feRr),bit32.rshift(_feX,_feSh)),0xFFFFFFFF) end end;` +
    `_feX=bit32.bxor(_feX,${rk});if _feX==0 then _feX=1 end;${out}=_feX;end;`;

  return (
    `do local _feI=1;while _feI<=#${O} do ` +
    `local _feL=${O}[_feI];local _feR0=${A}[_feI];local _feR1=${B}[_feI];local _feR2=${C}[_feI];` +
    `for _feRd=${rounds},1,-1 do ` +
    `local _feRk=${roundKeysVar}[_feRd];` +
    `do local _feL0=_feL;local _feA0=_feR0;local _feA1=_feR1;local _feA2=_feR2;` +
    `_feL=_feA2;_feR0=_feL0;_feR1=_feA0;_feR2=_feA1;end;` +
    `local _feF=0;${emitF("_feR0", "_feR1", "_feR2", "_feRk", "_feF")}` +
    `_feL=bit32.bxor(_feL,_feF);` +
    `end;` +
    `${O}[_feI]=_feL;${A}[_feI]=_feR0;${B}[_feI]=_feR1;${C}[_feI]=_feR2;` +
    `_feI=_feI+1;end;end;`
  );
}

/** Roundtrip check helper. */
export function feistelSoaRoundtrip(
  soa: { O: number[]; A: number[]; B: number[]; C: number[] },
  key: FeistelKey
): boolean {
  const snap = {
    O: [...soa.O],
    A: [...soa.A],
    B: [...soa.B],
    C: [...soa.C],
  };
  feistelEncryptSoa(soa, key);
  // decrypt via feistelDecrypt per row
  const n = soa.O.length;
  for (let i = 0; i < n; i++) {
    const block = new Uint32Array([
      soa.O[i]! >>> 0,
      soa.A[i]! >>> 0,
      soa.B[i]! >>> 0,
      soa.C[i]! >>> 0,
    ]);
    const dec = feistelDecrypt(block, key.split, key);
    soa.O[i] = dec[0]! | 0;
    soa.A[i] = dec[1]! | 0;
    soa.B[i] = dec[2]! | 0;
    soa.C[i] = dec[3]! | 0;
  }
  for (let i = 0; i < n; i++) {
    if (
      (soa.O[i]! | 0) !== (snap.O[i]! | 0) ||
      (soa.A[i]! | 0) !== (snap.A[i]! | 0) ||
      (soa.B[i]! | 0) !== (snap.B[i]! | 0) ||
      (soa.C[i]! | 0) !== (snap.C[i]! | 0)
    ) {
      return false;
    }
  }
  return true;
}
