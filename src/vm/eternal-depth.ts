/**
 * 0.43 — every keyed layer is +ETERNAL_DEPTH deeper than 0.41, and mill
 * APPLY is ARX (rotl+xor), not an additive/XOR stream.
 *
 * Luraph v15 remaining break: `bit32.bxor(k, buffer.readu8, k2)` — inverse
 * of XOR is XOR. millKeystream is ARX; millEncryptU32 was still
 * `p+kx+ky` (linear in the payload). 0.43 makes apply `rotl(p+kx,r)⊕ky`.
 * Inverse of XOR and inverse of ADD are both the wrong algebra.
 *
 * Depth is mixed into mill / Feistel / sponge / ONYX / live-at / CFF /
 * Aegis / pair-ARX / envelope / KSA / Velum / Twelve / Iridium / ASASA /
 * Vesper / VIP-MAC / the cipher-seal PRECHECK (including an encrypt canary).
 * Patch one mixer → iat / salts / dispatch diverge.
 */
export const ETERNAL_DEPTH = 5;

export const MILL_ROUNDS_BASE = 2 + ETERNAL_DEPTH; // 7
export const FEISTEL_ROUNDS = 8 + ETERNAL_DEPTH; // 13
export const SPONGE_ROUNDS = 8 + ETERNAL_DEPTH; // 13
export const ONYX_ROUNDS = 2 + ETERNAL_DEPTH; // 7
export const CFF_DEAD_BASE = 4 + ETERNAL_DEPTH; // 9
export const CFF_MINI_DEAD_BASE = 2 + ETERNAL_DEPTH; // 7
export const SEAL_MILL_ROUNDS = 2 + ETERNAL_DEPTH; // 7
export const SEAL_MILL_IDX = 3; // mill(1)+mill(2)+mill(3)
export const SEAL_CANARY_IDX = 4; // millEncryptU32(depthWord(31), key, 4)
export const AEGIS_ROUNDS_BASE = 3 + ETERNAL_DEPTH; // 8
export const PAIR_ROUNDS_BASE = 4 + ETERNAL_DEPTH; // 9
export const ENVELOPE_ROUNDS_BASE = 4 + ETERNAL_DEPTH; // 9

export function depthWord(tag: number): number {
  return (Math.imul((ETERNAL_DEPTH + (tag >>> 0)) ^ 0x9e3779b9, 0x01000193) || 1) >>> 0;
}
