/**
 * Eternal Glass (EG) — Phase 25 surface decoy mixer (mill style 5, baked)
 *
 * Outer surface is bit32-free: mill keystream is evaluated at build and
 * baked into opaque +/− reconstitutions. No runtime `_mill` on the wrap.
 */

import { millKeystream, type MillStyle, type MillKey } from "./eternal-mill.js";

export type GlassRng = () => number;

export interface GlassKey {
  g0: number;
  g1: number;
  oddMul: number;
  rG: number;
  salt: number;
  style?: MillStyle;
}

function oddU32(rng: GlassRng): number {
  return (1 + Math.floor(rng() * 0x7ffffffe) * 2) >>> 0;
}

export function glassToMill(key: GlassKey): MillKey {
  return {
    style: key.style ?? 5,
    k0: key.g0,
    k1: key.g1,
    k2: key.g1,
    k3: key.rG,
    oddMul: key.oddMul,
    salt: key.salt,
    rA: key.rG,
    rB: (key.rG ^ 9) || 1,
    rounds: 2,
  };
}

export function millToGlass(m: MillKey): GlassKey {
  return {
    g0: m.k0,
    g1: m.k1,
    oddMul: m.oddMul,
    rG: m.rA,
    salt: m.salt,
    style: m.style,
  };
}

export function createGlassKey(rng: GlassRng, style: MillStyle = 5): GlassKey {
  return {
    g0: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    g1: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    oddMul: oddU32(rng),
    rG: 1 + Math.floor(rng() * 31),
    salt: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    style,
  };
}

export function glassKeystreamByte(idx: number, key: GlassKey): number {
  const { kx } = millKeystream(idx, glassToMill(key));
  return kx & 0xff;
}

export function glassEncodeBytes(data: number[], key: GlassKey, idxBase = 1): number[] {
  const out: number[] = [];
  for (let i = 0; i < data.length; i++) {
    const k = glassKeystreamByte(idxBase + i, key);
    let b = data[i]! & 0xff;
    b = (b + k) & 0xff;
    b = ((b << 3) | (b >>> 5)) & 0xff;
    b = (b ^ ((k + key.salt) & 0xff)) & 0xff;
    out.push(b);
  }
  return out;
}

export function glassDecodeBytes(enc: number[], key: GlassKey, idxBase = 1): number[] {
  const out: number[] = [];
  for (let i = 0; i < enc.length; i++) {
    const k = glassKeystreamByte(idxBase + i, key);
    let b = enc[i]! & 0xff;
    b = (b ^ ((k + key.salt) & 0xff)) & 0xff;
    b = ((b >>> 3) | (b << 5)) & 0xff;
    b = (b - k + 256) & 0xff;
    out.push(b);
  }
  return out;
}

function opaqueByteClean(b: number, rng: GlassRng): string {
  b &= 0xff;
  const a = 1 + Math.floor(rng() * 200);
  const c = 1 + Math.floor(rng() * 90);
  return `(${b + a + c}-${a}-${c})`;
}

export function emitGlassMethodKey(
  name: string,
  key: GlassKey,
  rng: GlassRng,
  charRef = "string.char"
): string {
  const idxBase = 1 + Math.floor(rng() * 400);
  const parts: string[] = [];
  for (let i = 0; i < name.length; i++) {
    const plain = name.charCodeAt(i) & 0xff;
    const k = glassKeystreamByte(idxBase + i, key);
    const masked = (plain + k) & 0xff;
    const noise = opaqueByteClean(masked, rng);
    const val = opaqueByteClean(plain, rng);
    parts.push(`(${noise}*0+${val})`);
  }
  if (name.length >= 2 && rng() < 0.55) {
    const cut = 1 + Math.floor(rng() * (name.length - 1));
    const left = parts.slice(0, cut);
    const right = parts.slice(cut);
    return `(${charRef}(${left.join(",")})..${charRef}(${right.join(",")}))`;
  }
  return `${charRef}(${parts.join(",")})`;
}

export function emitGlassPolyNum(n: number, key: GlassKey, rng: GlassRng): string {
  n = n >>> 0;
  const lane = 1 + Math.floor(rng() * 900);
  const g = glassKeystreamByte(lane, key) | (glassKeystreamByte(lane + 3, key) << 8);
  const a = (g + 1 + Math.floor(rng() * 0xffff)) >>> 0;
  const b = (n + a) >>> 0;
  const dead = (glassKeystreamByte(lane + 7, key) + (key.salt & 0xff)) & 0xff;
  return `((${b}-${a})+(${dead}-${dead})*${lane})`;
}
