/**
 * ARX / T-fn KSA — domain-separated subkeys (CHUNK #3)
 *
 * Master seed never emitted clear. Expand by domain so Lattice / Weave /
 * Tide / envelope / Prism / sponge / Feistel do not share adjacent clear
 * subkey tables in emit.
 *
 * ZERO S-box. ZERO AES. Not a vanity mixer onion.
 */

import { emitLuaImulU32 as emitImulU32 } from "./lua-imul.js";
import { depthWord } from "./eternal-depth.js";

export type KsaDomain = "K" | "soa" | "frags" | "outer" | "mac" | "payload" | "cfk" | "salt" | "uv" | "pool";

export type KsaSeed = {
  /** Never emit these words clear in shipped Lua */
  master: Uint32Array;
  buildSalt: number;
};

export type KsaRng = () => number;

function u32(x: number): number {
  return x >>> 0;
}

function rotl32(x: number, r: number): number {
  r &= 31;
  if (r === 0) return u32(x);
  return u32((x << r) | (x >>> (32 - r)));
}

/** Bit-parallel T-function step (carry-like mix under u32). */
export function tFunctionU32(x: number): number {
  // Classic T: x + ((x << 1) & mask) style without leaking linear trails simply
  const a = u32(x);
  const b = u32(a + u32(a << 1));
  return u32(b ^ rotl32(a, 7) ^ u32(a << 3));
}

const DOMAIN_IV: Record<KsaDomain, number> = {
  K: 0x4b000001,
  soa: 0x534f4100,
  frags: 0x46524753,
  outer: 0x4f555452,
  mac: 0x4d414300,
  payload: 0x504c4430,
  cfk: 0x43464b00,
  salt: 0x53414c54,
  uv: 0x55563100,
  pool: 0x504f4f4c,
};

/** Create master seed (build-time only; never serialize master clear). */
export function createKsaSeed(rng: KsaRng, words = 4): KsaSeed {
  const master = new Uint32Array(Math.max(4, words));
  for (let i = 0; i < master.length; i++) {
    master[i] = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  }
  return {
    master,
    buildSalt: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
  };
}

/**
 * Domain-separated expand → outWords u32.
 * Uses ARX + T-fn; distinct IV per domain.
 */
export function ksaExpand(
  seed: KsaSeed,
  domain: KsaDomain,
  outWords: number
): Uint32Array {
  const out = new Uint32Array(outWords);
  const iv = (DOMAIN_IV[domain] ^ depthWord(27)) >>> 0;
  let s0 = u32(seed.master[0]! ^ iv ^ seed.buildSalt);
  let s1 = u32(seed.master[1 % seed.master.length]! ^ rotl32(iv, 9));
  let s2 = u32(seed.master[2 % seed.master.length]! ^ Math.imul(iv, 0x01000193));
  let s3 = u32(seed.master[3 % seed.master.length]! ^ seed.buildSalt);

  for (let i = 0; i < outWords; i++) {
    // ARX mix
    s0 = u32(s0 + s1 + i);
    s0 = rotl32(s0, 5);
    s1 = u32(s1 ^ Math.imul(s2, 0x9e3779b9));
    s1 = rotl32(s1, 11);
    s2 = u32(s2 + tFunctionU32(s0));
    s3 = u32(s3 ^ s0 ^ rotl32(s2, 17));
    s2 = rotl32(u32(s2 + s3), 9);
    s0 = u32(s0 ^ tFunctionU32(s3));
    // squeeze
    let w = u32(s0 ^ s2 ^ Math.imul(s1 + i, seed.buildSalt || 1));
    if (w === 0) w = 1;
    out[i] = w >>> 0;
    // feed forward domain byte
    s3 = u32(s3 + iv + i * 0x85ebca6b);
  }
  return out;
}

/**
 * Emit Lua that materializes `outWords` into destVar from opaque seed words
 * (already opened into seedRef table/array). No adjacent clear domain tables.
 */
export function emitKsaMaterializeLua(
  domain: KsaDomain,
  destVar: string,
  seedRef: string,
  outWords: number,
  buildSalt: number
): string {
  const iv = (DOMAIN_IV[domain] ^ depthWord(27)) >>> 0;
  const salt = buildSalt >>> 0;
  return (
    `do local _s0=bit32.bxor(${seedRef}[1],${iv},${salt});` +
    `local _s1=bit32.bxor(${seedRef}[2],bit32.band(bit32.bor(bit32.lshift(${iv},9),bit32.rshift(${iv},23)),0xFFFFFFFF));` +
    `local _s2=bit32.bxor(${seedRef}[3],${emitImulU32(String(iv), "16777619")});` +
    `local _s3=bit32.bxor(${seedRef}[4],${salt});` +
    `local _out={};` +
    `for _i=0,${outWords - 1} do ` +
    `_s0=bit32.band(_s0+_s1+_i,0xFFFFFFFF);` +
    `do local _rr=5;local _sh=27;_s0=bit32.band(bit32.bor(bit32.lshift(_s0,_rr),bit32.rshift(_s0,_sh)),0xFFFFFFFF) end;` +
    `_s1=bit32.bxor(_s1,${emitImulU32("_s2", "2654435769")});` +
    `do local _rr=11;local _sh=21;_s1=bit32.band(bit32.bor(bit32.lshift(_s1,_rr),bit32.rshift(_s1,_sh)),0xFFFFFFFF) end;` +
    // T-fn on _s0
    `do local _t=_s0;local _b=bit32.band(_t+bit32.band(bit32.lshift(_t,1),0xFFFFFFFF),0xFFFFFFFF);` +
    `local _rr=7;local _sh=25;local _r=bit32.band(bit32.bor(bit32.lshift(_t,_rr),bit32.rshift(_t,_sh)),0xFFFFFFFF);` +
    `_s2=bit32.band(_s2+bit32.bxor(_b,_r,bit32.band(bit32.lshift(_t,3),0xFFFFFFFF)),0xFFFFFFFF);end;` +
    `_s3=bit32.bxor(_s3,_s0);` +
    `do local _rr=17;local _sh=15;_s3=bit32.bxor(_s3,bit32.band(bit32.bor(bit32.lshift(_s2,_rr),bit32.rshift(_s2,_sh)),0xFFFFFFFF)) end;` +
    `do local _rr=9;local _sh=23;_s2=bit32.band(bit32.bor(bit32.lshift(bit32.band(_s2+_s3,0xFFFFFFFF),_rr),bit32.rshift(bit32.band(_s2+_s3,0xFFFFFFFF),_sh)),0xFFFFFFFF) end;` +
    `do local _t=_s3;local _b=bit32.band(_t+bit32.band(bit32.lshift(_t,1),0xFFFFFFFF),0xFFFFFFFF);` +
    `local _rr=7;local _sh=25;local _r=bit32.band(bit32.bor(bit32.lshift(_t,_rr),bit32.rshift(_t,_sh)),0xFFFFFFFF);` +
    `_s0=bit32.bxor(_s0,bit32.bxor(_b,_r,bit32.band(bit32.lshift(_t,3),0xFFFFFFFF)));end;` +
    `local _w=bit32.bxor(_s0,_s2,${emitImulU32(`bit32.band(_s1+_i,0xFFFFFFFF)`, String(salt || 1))});` +
    `if _w==0 then _w=1 end;_out[_i+1]=_w;` +
    `_s3=bit32.band(_s3+${iv}+bit32.band(_i*2246822507,0xFFFFFFFF),0xFFFFFFFF);` +
    `end;` +
    `${destVar}=_out;_s0=nil;_s1=nil;_s2=nil;_s3=nil;end;`
  );
}

/** Opaque seed-ref table emit: master words XOR domain-blind mask (not clear master). */
export function emitKsaSeedRefLua(
  seed: KsaSeed,
  destVar: string,
  blind: number
): string {
  const b = blind >>> 0;
  const parts: string[] = [];
  for (let i = 0; i < 4; i++) {
    const w = u32(seed.master[i % seed.master.length]! ^ b ^ Math.imul(i + 1, 0x9e3779b9));
    parts.push(String(w >>> 0));
  }
  return (
    `do local _b=${b};${destVar}={` +
    parts
      .map((p, i) => `bit32.bxor(${p},_b,${String(Math.imul(i + 1, 0x9e3779b9) >>> 0)})`)
      .join(",") +
    `};_b=nil;end;`
  );
}
