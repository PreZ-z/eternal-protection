/**
 * Phase 70 — S-box MBA (Hostile ADD)
 *
 * Linear MBA (x+y = (x~y)+2(x&y)) is SMT-easy and used bit32. Families now
 * route through a per-build 16-nibble table: the lookup index of the second
 * fetch is the first fetch's output (previous-round dependence, same idea as
 * Knot). The table is affine-encoded on the wire and decoded once. The
 * algebraic value is still x+y — S[i]-S[i] cancels — but a pattern matcher
 * looking for _x+_y or the 2-var XOR identity misses.
 *
 * Floats fall back to a+b (Luau numbers are not Z/2^32Z). ZERO bit32.
 */

import { depthWord } from "./eternal-depth.js";

export type MbaRng = () => number;

export type MbaFamily = 0 | 1 | 2 | 3 | 4 | 5;

export type MbaLut = {
  raw: number[];
  wire: number[];
  mul: number;
  invMul: number;
  add: number;
  roll: number;
};

export const MBA_LUT_NAME = "_mbaS";

function oddByte(rng: MbaRng): number {
  let x = 1 + (Math.floor(rng() * 127) | 0) * 2;
  if (x === 1) x = 3;
  return x & 0xff;
}

function modInverseOdd(a: number): number {
  a &= 0xff;
  for (let b = 1; b < 256; b += 2) if (((a * b) & 0xff) === 1) return b;
  return 1;
}

export function pickMbaFamily(seed: number): MbaFamily {
  return ((seed >>> 0) % 6) as MbaFamily;
}

export function createMbaLut(rng: MbaRng): MbaLut {
  const mul = oddByte(rng);
  const add = (1 + Math.floor(rng() * 254) ^ (depthWord(16) & 255)) || 1;
  const roll = (1 + Math.floor(rng() * 254) ^ (depthWord(17) & 255)) || 1;
  const raw = new Array<number>(16);
  for (let i = 0; i < 16; i++) raw[i] = 1 + Math.floor(rng() * 254);
  const wire = raw.map((v, i) => (v * mul + add + ((i * roll) & 0xff)) & 0xff);
  return { raw, wire, mul, invMul: modInverseOdd(mul), add, roll };
}

/** Bit32-free: decode 16-entry wire once. */
export function emitMbaLutLua(lut: MbaLut, name: string = MBA_LUT_NAME): string {
  return (
    `local ${name}={};` +
    `do local _w={${lut.wire.join(",")}};` +
    `local _m=${lut.invMul};local _a=${lut.add};local _r=${lut.roll};` +
    `for _i=0,15 do local _y=(_w[_i+1]-_a-(_i*_r)%256+512)%256;${name}[_i+1]=(_y*_m)%256 end;` +
    `_w=nil end;`
  );
}

function i32k(n: number): string {
  return String(n | 0);
}

function sx(sName: string, expr: string): string {
  return `${sName}[((${expr})%16)+1]`;
}

/**
 * Integer ADD with data-dependent S-box cover.
 * `k0..k3` mix the nibble index so families differ per build.
 */
export function emitHardMbaAdd(
  dst: string,
  x: string,
  y: string,
  family: MbaFamily,
  k: [number, number, number, number],
  sName: string = MBA_LUT_NAME
): string {
  const [k0, k1, k2, k3] = k.map((n) => i32k(n | 1)) as [string, string, string, string];
  const int = `_x%1==0 and _y%1==0`;
  const wrap = (body: string) =>
    `do local _x=${x} or 0;local _y=${y} or 0;` +
    `if type(_x)=="number" and type(_y)=="number" then ` +
    `if ${int} then ${body} else ${dst}=_x+_y end ` +
    `else ${dst}=_x+_y end end`;

  if (family === 0) {
    return wrap(
      `local _sx=${sx(sName, "_x")};local _sy=${sx(sName, "_y")};` +
        `${dst}=(_x-_sx)+(_y-_sy)+_sx+_sy`
    );
  }
  if (family === 1) {
    return wrap(
      `local _sy=${sx(sName, `_y+${k0}`)};` +
        `local _t=_x+_sy;${dst}=_t+_y-_sy`
    );
  }
  if (family === 2) {
    return wrap(
      `local _p=${sx(sName, `_x+${k1}`)};` +
        `local _q=${sx(sName, `_p+_y`)};` +
        `${dst}=_x+_y+(_q-_q)`
    );
  }
  if (family === 3) {
    return wrap(
      `local _a=_x+${k0};local _b=_y-${k0};` +
        `local _s=${sx(sName, `_a+${k2}`)};` +
        `${dst}=_a+_b+(_s-_s)`
    );
  }
  if (family === 4) {
    return wrap(
      `local _p=${sx(sName, "_x")};` +
        `local _q=${sx(sName, `_p+${k3}`)};` +
        `${dst}=(_x+_p)+(_y-_p)+(_q-_q)`
    );
  }
  return wrap(
    `local _p=${sx(sName, `_x+_y+${k0}`)};` +
      `local _q=${sx(sName, `_p+${k1}`)};` +
      `${dst}=_x+_y+(_p-_p)+(_q-_q)`
  );
}

export function emitHardMbaSub(
  dst: string,
  x: string,
  y: string,
  family: MbaFamily,
  k: [number, number, number, number],
  sName: string = MBA_LUT_NAME
): string {
  const add = emitHardMbaAdd("_t", x, `-(${y})`, family, k, sName);
  return `do local _t;${add};${dst}=_t end`;
}

export function randomMbaK(rng: MbaRng): [number, number, number, number] {
  return [
    (1 + Math.floor(rng() * 0x0fff)) | 1,
    (1 + Math.floor(rng() * 0x0fff)) | 1,
    (1 + Math.floor(rng() * 0x0fff)) | 1,
    (1 + Math.floor(rng() * 0x0fff)) | 1,
  ];
}
