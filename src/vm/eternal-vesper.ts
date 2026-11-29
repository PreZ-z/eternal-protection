/**
 * VESPER — custom SPN, not NIST AES.
 *
 * Differences from AES-128:
 *   - S-box is a per-key Fisher–Yates permutation (no 0x63 affine, no 0x11b inverse)
 *   - Field poly 0x1BD (x^8+x^7+x^5+x^4+x^3+x^2+1), not 0x11B
 *   - MixColumns 7· / 3· / 1 / 1, not 2 / 3 / 1 / 1
 *   - 16 rounds, 68-word key schedule, cubic schedule (no AES Rcon)
 *   - ShiftRows perm derived from key[0]
 *
 * CTR is still a stream; API matches the old aes-ctr helpers so Lattice peel
 * keeps working — only the block cipher changed.
 */

import { depthWord } from "./eternal-depth.js";

export type VesperRng = () => number;

const POLY = 0xbd;
const ROUNDS = 16;
const NW = 4 * (ROUNDS + 1);

function gfMul(a: number, b: number): number {
  let p = 0;
  a &= 255;
  b &= 255;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 255;
    if (hi) a ^= POLY;
    b >>= 1;
  }
  return p;
}

function sboxFromKey(key: Uint8Array): Uint8Array {
  const s = new Uint8Array(256);
  for (let i = 0; i < 256; i++) s[i] = i;
  let x = (0x9e3779b9 ^ depthWord(33)) >>> 0;
  for (let i = 0; i < 16; i++) x = Math.imul(x ^ (key[i] ?? 0), 0x85ebca6b) >>> 0;
  for (let i = 255; i > 0; i--) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    const j = x % (i + 1);
    const t = s[i]!;
    s[i] = s[j]!;
    s[j] = t;
  }
  return s;
}

function shiftOf(key0: number): number[] {
  const base = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11];
  const r = (key0 + 1) & 3;
  if (r === 0) return base;
  return base.map((i) => (i + r * 4) & 15);
}

function expandKey(key: Uint8Array, sb: Uint8Array): Uint32Array {
  const w = new Uint32Array(NW);
  for (let i = 0; i < 4; i++) {
    w[i] =
      ((key[i * 4]! << 24) | (key[i * 4 + 1]! << 16) | (key[i * 4 + 2]! << 8) | key[i * 4 + 3]!) >>> 0;
  }
  for (let i = 4; i < NW; i++) {
    let t = w[i - 1]!;
    if (i % 4 === 0) {
      const r = ((t << 8) | (t >>> 24)) >>> 0;
      t =
        ((sb[(r >>> 24) & 255]! << 24) |
          (sb[(r >>> 16) & 255]! << 16) |
          (sb[(r >>> 8) & 255]! << 8) |
          sb[r & 255]!) >>> 0;
      const cube = Math.imul(i, i) * 0x9e3779b9;
      t = (t ^ (cube >>> 0) ^ (i * 0x7f4a7c15)) >>> 0;
    }
    w[i] = (w[i - 4]! ^ t) >>> 0;
  }
  return w;
}

function encryptBlock(state: Uint8Array, w: Uint32Array, sb: Uint8Array, sh: number[]): Uint8Array {
  const b = new Uint8Array(state);
  const ark = (r: number) => {
    const o = r * 4;
    for (let c = 0; c < 4; c++) {
      const wv = w[o + c]!;
      b[c * 4] ^= (wv >>> 24) & 255;
      b[c * 4 + 1] ^= (wv >>> 16) & 255;
      b[c * 4 + 2] ^= (wv >>> 8) & 255;
      b[c * 4 + 3] ^= wv & 255;
    }
  };
  const subShift = () => {
    const t = new Uint8Array(16);
    for (let i = 0; i < 16; i++) t[i] = sb[b[i]!]!;
    for (let i = 0; i < 16; i++) b[i] = t[sh[i]!]!;
  };
  const mix = () => {
    for (let c = 0; c < 4; c++) {
      const i = c * 4;
      const a0 = b[i]!, a1 = b[i + 1]!, a2 = b[i + 2]!, a3 = b[i + 3]!;
      b[i] = gfMul(a0, 7) ^ gfMul(a1, 3) ^ a2 ^ a3;
      b[i + 1] = a0 ^ gfMul(a1, 7) ^ gfMul(a2, 3) ^ a3;
      b[i + 2] = a0 ^ a1 ^ gfMul(a2, 7) ^ gfMul(a3, 3);
      b[i + 3] = gfMul(a0, 3) ^ a1 ^ a2 ^ gfMul(a3, 7);
    }
  };
  ark(0);
  for (let r = 1; r < ROUNDS; r++) {
    subShift();
    mix();
    ark(r);
  }
  subShift();
  ark(ROUNDS);
  return b;
}

function incCtr(c: Uint8Array): void {
  for (let i = 15; i >= 0; i--) {
    c[i] = ((c[i] ?? 0) + 1) & 255;
    if (c[i] !== 0) break;
  }
}

export function vesperKey16(k0: number, k1: number): Uint8Array {
  const k = new Uint8Array(16);
  let x = k0 >>> 0;
  for (let i = 0; i < 16; i++) {
    x = Math.imul(x ^ (k1 >>> 0) ^ Math.imul(i + 1, 0x9e3779b9), 0x01000193) >>> 0;
    k[i] = x & 255;
  }
  return k;
}

export function vesperIv16(k0: number, idx: number): Uint8Array {
  const iv = new Uint8Array(16);
  let x = (k0 ^ Math.imul(idx + 1, 0x85ebca6b)) >>> 0;
  for (let i = 0; i < 16; i++) {
    x = Math.imul(x ^ Math.imul(i + 1, 0x7f4a7c15), 0x27d4eb2d) >>> 0;
    iv[i] = x & 255;
  }
  return iv;
}

export function vesperCtrCrypt(data: Uint8Array, key: Uint8Array, iv: Uint8Array): Uint8Array {
  const sb = sboxFromKey(key);
  const w = expandKey(key, sb);
  const sh = shiftOf(key[0] ?? 1);
  const ctr = new Uint8Array(iv);
  const out = new Uint8Array(data.length);
  let p = 0;
  while (p < data.length) {
    const ks = encryptBlock(ctr, w, sb, sh);
    incCtr(ctr);
    for (let j = 0; j < 16 && p < data.length; j++, p++) out[p] = data[p]! ^ ks[j]!;
  }
  return out;
}

export function aesEncryptBytes(data: number[], k0: number, k1: number, idx: number): number[] {
  const key = vesperKey16(k0, k1);
  const iv = vesperIv16(k0, idx);
  const ct = vesperCtrCrypt(Uint8Array.from(data.map((b) => b & 255)), key, iv);
  const out = new Array<number>(16 + ct.length);
  for (let i = 0; i < 16; i++) out[i] = iv[i]!;
  for (let i = 0; i < ct.length; i++) out[16 + i] = ct[i]!;
  return out;
}

export function aesPeelSealed(data: number[], k0: number, k1: number): number[] {
  if (data.length < 16) return [];
  const key = vesperKey16(k0, k1);
  const iv = Uint8Array.from(data.slice(0, 16));
  const ct = Uint8Array.from(data.slice(16));
  return [...vesperCtrCrypt(ct, key, iv)];
}

export function aesKey16(k0: number, k1: number): Buffer {
  return Buffer.from(vesperKey16(k0, k1));
}

export function aesIv16(k0: number, idx: number): Buffer {
  return Buffer.from(vesperIv16(k0, idx));
}

export function createAesProfile(rng: VesperRng): { key: Buffer; iv: Buffer } {
  const key = Buffer.alloc(16);
  const iv = Buffer.alloc(16);
  for (let i = 0; i < 16; i++) {
    key[i] = 1 + Math.floor(rng() * 255);
    iv[i] = Math.floor(rng() * 256);
  }
  return { key, iv };
}

export function aes128CtrEncrypt(plain: Uint8Array, key: Buffer, iv: Buffer): Uint8Array {
  return vesperCtrCrypt(plain, new Uint8Array(key), new Uint8Array(iv));
}

/** Lua Vesper-CTR. Reconstructs S-box from key — no NIST table. */
export function emitAes128CtrLua(fn = "_aes", _sboxMask = 0): string {
  return (
    `local function ${fn}Gm(_a,_b) local _p=0;for _=1,8 do if _b%2~=0 then _p=bit32.bxor(_p,_a) end ` +
    `local _hi=_a>=128;_a=(_a+_a)%256;if _hi then _a=bit32.bxor(_a,${POLY}) end _b=math.floor(_b/2) end;return _p end;` +
    `local function ${fn}Im(_a,_b) _a=_a%4294967296;_b=_b%4294967296;local _al=_a%65536;local _ah=math.floor(_a/65536);local _bl=_b%65536;local _bh=math.floor(_b/65536);local _lo=_al*_bl;local _mid=_al*_bh+_ah*_bl;return (_lo+(_mid%65536)*65536)%4294967296 end;` +
    `local function ${fn}Sb(_key) local _s={};for _i=0,255 do _s[_i+1]=_i end;local _x=bit32.bxor(2654435769,${depthWord(33)});` +
    `for _i=1,16 do _x=${fn}Im(bit32.bxor(_x,_key[_i] or 0),2246822507) end;` +
    `for _i=255,1,-1 do _x=(${fn}Im(_x,1664525)+1013904223)%4294967296;local _j=(_x%(_i+1));` +
    `local _t=_s[_i+1];_s[_i+1]=_s[_j+1];_s[_j+1]=_t end;return _s end;` +
    `local function ${fn}Ks(_key,_sb)` +
    `local _w={};for _i=0,3 do _w[_i+1]=bit32.bor(bit32.lshift(_key[_i*4+1],24),bit32.lshift(_key[_i*4+2],16),bit32.lshift(_key[_i*4+3],8),_key[_i*4+4]) end;` +
    `for _i=4,${NW - 1} do local _t=_w[_i];if _i%4==0 then ` +
    `local _r=bit32.bor(bit32.lshift(_t,8),bit32.rshift(_t,24));` +
    `_t=bit32.bor(bit32.lshift(_sb[bit32.band(bit32.rshift(_r,24),255)+1],24),bit32.lshift(_sb[bit32.band(bit32.rshift(_r,16),255)+1],16),bit32.lshift(_sb[bit32.band(bit32.rshift(_r,8),255)+1],8),_sb[bit32.band(_r,255)+1]);` +
    `_t=bit32.bxor(_t,bit32.band(_i*_i*2654435769,4294967295),_i*2135587861) end;` +
    `_w[_i+1]=bit32.bxor(_w[_i-3],_t) end;return _w end;` +
    `local function ${fn}Blk(_s,_w,_sb,_sh)` +
    `local _b={};for _i=1,16 do _b[_i]=_s[_i] end;` +
    `local function _ark(_r) local _o=_r*4;for _c=0,3 do local _wv=_w[_o+_c+1];` +
    `_b[_c*4+1]=bit32.bxor(_b[_c*4+1],bit32.band(bit32.rshift(_wv,24),255));` +
    `_b[_c*4+2]=bit32.bxor(_b[_c*4+2],bit32.band(bit32.rshift(_wv,16),255));` +
    `_b[_c*4+3]=bit32.bxor(_b[_c*4+3],bit32.band(bit32.rshift(_wv,8),255));` +
    `_b[_c*4+4]=bit32.bxor(_b[_c*4+4],bit32.band(_wv,255)) end end;` +
    `local function _ss() local _t={};for _i=1,16 do _t[_i]=_sb[_b[_i]+1] end;for _i=1,16 do _b[_i]=_t[_sh[_i]+1] end end;` +
    `local function _mix() for _c=0,3 do local _i=_c*4;local _a1,_a2,_a3,_a4=_b[_i+1],_b[_i+2],_b[_i+3],_b[_i+4];` +
    `_b[_i+1]=bit32.bxor(${fn}Gm(_a1,7),${fn}Gm(_a2,3),_a3,_a4);` +
    `_b[_i+2]=bit32.bxor(_a1,${fn}Gm(_a2,7),${fn}Gm(_a3,3),_a4);` +
    `_b[_i+3]=bit32.bxor(_a1,_a2,${fn}Gm(_a3,7),${fn}Gm(_a4,3));` +
    `_b[_i+4]=bit32.bxor(${fn}Gm(_a1,3),_a2,_a3,${fn}Gm(_a4,7)) end end;` +
    `_ark(0);for _r=1,${ROUNDS - 1} do _ss();_mix();_ark(_r) end;_ss();_ark(${ROUNDS});return _b end;` +
    `local function ${fn}Inc(_c) for _i=16,1,-1 do _c[_i]=((_c[_i] or 0)+1)%256;if _c[_i]~=0 then break end end end;` +
    `local function ${fn}(_ct,_key,_iv)` +
    `local _sb=${fn}Sb(_key);local _w=${fn}Ks(_key,_sb);` +
    `local _sh={};local _r=((_key[1] or 0)+1)%4;local _base={0,5,10,15,4,9,14,3,8,13,2,7,12,1,6,11};` +
    `for _i=1,16 do _sh[_i]=(_base[_i]+_r*4)%16 end;` +
    `local _ctr={};for _i=1,16 do _ctr[_i]=_iv[_i] end;` +
    `local _n=#_ct;local _out={};local _p=1;` +
    `while _p<=_n do local _ks=${fn}Blk(_ctr,_w,_sb,_sh);${fn}Inc(_ctr);` +
    `for _j=1,16 do if _p<=_n then _out[_p]=bit32.bxor(_ct[_p],_ks[_j]);_p=_p+1 end end end;` +
    `return _out end;`
  );
}

export function emitAesSlotPeelLua(aesFn: string, k0: number, k1: number, buf = "_v"): string {
  const key = vesperKey16(k0, k1);
  const keyLits = [...key].join(",");
  // Must mutate `buf` in place: callers pass a table alias from K[i].
  // Rebinding the local (`buf=...`) would discard the peel and leave ciphertext in K.
  return (
    `do local _ak={${keyLits}};local _aiv={};local _ct={};local _n=#${buf};` +
    `for _i=1,16 do _aiv[_i]=${buf}[_i] or 0 end;` +
    `for _i=17,_n do _ct[_i-16]=${buf}[_i] end;` +
    `local _pt=${aesFn}(_ct,_ak,_aiv);` +
    `for _i=#${buf},1,-1 do ${buf}[_i]=nil end;` +
    `for _i=1,#_pt do ${buf}[_i]=_pt[_i] end end;`
  );
}
