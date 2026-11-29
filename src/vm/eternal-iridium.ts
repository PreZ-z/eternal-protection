/**
 * IRIDIUM — multivariate trapdoor layer
 *
 * Hardness (not ARX, not XOR, not AES):
 *   1. Tame automorphism of affine 4-space over Z/256Z, conjugated by
 *      GL(4, Z/256Z) + a unit circulant (cyclic convolution). Recovering
 *      the triangular form from the public dense quadratics is the
 *      isomorphism-of-polynomials / MinRank problem (Matsumoto–Imai /
 *      TTM family).
 *   2. One-way MQ mixer over F_p (p = 32749): four quadratic forms in
 *      four variables. Inverting a random MQ system is NP-hard.
 *
 * (1) is a bijection on 4-byte blocks (const / SoA peel).
 * (2) has no inverse in the binary — K1/K3 hist only.
 */

import { depthWord } from "./eternal-depth.js";

export type IridiumRng = () => number;

export type IridiumProfile = {
  /** Affine S: x ↦ As x + bs  (Z/256Z) */
  As: number[][];
  bs: number[];
  Ai: number[][];
  bi: number[];
  /** Affine T */
  At: number[][];
  bt: number[];
  Ati: number[][];
  bti: number[];
  /** Circulant generator (unit) and inverse */
  w: number[];
  wInv: number[];
  /**
   * Tame quadratic: y[0]=x[0];
   * y[i] = x[i] + Σ_{j<i} q2[i][j] x[j]^2 + Σ_{j<k<i} qmix[i][j][k] x[j] x[k]
   */
  q2: number[][];
  qmix: number[][][];
  /** MQ over F_p — one-way */
  p: number;
  mqL: number[][];
  mqQ: number[][][];
  mqC: number[];
  mqMix: number[];
};

const P_MQ = 32749;

function b8(x: number): number {
  return x & 255;
}

function identity4(): number[][] {
  return [
    [1, 0, 0, 0],
    [0, 1, 0, 0],
    [0, 0, 1, 0],
    [0, 0, 0, 1],
  ];
}

/** 2-adic inverse of an odd byte. */
function invOdd256(a: number): number {
  a &= 255;
  let x = 1;
  for (let i = 0; i < 6; i++) x = (x * (2 - a * x)) & 255;
  return x;
}

function matVec(M: number[][], x: number[], add: number[]): number[] {
  const y = [0, 0, 0, 0];
  for (let i = 0; i < 4; i++) {
    let s = add[i]!;
    for (let j = 0; j < 4; j++) s += M[i]![j]! * x[j]!;
    y[i] = s & 255;
  }
  return y;
}

function gaussInv4(M: number[][]): number[][] | null {
  const a = M.map((r) => r.map((v) => v & 255));
  const inv = identity4();
  for (let col = 0; col < 4; col++) {
    let piv = -1;
    for (let r = col; r < 4; r++) {
      if ((a[r]![col]! & 1) === 1) {
        piv = r;
        break;
      }
    }
    if (piv < 0) return null;
    if (piv !== col) {
      const t = a[col]!;
      a[col] = a[piv]!;
      a[piv] = t;
      const ti = inv[col]!;
      inv[col] = inv[piv]!;
      inv[piv] = ti;
    }
    const ip = invOdd256(a[col]![col]!);
    for (let j = 0; j < 4; j++) {
      a[col]![j] = (a[col]![j]! * ip) & 255;
      inv[col]![j] = (inv[col]![j]! * ip) & 255;
    }
    for (let r = 0; r < 4; r++) {
      if (r === col) continue;
      const f = a[r]![col]!;
      if (f === 0) continue;
      for (let j = 0; j < 4; j++) {
        a[r]![j] = (a[r]![j]! - f * a[col]![j]!) & 255;
        inv[r]![j] = (inv[r]![j]! - f * inv[col]![j]!) & 255;
      }
    }
  }
  return inv;
}

function randMatGL4(rng: IridiumRng): { M: number[][]; Minv: number[][] } {
  for (let t = 0; t < 80; t++) {
    const M = [0, 1, 2, 3].map(() =>
      [0, 1, 2, 3].map(() => (1 + Math.floor(rng() * 255)) & 255)
    );
    for (let i = 0; i < 4; i++) M[i]![i] = (M[i]![i]! | 1) & 255;
    const Minv = gaussInv4(M);
    if (Minv) return { M, Minv };
  }
  return { M: identity4(), Minv: identity4() };
}

function circMat(w: number[]): number[][] {
  const C: number[][] = [[], [], [], []];
  for (let i = 0; i < 4; i++) {
    for (let j = 0; j < 4; j++) C[i]![j] = w[(i - j + 4) & 3]!;
  }
  return C;
}

function circVec(w: number[], x: number[]): number[] {
  const y = [0, 0, 0, 0];
  for (let i = 0; i < 4; i++) {
    let s = 0;
    for (let j = 0; j < 4; j++) s += w[j]! * x[(i - j + 4) & 3]!;
    y[i] = s & 255;
  }
  return y;
}

function randUnitCirc(rng: IridiumRng): { w: number[]; wInv: number[] } {
  for (let t = 0; t < 80; t++) {
    const w = [0, 1, 2, 3].map((_, i) =>
      i === 0 ? (1 + 2 * Math.floor(rng() * 127)) & 255 : Math.floor(rng() * 256) & 255
    );
    const Cinv = gaussInv4(circMat(w));
    if (!Cinv) continue;
    return { w, wInv: [Cinv[0]![0]!, Cinv[1]![0]!, Cinv[2]![0]!, Cinv[3]![0]!] };
  }
  return { w: [1, 0, 0, 0], wInv: [1, 0, 0, 0] };
}

function tameFwd(x: number[], q2: number[][], qmix: number[][][]): number[] {
  const y = [b8(x[0]!), 0, 0, 0];
  for (let i = 1; i < 4; i++) {
    let s = x[i]!;
    for (let j = 0; j < i; j++) s += q2[i]![j]! * x[j]! * x[j]!;
    for (let j = 0; j < i; j++) {
      for (let k = j + 1; k < i; k++) s += qmix[i]![j]![k]! * x[j]! * x[k]!;
    }
    y[i] = s & 255;
  }
  return y;
}

function tameInv(y: number[], q2: number[][], qmix: number[][][]): number[] {
  const x = [b8(y[0]!), 0, 0, 0];
  for (let i = 1; i < 4; i++) {
    let s = y[i]!;
    for (let j = 0; j < i; j++) s -= q2[i]![j]! * x[j]! * x[j]!;
    for (let j = 0; j < i; j++) {
      for (let k = j + 1; k < i; k++) s -= qmix[i]![j]![k]! * x[j]! * x[k]!;
    }
    x[i] = s & 255;
  }
  return x;
}

function splitU32(n: number): number[] {
  n >>>= 0;
  return [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255];
}

function packU32(x: number[]): number {
  return (x[0]! + x[1]! * 256 + x[2]! * 65536 + (x[3]! * 16777216)) >>> 0;
}

export function createIridiumProfile(rng: IridiumRng): IridiumProfile {
  const S = randMatGL4(rng);
  const T = randMatGL4(rng);
  const bs = [0, 1, 2, 3].map(() => Math.floor(rng() * 256) & 255);
  const bt = [0, 1, 2, 3].map(() => Math.floor(rng() * 256) & 255);
  const bi = matVec(S.Minv, bs, [0, 0, 0, 0]).map((v) => b8(-v));
  const bti = matVec(T.Minv, bt, [0, 0, 0, 0]).map((v) => b8(-v));
  const { w, wInv } = randUnitCirc(rng);
  const q2 = [0, 1, 2, 3].map((i) =>
    [0, 1, 2, 3].map((j) => (j < i ? Math.floor(rng() * 256) & 255 : 0))
  );
  const qmix = [0, 1, 2, 3].map((i) =>
    [0, 1, 2, 3].map((j) =>
      [0, 1, 2, 3].map((k) => (j < k && k < i ? Math.floor(rng() * 256) & 255 : 0))
    )
  );
  const mqL = [0, 1, 2, 3].map(() =>
    [0, 1, 2, 3].map(() => 1 + Math.floor(rng() * (P_MQ - 2)))
  );
  const mqQ = [0, 1, 2, 3].map(() =>
    [0, 1, 2, 3].map(() => [0, 1, 2, 3].map(() => Math.floor(rng() * P_MQ)))
  );
  const mqC = [0, 1, 2, 3].map(() => Math.floor(rng() * P_MQ));
  mqC[0] = ((mqC[0]! + (depthWord(30) % P_MQ)) % P_MQ);
  const mqMix = [0, 1, 2, 3].map(() => 1 + 2 * Math.floor(rng() * 32766));
  return {
    As: S.M,
    bs,
    Ai: S.Minv,
    bi,
    At: T.M,
    bt,
    Ati: T.Minv,
    bti,
    w,
    wInv,
    q2,
    qmix,
    p: P_MQ,
    mqL,
    mqQ,
    mqC,
    mqMix,
  };
}

/** Invertible 4-byte block. */
export function iridiumPermFwd(block: number[], p: IridiumProfile): number[] {
  let x = matVec(p.As, block.map(b8), p.bs);
  x = circVec(p.w, x);
  x = tameFwd(x, p.q2, p.qmix);
  return matVec(p.At, x, p.bt);
}

export function iridiumPermInv(block: number[], p: IridiumProfile): number[] {
  let x = matVec(p.Ati, block.map(b8), p.bti);
  x = tameInv(x, p.q2, p.qmix);
  x = circVec(p.wInv, x);
  return matVec(p.Ai, x, p.bi);
}

export function iridiumEncryptU32(n: number, p: IridiumProfile): number {
  return packU32(iridiumPermFwd(splitU32(n), p));
}

export function iridiumDecryptU32(n: number, p: IridiumProfile): number {
  return packU32(iridiumPermInv(splitU32(n), p));
}

export function iridiumEncryptBytes(data: number[], p: IridiumProfile): number[] {
  const out = data.map((b) => b & 255);
  for (let i = 0; i + 4 <= out.length; i += 4) {
    const y = iridiumPermFwd(out.slice(i, i + 4), p);
    for (let j = 0; j < 4; j++) out[i + j] = y[j]!;
  }
  return out;
}

export function iridiumDecryptBytes(data: number[], p: IridiumProfile): number[] {
  const out = data.map((b) => b & 255);
  for (let i = 0; i + 4 <= out.length; i += 4) {
    const y = iridiumPermInv(out.slice(i, i + 4), p);
    for (let j = 0; j < 4; j++) out[i + j] = y[j]!;
  }
  return out;
}

/** One-way MQ mix: no inverse is emitted. */
export function iridiumMqMix(x: number, hist: number, p: IridiumProfile): number {
  const v = splitU32(((x >>> 0) + Math.imul(hist >>> 0, 131) + 17) >>> 0);
  const y = [0, 0, 0, 0];
  for (let i = 0; i < 4; i++) {
    let s = p.mqC[i]!;
    for (let j = 0; j < 4; j++) s += p.mqL[i]![j]! * v[j]!;
    for (let j = 0; j < 4; j++) {
      for (let k = j; k < 4; k++) s += p.mqQ[i]![j]![k]! * v[j]! * v[k]!;
    }
    y[i] = ((s % p.p) + p.p) % p.p;
  }
  let h = 0;
  for (let i = 0; i < 4; i++) {
    h = (Math.imul(h, p.mqMix[i]!) + y[i]!) >>> 0;
  }
  return h >>> 0;
}

function litMat(M: number[][]): string {
  return `{${M.map((r) => `{${r.join(",")}}`).join(",")}}`;
}

function litVec(v: number[]): string {
  return `{${v.join(",")}}`;
}

/** Lua: `_ird(x,h)` one-way MQ. Pure % * + — no bit32, no XOR. */
export function emitIridiumMqLua(p: IridiumProfile, fn: string): string {
  const Q = p.mqQ
    .map(
      (row, i) =>
        `{${row
          .map((rr, j) => `{${rr.map((v, k) => (k >= j ? v : 0)).join(",")}}`)
          .join(",")}}`
    )
    .join(",");
  return (
    `local function ${fn}(_x,_h)` +
    `local _p=${p.p};_x=(_x+_h*131+17)%4294967296;` +
    `local _v={_x%256,math.floor(_x/256)%256,math.floor(_x/65536)%256,math.floor(_x/16777216)%256};` +
    `local _L=${litMat(p.mqL)};local _Q={${Q}};local _C=${litVec(p.mqC)};local _M=${litVec(p.mqMix)};` +
    `local _y={};local _acc=0;` +
    `for _i=1,4 do local _s=_C[_i];` +
    `for _j=1,4 do _s=_s+_L[_i][_j]*_v[_j] end;` +
    `for _j=1,4 do for _k=_j,4 do _s=_s+_Q[_i][_j][_k]*_v[_j]*_v[_k] end end;` +
    `_s=_s%_p;_y[_i]=_s;_acc=(_acc*_M[_i]+_s)%4294967296 end;` +
    `return _acc end;`
  );
}

/** Lua inverse 4-byte block (trapdoor). Used fused with iat for const peel. */
export function emitIridiumInvLua(p: IridiumProfile, fn: string): string {
  return (
    `local function ${fn}(_a,_b,_c,_d)` +
    `local _x={_a%256,_b%256,_c%256,_d%256};` +
    `local _A=${litMat(p.Ati)};local _t=${litVec(p.bti)};` +
    `local _z={};for _i=1,4 do local _s=_t[_i];for _j=1,4 do _s=_s+_A[_i][_j]*_x[_j] end;_z[_i]=_s%256 end;` +
    `local _q2=${litMat(p.q2)};` +
    `local _qm={${p.qmix.map((pl) => `{${pl.map((r) => `{${r.join(",")}}`).join(",")}}`).join(",")}};` +
    `_x[1]=_z[1];` +
    `for _i=2,4 do local _s=_z[_i];` +
    `for _j=1,_i-1 do _s=_s-_q2[_i][_j]*_x[_j]*_x[_j] end;` +
    `for _j=1,_i-1 do for _k=_j+1,_i-1 do _s=_s-_qm[_i][_j][_k]*_x[_j]*_x[_k] end end;` +
    `_x[_i]=(_s%256+256)%256 end;` +
    `local _w=${litVec(p.wInv)};local _u={};` +
    `for _i=1,4 do local _s=0;for _j=1,4 do local _k=((_i-_j+4)%4)+1;_s=_s+_w[_j]*_x[_k] end;_u[_i]=_s%256 end;` +
    `local _B=${litMat(p.Ai)};local _s2=${litVec(p.bi)};local _o={};` +
    `for _i=1,4 do local _s=_s2[_i];for _j=1,4 do _s=_s+_B[_i][_j]*_u[_j] end;_o[_i]=_s%256 end;` +
    `return _o[1],_o[2],_o[3],_o[4] end;`
  );
}

export function iridiumRoundtripOk(p: IridiumProfile): boolean {
  for (const n of [0, 1, 255, 256, 0xdeadbeef, 0x7fffffff, 0xfffffffe]) {
    if (iridiumDecryptU32(iridiumEncryptU32(n, p), p) !== (n >>> 0)) return false;
  }
  const bytes = [3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8];
  const back = iridiumDecryptBytes(iridiumEncryptBytes(bytes, p), p);
  return back.every((b, i) => b === bytes[i]);
}
