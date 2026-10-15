/**
 * TWELVE — 12 mutually alien mixers, one compositor.
 *
 * Each layer is a different hardness / algebra. Per-build order permutation.
 * Composition degree multiplies: even degree-5 maps × 12 ⇒ degree 5^12.
 *
 *  0 Rédei     rational R_n(a,x) on F_p          (Pell / discrete log)
 *  1 Dickson   D_n(x,α) permutation polynomial    (gcd(n,p²−1)=1)
 *  2 Möbius    PGL(2): (ax+b)(cx+d)^{-1}          (fractional linear)
 *  3 Power     x^e  gcd(e,p−1)=1                  (RSA monomial)
 *  4 Braid     Artin B_4 word on 4 bytes          (conjugacy search)
 *  5 Tropic    min-plus 2×2                       (tropical algebra)
 *  6 Nexus     Z_p[x]/(x^8−1) cyclic convolution  (NTRU ring)
 *  7 Quat      Hamilton product in (Z/256)^4      (non-commutative)
 *  8 Conj      P^{-1} M P in M_2(F_p)             (matrix conjugacy)
 *  9 Lucas     V_n(P,Q)                           (Lucas sequence)
 * 10 Jacobi    a^{(p-1)/2}                        (quadratic residuosity)
 * 11 SL2       expander walk on SL(2,p)           (group word)
 *
 * No XOR. No bit32. No ARX clones.
 */

import { depthWord } from "./eternal-depth.js";

export type TwelveRng = () => number;

export type TwelveProfile = {
  p: number;
  order: number[];
  redeiN: number; redeiA: number;
  dickN: number; dickA: number;
  mob: number[];
  powE: number;
  braid: number[];
  trop: number[];
  nexus: number[];
  quat: number[];
  conjP: number[];
  lucasN: number; lucasQ: number;
  sl2: number[];
};

const PRIMES = [32749, 32719, 32717, 32713, 32693, 32687, 32653, 32633];

function gcd(a: number, b: number): number {
  a = Math.abs(a | 0);
  b = Math.abs(b | 0);
  while (b) {
    const t = a % b;
    a = b;
    b = t;
  }
  return a;
}

function modp(x: number, p: number): number {
  x %= p;
  return x < 0 ? x + p : x;
}

function invMod(a: number, p: number): number {
  a = modp(a, p);
  let [r0, r1] = [p, a];
  let [s0, s1] = [0, 1];
  while (r1 !== 0) {
    const q = Math.floor(r0 / r1);
    const r2 = r0 - q * r1;
    const s2 = s0 - q * s1;
    r0 = r1;
    r1 = r2;
    s0 = s1;
    s1 = s2;
  }
  return r0 === 1 ? modp(s0, p) : 1;
}

function powMod(b: number, e: number, p: number): number {
  b = modp(b, p);
  e = e >>> 0;
  let r = 1;
  while (e > 0) {
    if (e & 1) r = (r * b) % p;
    b = (b * b) % p;
    e >>>= 1;
  }
  return r;
}

function oddCoprime(rng: TwelveRng, phi: number, lo: number, hi: number): number {
  for (let t = 0; t < 40; t++) {
    let n = lo + Math.floor(rng() * (hi - lo));
    if ((n & 1) === 0) n++;
    if (n >= hi) n = lo | 1;
    if (gcd(n, phi) === 1) return n;
  }
  return 1;
}

function nz(rng: TwelveRng, p: number): number {
  return 1 + Math.floor(rng() * (p - 2));
}

export function createTwelveProfile(rng: TwelveRng): TwelveProfile {
  const p = PRIMES[Math.floor(rng() * PRIMES.length)]!;
  const order = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
  for (let i = 11; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const t = order[i]!;
    order[i] = order[j]!;
    order[j] = t;
  }
  let redeiA = nz(rng, p);
  for (let t = 0; t < 16 && powMod(redeiA, (p - 1) >> 1, p) === 1; t++) {
    redeiA = nz(rng, p);
  }
  const mob = [nz(rng, p), nz(rng, p), nz(rng, p), nz(rng, p)];
  if (modp(mob[0]! * mob[3]! - mob[1]! * mob[2]!, p) === 0) mob[3] = (mob[3]! + 1) % p || 1;
  const trop = [0, 1, 2, 3].map(() => Math.floor(rng() * 4096));
  const nexus = [0, 1, 2, 3, 4, 5, 6, 7].map(() => nz(rng, 251));
  const quat = [1 | 1, nz(rng, 255), nz(rng, 255), nz(rng, 255)];
  const conjP = [nz(rng, p), nz(rng, p), nz(rng, p), nz(rng, p)];
  if (modp(conjP[0]! * conjP[3]! - conjP[1]! * conjP[2]!, p) === 0) conjP[3] = (conjP[3]! + 1) % p || 1;
  const braid = [0, 1, 2, 3, 4, 5, 6, 7].map(() => 1 + Math.floor(rng() * 6));
  const sl2 = [0, 1, 2, 3, 4, 5, 6, 7].map(() => Math.floor(rng() * 3));
  return {
    p,
    order,
    redeiN: oddCoprime(rng, p - 1, 5, 48),
    redeiA,
    dickN: oddCoprime(rng, p * p - 1, 5, 48),
    dickA: nz(rng, p),
    mob,
    powE: oddCoprime(rng, p - 1, 5, 48),
    braid,
    trop,
    nexus,
    quat,
    conjP,
    lucasN: oddCoprime(rng, p - 1, 5, 48),
    lucasQ: nz(rng, p),
    sl2,
  };
}

function redei(n: number, a: number, x: number, p: number): number {
  let N = 1;
  let D = 0;
  let bN = modp(x, p);
  let bD = 1;
  let e = n >>> 0;
  while (e > 0) {
    if (e & 1) {
      const nN = modp(N * bN + a * D * bD, p);
      const nD = modp(N * bD + D * bN, p);
      N = nN;
      D = nD;
    }
    const sN = modp(bN * bN + a * bD * bD, p);
    const sD = modp(2 * bN * bD, p);
    bN = sN;
    bD = sD;
    e >>>= 1;
  }
  if (D === 0) return N;
  return modp(N * invMod(D, p), p);
}

function dickson(n: number, x: number, a: number, p: number): number {
  if (n === 0) return 2 % p;
  let d0 = 2 % p;
  let d1 = modp(x, p);
  for (let i = 2; i <= n; i++) {
    const d2 = modp(x * d1 - a * d0, p);
    d0 = d1;
    d1 = d2;
  }
  return n === 1 ? d1 : d1;
}

function lucasV(n: number, P: number, Q: number, p: number): number {
  if (n === 0) return 2 % p;
  let v0 = 2 % p;
  let v1 = modp(P, p);
  for (let i = 2; i <= n; i++) {
    const v2 = modp(P * v1 - Q * v0, p);
    v0 = v1;
    v1 = v2;
  }
  return n === 1 ? v1 : v1;
}

function split8(n: number): number[] {
  n >>>= 0;
  return [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255];
}

function pack8(b: number[]): number {
  return (b[0]! + b[1]! * 256 + b[2]! * 65536 + b[3]! * 16777216) >>> 0;
}

function layer(kind: number, x: number, h: number, pr: TwelveProfile): number {
  const p = pr.p;
  const x0 = (x >>> 0) % p;
  const h0 = (h >>> 0) % p;
  switch (kind) {
    case 0:
      return ((x >>> 0) + redei(pr.redeiN, pr.redeiA, (x0 + h0) % p, p) * 65537) >>> 0;
    case 1:
      return ((x >>> 0) + dickson(pr.dickN, (x0 + h0) % p, pr.dickA, p) * 65537) >>> 0;
    case 2: {
      const den = modp(pr.mob[2]! * x0 + pr.mob[3]!, p) || 1;
      const y = modp((pr.mob[0]! * x0 + pr.mob[1]!) * invMod(den, p), p);
      return ((x >>> 0) + y * 65537) >>> 0;
    }
    case 3:
      return ((x >>> 0) + powMod((x0 + 1) % p, pr.powE, p) * 65537) >>> 0;
    case 4: {
      const b = split8(x);
      for (const w of pr.braid) {
        const i = (w - 1) % 3;
        const a0 = b[i]!;
        const a1 = b[i + 1]!;
        b[i] = a1 & 255;
        b[i + 1] = (a0 + 3 * a1 + (h & 255)) & 255;
      }
      return pack8(b);
    }
    case 5: {
      const u = x0;
      const v = h0;
      const y0 = Math.min(pr.trop[0]! + u, pr.trop[1]! + v);
      const y1 = Math.min(pr.trop[2]! + u, pr.trop[3]! + v);
      return ((x >>> 0) + y0 * 131 + y1 * 17) >>> 0;
    }
    case 6: {
      const v = split8(x).concat(split8(h));
      const y = [0, 0, 0, 0, 0, 0, 0, 0];
      for (let i = 0; i < 8; i++) {
        let s = 0;
        for (let j = 0; j < 8; j++) s += pr.nexus[j]! * v[(i - j + 8) % 8]!;
        y[i] = s % 251;
      }
      return (y[0]! + y[1]! * 251 + y[2]! * 251 * 251 + y[3]! * 16) >>> 0;
    }
    case 7: {
      const q = split8(x);
      const s = pr.quat;
      const w = (q[0]! * s[0]! - q[1]! * s[1]! - q[2]! * s[2]! - q[3]! * s[3]!) & 255;
      const i = (q[0]! * s[1]! + q[1]! * s[0]! + q[2]! * s[3]! - q[3]! * s[2]!) & 255;
      const j = (q[0]! * s[2]! - q[1]! * s[3]! + q[2]! * s[0]! + q[3]! * s[1]!) & 255;
      const k = (q[0]! * s[3]! + q[1]! * s[2]! - q[2]! * s[1]! + q[3]! * s[0]!) & 255;
      return pack8([w, i, j, k]);
    }
    case 8: {
      const b = split8(x);
      const m0 = b[0]! % p, m1 = b[1]! % p, m2 = b[2]! % p, m3 = b[3]! % p;
      const [a, c, d, e] = pr.conjP;
      const det = modp(a! * e! - c! * d!, p) || 1;
      const id = invMod(det, p);
      const ia = modp(e! * id, p), ic = modp(-c! * id, p), id_ = modp(-d! * id, p), ie = modp(a! * id, p);
      const t0 = modp(ia * m0 + ic * m2, p);
      const t1 = modp(ia * m1 + ic * m3, p);
      const t2 = modp(id_ * m0 + ie * m2, p);
      const t3 = modp(id_ * m1 + ie * m3, p);
      const o0 = modp(t0 * a! + t1 * d!, p);
      const o1 = modp(t0 * c! + t1 * e!, p);
      const o2 = modp(t2 * a! + t3 * d!, p);
      const o3 = modp(t2 * c! + t3 * e!, p);
      return pack8([o0 & 255, o1 & 255, o2 & 255, o3 & 255]);
    }
    case 9:
      return ((x >>> 0) + lucasV(pr.lucasN, (x0 + 3) % p, pr.lucasQ, p) * 65537) >>> 0;
    case 10: {
      const j = powMod((x0 + 1) % p, (p - 1) >> 1, p);
      return ((x >>> 0) + (j + 2) * 65537) >>> 0;
    }
    case 11: {
      let a11 = 1, a12 = 0, a21 = 0, a22 = 1;
      let bits = ((x >>> 0) + (h >>> 0)) % 4294967296;
      for (let i = 0; i < 8; i++) {
        const g = pr.sl2[i]! + (bits & 1);
        bits >>>= 1;
        let b11 = 1, b12 = 0, b21 = 0, b22 = 1;
        if (g % 3 === 0) {
          b11 = 1; b12 = 1; b21 = 0; b22 = 1;
        } else if (g % 3 === 1) {
          b11 = 1; b12 = 0; b21 = 1; b22 = 1;
        } else {
          b11 = 0; b12 = modp(-1, p); b21 = 1; b22 = 0;
        }
        const n11 = modp(a11 * b11 + a12 * b21, p);
        const n12 = modp(a11 * b12 + a12 * b22, p);
        const n21 = modp(a21 * b11 + a22 * b21, p);
        const n22 = modp(a21 * b12 + a22 * b22, p);
        a11 = n11; a12 = n12; a21 = n21; a22 = n22;
      }
      return (a11 + a12 * 131 + a21 * 17 + a22 * 65537) >>> 0;
    }
    default:
      return x >>> 0;
  }
}

export function twelveMix(x: number, h: number, pr: TwelveProfile): number {
  let v = x >>> 0;
  const hv = h >>> 0;
  for (const k of pr.order) v = layer(k, v, hv, pr);
  return (v + depthWord(32)) >>> 0;
}

export function twelveRoundtripOk(pr: TwelveProfile): boolean {
  const a = twelveMix(0x12345678, 99, pr);
  const b = twelveMix(0x12345678, 99, pr);
  if (a !== b) return false;
  const c = twelveMix(0x0eadbeef, 7, pr);
  if (a === c) return false;
  return pr.order.length === 12 && new Set(pr.order).size === 12;
}

function lit(arr: number[]): string {
  return `{${arr.join(",")}}`;
}

/** Lua `_tw(x,h)` — 12 layers in per-build order. Pure % * + math.min / math.floor. */
export function emitTwelveLua(pr: TwelveProfile, fn: string): string {
  const p = pr.p;
  const inv = fn + "i";
  const pow = fn + "w";
  const red = fn + "r";
  const dic = fn + "d";
  const luc = fn + "l";
  return (
    `local ${fn}p=${p};` +
    `local function ${inv}(_a) _a=_a%${fn}p;if _a<0 then _a=_a+${fn}p end;` +
    `local _r0=${fn}p;local _r1=_a;local _s0=0;local _s1=1;` +
    `while _r1~=0 do local _q=math.floor(_r0/_r1);local _r2=_r0-_q*_r1;local _s2=_s0-_q*_s1;_r0=_r1;_r1=_r2;_s0=_s1;_s1=_s2 end;` +
    `if _r0~=1 then return 1 end;_s0=_s0%${fn}p;if _s0<0 then _s0=_s0+${fn}p end;return _s0 end;` +
    `local function ${pow}(_b,_e) _b=_b%${fn}p;if _b<0 then _b=_b+${fn}p end;local _r=1;` +
    `while _e>0 do if _e%2==1 then _r=(_r*_b)%${fn}p end;_b=(_b*_b)%${fn}p;_e=math.floor(_e/2) end;return _r end;` +
    `local function ${red}(_n,_a,_x) local _N=1;local _D=0;local _bN=_x%${fn}p;local _bD=1;` +
    `while _n>0 do if _n%2==1 then local _nN=(_N*_bN+_a*_D*_bD)%${fn}p;local _nD=(_N*_bD+_D*_bN)%${fn}p;_N=_nN;_D=_nD end;` +
    `local _sN=(_bN*_bN+_a*_bD*_bD)%${fn}p;local _sD=(2*_bN*_bD)%${fn}p;_bN=_sN;_bD=_sD;_n=math.floor(_n/2) end;` +
    `if _D==0 then return _N end;return (_N*${inv}(_D))%${fn}p end;` +
    `local function ${dic}(_n,_x,_a) if _n==0 then return 2%${fn}p end;local _d0=2%${fn}p;local _d1=_x%${fn}p;` +
    `if _n==1 then return _d1 end;for _i=2,_n do local _d2=(_x*_d1-_a*_d0)%${fn}p;_d0=_d1;_d1=_d2 end;return _d1 end;` +
    `local function ${luc}(_n,_P,_Q) if _n==0 then return 2%${fn}p end;local _v0=2%${fn}p;local _v1=_P%${fn}p;` +
    `if _n==1 then return _v1 end;for _i=2,_n do local _v2=(_P*_v1-_Q*_v0)%${fn}p;_v0=_v1;_v1=_v2 end;return _v1 end;` +
    `local ${fn}o=${lit(pr.order.map((k) => k + 1))};` +
    `local function ${fn}(_x,_h)` +
    `_x=_x%4294967296;_h=_h%4294967296;` +
    `local _p=${fn}p;local _x0=_x%_p;local _h0=_h%_p;` +
    `for _i=1,12 do local _k=${fn}o[_i];` +
    `if _k==1 then _x=(_x+${red}(${pr.redeiN},${pr.redeiA},(_x0+_h0)%_p)*65537)%4294967296;` +
    `elseif _k==2 then _x=(_x+${dic}(${pr.dickN},(_x0+_h0)%_p,${pr.dickA})*65537)%4294967296;` +
    `elseif _k==3 then local _den=(${pr.mob[2]}*_x0+${pr.mob[3]})%_p;if _den==0 then _den=1 end;` +
    `local _y=((${pr.mob[0]}*_x0+${pr.mob[1]})*${inv}(_den))%_p;_x=(_x+_y*65537)%4294967296;` +
    `elseif _k==4 then _x=(_x+${pow}((_x0+1)%_p,${pr.powE})*65537)%4294967296;` +
    `elseif _k==5 then local _b0=_x%256;local _b1=math.floor(_x/256)%256;local _b2=math.floor(_x/65536)%256;local _b3=math.floor(_x/16777216)%256;` +
    `local _bw=${lit(pr.braid)};local _hb=_h%256;` +
    `for _j=1,8 do local _ii=(_bw[_j]-1)%3;local _t0;local _t1;` +
    `if _ii==0 then _t0=_b0;_t1=_b1;_b0=_t1;_b1=(_t0+3*_t1+_hb)%256;` +
    `elseif _ii==1 then _t0=_b1;_t1=_b2;_b1=_t1;_b2=(_t0+3*_t1+_hb)%256;` +
    `else _t0=_b2;_t1=_b3;_b2=_t1;_b3=(_t0+3*_t1+_hb)%256 end end;` +
    `_x=(_b0+_b1*256+_b2*65536+_b3*16777216)%4294967296;` +
    `elseif _k==6 then local _u=_x0;local _v=_h0;local _y0=math.min(${pr.trop[0]}+_u,${pr.trop[1]}+_v);local _y1=math.min(${pr.trop[2]}+_u,${pr.trop[3]}+_v);` +
    `_x=(_x+_y0*131+_y1*17)%4294967296;` +
    `elseif _k==7 then local _v={_x%256,math.floor(_x/256)%256,math.floor(_x/65536)%256,math.floor(_x/16777216)%256,_h%256,math.floor(_h/256)%256,math.floor(_h/65536)%256,math.floor(_h/16777216)%256};` +
    `local _w=${lit(pr.nexus)};local _y={};for _ii=1,8 do local _s=0;for _jj=1,8 do local _kk=_ii-_jj;if _kk<0 then _kk=_kk+8 end;_s=_s+_w[_jj]*_v[_kk+1] end;_y[_ii]=_s%251 end;` +
    `_x=(_y[1]+_y[2]*251+_y[3]*251*251+_y[4]*16)%4294967296;` +
    `elseif _k==8 then local _q0=_x%256;local _q1=math.floor(_x/256)%256;local _q2=math.floor(_x/65536)%256;local _q3=math.floor(_x/16777216)%256;` +
    `local _s=${lit(pr.quat)};` +
    `local _w=(_q0*_s[1]-_q1*_s[2]-_q2*_s[3]-_q3*_s[4])%256;if _w<0 then _w=_w+256 end;` +
    `local _i=(_q0*_s[2]+_q1*_s[1]+_q2*_s[4]-_q3*_s[3])%256;if _i<0 then _i=_i+256 end;` +
    `local _j=(_q0*_s[3]-_q1*_s[4]+_q2*_s[1]+_q3*_s[2])%256;if _j<0 then _j=_j+256 end;` +
    `local _kk=(_q0*_s[4]+_q1*_s[3]-_q2*_s[2]+_q3*_s[1])%256;if _kk<0 then _kk=_kk+256 end;` +
    `_x=(_w+_i*256+_j*65536+_kk*16777216)%4294967296;` +
    `elseif _k==9 then local _b0=_x%256;local _b1=math.floor(_x/256)%256;local _b2=math.floor(_x/65536)%256;local _b3=math.floor(_x/16777216)%256;` +
    `local _aa=${pr.conjP[0]};local _cc=${pr.conjP[1]};local _dd=${pr.conjP[2]};local _ee=${pr.conjP[3]};` +
    `local _det=(_aa*_ee-_cc*_dd)%_p;if _det==0 then _det=1 end;local _id=${inv}(_det);` +
    `local _ia=(_ee*_id)%_p;local _ic=(-_cc*_id)%_p;if _ic<0 then _ic=_ic+_p end;local _idm=(-_dd*_id)%_p;if _idm<0 then _idm=_idm+_p end;local _ie=(_aa*_id)%_p;` +
    `local _m0=_b0%_p;local _m1=_b1%_p;local _m2=_b2%_p;local _m3=_b3%_p;` +
    `local _t0=(_ia*_m0+_ic*_m2)%_p;local _t1=(_ia*_m1+_ic*_m3)%_p;local _t2=(_idm*_m0+_ie*_m2)%_p;local _t3=(_idm*_m1+_ie*_m3)%_p;` +
    `local _o0=(_t0*_aa+_t1*_dd)%_p;local _o1=(_t0*_cc+_t1*_ee)%_p;local _o2=(_t2*_aa+_t3*_dd)%_p;local _o3=(_t2*_cc+_t3*_ee)%_p;` +
    `_x=((_o0%256)+(_o1%256)*256+(_o2%256)*65536+(_o3%256)*16777216)%4294967296;` +
    `elseif _k==10 then _x=(_x+${luc}(${pr.lucasN},(_x0+3)%_p,${pr.lucasQ})*65537)%4294967296;` +
    `elseif _k==11 then local _j=${pow}((_x0+1)%_p,math.floor((_p-1)/2));_x=(_x+(_j+2)*65537)%4294967296;` +
    `else local _a11=1;local _a12=0;local _a21=0;local _a22=1;local _bits=(_x+_h)%4294967296;local _g=${lit(pr.sl2)};` +
    `for _t=1,8 do local _gg=_g[_t]+(_bits%2);_bits=math.floor(_bits/2);local _b11=1;local _b12=0;local _b21=0;local _b22=1;` +
    `local _gm=_gg%3;if _gm==0 then _b12=1;elseif _gm==1 then _b21=1;else _b11=0;_b12=_p-1;_b21=1;_b22=0 end;` +
    `local _n11=(_a11*_b11+_a12*_b21)%_p;local _n12=(_a11*_b12+_a12*_b22)%_p;local _n21=(_a21*_b11+_a22*_b21)%_p;local _n22=(_a21*_b12+_a22*_b22)%_p;` +
    `_a11=_n11;_a12=_n12;_a21=_n21;_a22=_n22 end;` +
    `_x=(_a11+_a12*131+_a21*17+_a22*65537)%4294967296 end;` +
    `_x0=_x%_p end;` +
    `return (_x+${depthWord(32)})%4294967296 end;`
  );
}
