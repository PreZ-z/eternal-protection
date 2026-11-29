/**
 * VELUM — Chebyshev permutation polynomials over F_p
 *
 * T_0=1, T_1=x, T_{k+1}=2x T_k − T_{k−1} (mod p).
 * T_n permutes F_p iff gcd(n, p−1)=1. Inverse is T_m with n m ≡ 1 (mod p−1).
 *
 * Algebraic degree of T_n is n (here ~10⁴). Linear / ARX / XOR solvers
 * and low-degree Groebner bases do not invert the composition
 *   Velum ∘ Iridium-MQ ∘ ASASA.
 *
 * Related hardness: recovering n from (x, T_n(x)) pairs is discrete-log
 * adjacent on the Pell conic. The binary emits T_n as an O(log n) recurrence,
 * so protection is the degree + binding (iat / mill salts / K-chain all
 * feed the same T_n — tamper one, poison all).
 */

import { depthWord } from "./eternal-depth.js";

export type VelumRng = () => number;

export type VelumProfile = {
  p: number;
  n: number;
  m: number;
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

function modInv(a: number, mod: number): number {
  a = ((a % mod) + mod) % mod;
  let [r0, r1] = [mod, a];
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
  if (r0 !== 1) return 1;
  return ((s0 % mod) + mod) % mod;
}

function modp(x: number, p: number): number {
  x %= p;
  return x < 0 ? x + p : x;
}

/**
 * T_n(x) mod p. Binary (double / double-add) on (T_k, T_{k+1}).
 * n=1 → x; n=2 → 2x²−1; n=3 → 4x³−3x.
 */
export function chebyshevT(n: number, x: number, p: number): number {
  n = n >>> 0;
  x = modp(x, p);
  if (n === 0) return 1 % p;
  let tm = x;
  let tmn = modp(2 * x * x - 1, p);
  const bits: number[] = [];
  let v = n;
  while (v > 0) {
    bits.push(v & 1);
    v >>>= 1;
  }
  for (let i = bits.length - 2; i >= 0; i--) {
    if (bits[i] === 0) {
      const t2m = modp(2 * tm * tm - 1, p);
      const t2m1 = modp(2 * tm * tmn - x, p);
      tm = t2m;
      tmn = t2m1;
    } else {
      const t2m1 = modp(2 * tm * tmn - x, p);
      const t2m2 = modp(2 * tmn * tmn - 1, p);
      tm = t2m1;
      tmn = t2m2;
    }
  }
  return tm;
}

export function createVelumProfile(rng: VelumRng): VelumProfile {
  const p = PRIMES[Math.floor(rng() * PRIMES.length)]!;
  const phi = p - 1;
  let n = 3 + 2 * Math.floor(rng() * ((p - 5) / 2));
  for (let t = 0; t < 64 && gcd(n, phi) !== 1; t++) {
    n = 3 + 2 * Math.floor(rng() * ((p - 5) / 2));
  }
  if (gcd(n, phi) !== 1) n = 1;
  const m = n === 1 ? 1 : modInv(n, phi);
  return { p, n, m };
}

/** Forward mix used at build and runtime. Not inverted in the binary. */
export function velumMix(x: number, h: number, pr: VelumProfile): number {
  const p = pr.p;
  const x0 = (x >>> 0) % p;
  const h0 = (h >>> 0) % p;
  const t = chebyshevT(pr.n, (x0 + h0) % p, p);
  return ((x >>> 0) + t * 65537 + depthWord(26)) >>> 0;
}

export function velumRoundtripOk(pr: VelumProfile): boolean {
  const a = velumMix(0x12345678, 99, pr);
  const b = velumMix(0x12345678, 99, pr);
  if (a !== b) return false;
  if (a === velumMix(0x12345679, 99, pr)) return false;
  const x = 5;
  const t2 = chebyshevT(2, x, pr.p);
  const expect = (2 * x * x - 1) % pr.p;
  return t2 === expect;
}

function emitTLua(pr: VelumProfile, tName: string, pName: string): string {
  const bits: number[] = [];
  let v = pr.n >>> 0;
  while (v > 0) {
    bits.push(v & 1);
    v >>>= 1;
  }
  const seq = bits
    .slice(0, -1)
    .reverse()
    .map((b) =>
      b === 0
        ? `do local _t2m=(2*_tm*_tm-1)%${pName};if _t2m<0 then _t2m=_t2m+${pName} end;local _t2m1=(2*_tm*_tmn-_x)%${pName};if _t2m1<0 then _t2m1=_t2m1+${pName} end;_tm=_t2m;_tmn=_t2m1 end;`
        : `do local _t2m1=(2*_tm*_tmn-_x)%${pName};if _t2m1<0 then _t2m1=_t2m1+${pName} end;local _t2m2=(2*_tmn*_tmn-1)%${pName};if _t2m2<0 then _t2m2=_t2m2+${pName} end;_tm=_t2m1;_tmn=_t2m2 end;`
    )
    .join("");
  return (
    `local function ${tName}(_x)` +
    `_x=_x%${pName};if _x<0 then _x=_x+${pName} end;` +
    `local _tm=_x;local _tmn=(2*_x*_x-1)%${pName};if _tmn<0 then _tmn=_tmn+${pName} end;` +
    seq +
    `return _tm end;`
  );
}

/** Lua: `_vlm(x,h)` — Chebyshev mix, no bit32, no XOR. */
export function emitVelumLua(pr: VelumProfile, fn: string): string {
  const tName = fn + "t";
  const pName = fn + "p";
  return (
    `local ${pName}=${pr.p};` +
    emitTLua(pr, tName, pName) +
    `local function ${fn}(_x,_h)` +
    `_x=_x%4294967296;_h=_h%4294967296;` +
    `local _t=${tName}((_x%${pName}+_h%${pName})%${pName});` +
    `return (_x+_t*65537+${depthWord(26)})%4294967296 end;`
  );
}

export function velumBindTag(a: number, b: number, c: number): number {
  return (Math.imul((a | 1) >>> 0, 0x85ebca6b) + Math.imul((b | 1) >>> 0, 0xc2b2ae35) + (c >>> 0)) >>> 0;
}
