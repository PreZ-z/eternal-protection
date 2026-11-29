/**
 * Phase 77 — PolyFold-512 / LatticeWarp / HistoryChain / PermutationField /
 * RecursiveReconstruction. No XOR. No bit32. Build-polymorphic coefficients.
 *
 * Ciphertext of byte t at pos i:
 *   R1 = PolyFold(S, i)
 *   R2 = LatticeWarp(S, R1, i)
 *   k  = Reconstruct(R1, R2, i)
 *   c  = (t + k) mod 256
 *   S  = HistoryChain(S, c, i)
 * Index permutation (PermutationField) wraps the buffer.
 */

export type ChaosRng = () => number;

export type ChaosProfile = {
  p: number;
  a: number; b: number; c: number; d: number;
  e: number; f: number; g: number; h: number;
  L: number[];
  A: number; B: number; C: number; D: number;
  pa: number; pb: number; pc: number;
  pd: number; pe: number; pf: number;
  seed: number;
};

const PRIMES = [
  32749, 32719, 32717, 32713, 32693, 32687, 32653, 32633,
];

function odd(rng: ChaosRng, p: number): number {
  let x = 1 + Math.floor(rng() * ((p - 2) / 2)) * 2;
  if (x % p === 0) x = 1;
  return x % p;
}

function nz(rng: ChaosRng, p: number): number {
  return 1 + Math.floor(rng() * (p - 2));
}

export function createChaosProfile(rng: ChaosRng): ChaosProfile {
  const p = PRIMES[Math.floor(rng() * PRIMES.length)]!;
  const L: number[] = [];
  for (let i = 0; i < 9; i++) L.push(nz(rng, p));
  const fl = (x: number) => Math.floor(Math.abs(x)) % p;
  return {
    p,
    a: odd(rng, p), b: nz(rng, p), c: odd(rng, p), d: fl(rng() * p),
    e: odd(rng, p), f: nz(rng, p), g: odd(rng, p), h: fl(rng() * p),
    L,
    A: odd(rng, p), B: nz(rng, p), C: nz(rng, p), D: nz(rng, p),
    pa: odd(rng, p), pb: nz(rng, p), pc: fl(rng() * p),
    pd: odd(rng, p), pe: nz(rng, p), pf: fl(rng() * p),
    seed: 1 + Math.floor(rng() * (p - 2)),
  };
}

function mul(x: number, y: number, p: number): number {
  const xi = Math.floor(Math.abs(Number(x))) || 0;
  const yi = Math.floor(Math.abs(Number(y))) || 0;
  const pi = Math.floor(Number(p)) || 16777213;
  return Number((BigInt(xi) * BigInt(yi)) % BigInt(pi));
}

function add(x: number, y: number, p: number): number {
  const s = x + y;
  return s >= p ? s - p : s;
}

export function polyFold(x: number, pos: number, state: number, pr: ChaosProfile): number {
  const p = pr.p;
  x = ((x % p) + p) % p;
  const x2 = mul(x, x, p);
  const x3 = mul(x2, x, p);
  const x1 = (mul(pr.a, x3, p) + mul(pr.b, x2, p) + mul(pr.c, x, p) + pr.d + (pos % p)) % p;
  const y2 = mul(x1, x1, p);
  const y3 = mul(y2, x1, p);
  const y5 = mul(y2, y3, p);
  const x2f = (mul(pr.e, y5, p) + mul(pr.f, y3, p) + mul(pr.g, x1, p) + pr.h + (state % p)) % p;
  return (x2f + mul(pos % p, state % p, p) + pr.d) % p;
}

export function latticeWarp(x: number, y: number, z: number, pr: ChaosProfile): [number, number, number] {
  const p = pr.p;
  const L = pr.L;
  const xy = mul(x, y, p);
  const yz = mul(y, z, p);
  const zx = mul(z, x, p);
  const xp = (mul(L[0]!, x, p) + mul(L[1]!, y, p) + mul(L[2]!, z, p) + xy) % p;
  const yp = (mul(L[3]!, x, p) + mul(L[4]!, y, p) + mul(L[5]!, z, p) + yz) % p;
  const zp = (mul(L[6]!, x, p) + mul(L[7]!, y, p) + mul(L[8]!, z, p) + zx) % p;
  return [xp, yp, zp];
}

export function historyChain(S: number, token: number, pos: number, pr: ChaosProfile): number {
  const p = pr.p;
  const s = ((S % p) + p) % p;
  const t = ((token % p) + p) % p;
  const s2 = mul(s, s, p);
  const s3 = mul(s2, s, p);
  const t2 = mul(t, t, p);
  return (mul(pr.A, s3, p) + mul(mul(pr.B, s, p), t, p) + mul(pr.C, t2, p) + mul(pr.D, pos % p, p) + 1) % p;
}

export function reconstruct(r1: number, r2: number, r3: number, pr: ChaosProfile): number {
  const p = pr.p;
  return (r1 + mul(2, r2, p) + mul(3, r3, p) + pr.h) % p;
}

export function chaosKey(S: number, pos: number, pr: ChaosProfile): number {
  const p = pr.p;
  const r1 = polyFold(S, pos, S, pr);
  const [x, y, z] = latticeWarp(r1, (S + pos) % p, (S * 3 + pos) % p, pr);
  const r2 = (x + y + z) % p;
  const r3 = historyChain(S, r1, pos, pr);
  return reconstruct(r1, r2, r3, pr);
}

export function permIndex(i0: number, n: number, S: number, pr: ChaosProfile): number {
  if (n <= 1) return 0;
  const p = pr.p;
  const a = (pr.pa + (S % p)) % p || 1;
  const d = (pr.pd + (S % p)) % p || 1;
  const i1 = (mul(a, mul(i0, i0, p), p) + mul(pr.pb, i0, p) + pr.pc) % n;
  const i2 = (mul(d, mul(mul(i1, i1, p), i1, p), p) + mul(pr.pe, i1, p) + pr.pf) % n;
  return i2;
}

/** Permutation of 0..n-1 via PermutationField. Collision-fill. */
export function permField(n: number, S: number, pr: ChaosProfile): number[] {
  const out: number[] = [];
  const used = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    let j = permIndex(i, n, S, pr);
    if (used[j]) {
      j = 0;
      while (j < n && used[j]) j++;
    }
    if (j >= n) j = 0;
    used[j] = 1;
    out.push(j);
  }
  return out;
}

export function chaosEncryptBytes(data: number[], pr: ChaosProfile, permute = true): number[] {
  const n = data.length;
  if (n === 0) return [];
  const staged = new Array<number>(n);
  if (permute) {
    const perm = permField(n, pr.seed, pr);
    for (let i = 0; i < n; i++) staged[perm[i]!] = data[i]! & 255;
  } else {
    for (let i = 0; i < n; i++) staged[i] = data[i]! & 255;
  }
  const out = new Array<number>(n);
  let S = pr.seed;
  for (let i = 0; i < n; i++) {
    const k = chaosKey(S, i + 1, pr) % 256;
    const c = (staged[i]! + k) % 256;
    out[i] = c;
    S = historyChain(S, c, i + 1, pr);
  }
  return out;
}

export function chaosDecryptBytes(enc: number[], pr: ChaosProfile, permute = true): number[] {
  const n = enc.length;
  if (n === 0) return [];
  const staged = new Array<number>(n);
  let S = pr.seed;
  for (let i = 0; i < n; i++) {
    const k = chaosKey(S, i + 1, pr) % 256;
    const c = enc[i]! & 255;
    staged[i] = (c - k + 256) % 256;
    S = historyChain(S, c, i + 1, pr);
  }
  if (!permute) return staged;
  const perm = permField(n, pr.seed, pr);
  const out = new Array<number>(n);
  for (let i = 0; i < n; i++) out[i] = staged[perm[i]!]!;
  return out;
}

export function chaosEncryptString(s: string, pr: ChaosProfile): number[] {
  const data: number[] = [];
  for (let i = 0; i < s.length; i++) data.push(s.charCodeAt(i) & 255);
  return chaosEncryptBytes(data, pr);
}

export function chaosDecryptString(enc: number[], pr: ChaosProfile): string {
  return String.fromCharCode(...chaosDecryptBytes(enc, pr));
}

function luaMul(x: string, y: string, p: string): string {
  return `((${x})*(${y}))%${p}`;
}

/** Arithmetic-only chaos runtime. `_chaosK(S,pos)` keystream, `_chaosH(S,t,pos)` step. */
export function emitChaosLua(
  pr: ChaosProfile,
  names: { k?: string; h?: string; pfx?: string } = {}
): string {
  const kN = names.k ?? "_chaosK";
  const hN = names.h ?? "_chaosH";
  const pfx = names.pfx ?? "";
  const pf = `${pfx}_pf`;
  const lw = `${pfx}_lw`;
  const rc = `${pfx}_rc`;
  const p = pr.p;
  const L = pr.L;
  const fold =
    `local function ${pf}(_x,_pos,_st)` +
    `_x=_x%${p};local _x2=${luaMul("_x", "_x", String(p))};local _x3=${luaMul("_x2", "_x", String(p))};` +
    `local _x1=(${luaMul(String(pr.a), "_x3", String(p))}+${luaMul(String(pr.b), "_x2", String(p))}+${luaMul(String(pr.c), "_x", String(p))}+${pr.d}+(_pos%${p}))%${p};` +
    `local _y2=${luaMul("_x1", "_x1", String(p))};local _y3=${luaMul("_y2", "_x1", String(p))};local _y5=${luaMul("_y2", "_y3", String(p))};` +
    `return (${luaMul(String(pr.e), "_y5", String(p))}+${luaMul(String(pr.f), "_y3", String(p))}+${luaMul(String(pr.g), "_x1", String(p))}+${pr.h}+(_st%${p})+${luaMul("(_pos%" + p + ")", "(_st%" + p + ")", String(p))}+${pr.d})%${p} end;`;
  const warp =
    `local function ${lw}(_x,_y,_z)` +
    `local _xy=${luaMul("_x", "_y", String(p))};local _yz=${luaMul("_y", "_z", String(p))};local _zx=${luaMul("_z", "_x", String(p))};` +
    `return (${luaMul(String(L[0]!), "_x", String(p))}+${luaMul(String(L[1]!), "_y", String(p))}+${luaMul(String(L[2]!), "_z", String(p))}+_xy)%${p},` +
    `(${luaMul(String(L[3]!), "_x", String(p))}+${luaMul(String(L[4]!), "_y", String(p))}+${luaMul(String(L[5]!), "_z", String(p))}+_yz)%${p},` +
    `(${luaMul(String(L[6]!), "_x", String(p))}+${luaMul(String(L[7]!), "_y", String(p))}+${luaMul(String(L[8]!), "_z", String(p))}+_zx)%${p} end;`;
  const hist =
    `local function ${hN}(_S,_t,_pos)` +
    `local _s=_S%${p};local _tt=_t%${p};local _s2=${luaMul("_s", "_s", String(p))};local _s3=${luaMul("_s2", "_s", String(p))};local _t2=${luaMul("_tt", "_tt", String(p))};` +
    `return (${luaMul(String(pr.A), "_s3", String(p))}+${luaMul(luaMul(String(pr.B), "_s", String(p)), "_tt", String(p))}+${luaMul(String(pr.C), "_t2", String(p))}+${luaMul(String(pr.D), "(_pos%" + p + ")", String(p))}+1)%${p} end;`;
  const recon =
    `local function ${rc}(_r1,_r2,_r3) return (_r1+((2*_r2)%${p})+((3*_r3)%${p})+${pr.h})%${p} end;`;
  const key =
    `local function ${kN}(_S,_pos)` +
    `local _r1=${pf}(_S,_pos,_S);local _x,_y,_z=${lw}(_r1,(_S+_pos)%${p},(_S*3+_pos)%${p});` +
    `local _r2=(_x+_y+_z)%${p};local _r3=${hN}(_S,_r1,_pos);return ${rc}(_r1,_r2,_r3) end;`;
  return fold + warp + hist + recon + key;
}

function emitPermLua(n: number, S: number, pr: ChaosProfile, name: string): string {
  const perm = permField(n, S, pr);
  return `local ${name}={${perm.map((v) => v + 1).join(",")}};`;
}

import { decimalGlobal } from "./custom-strings.js";
/** Reconstruct chaos-encrypted bytes → string, then load as `function(iat) ... end` and call. */
export function emitChaosExecLua(
  enc: number[],
  pr: ChaosProfile,
  iatName: string,
  loadExpr?: string
): string {
  if (enc.length === 0) return "";
  const n = enc.length;
  const packed: number[] = [];
  for (let i = 0; i < n; i += 4) {
    packed.push(
      ((enc[i] ?? 0) +
        ((enc[i + 1] ?? 0) * 256) +
        ((enc[i + 2] ?? 0) * 65536) +
        ((enc[i + 3] ?? 0) * 16777216)) >>>
        0
    );
  }
  const ld = loadExpr ?? decimalGlobal("load");
  const pc = decimalGlobal("pcall");
  return (
    `do local _pk={${packed.join(",")}};local _enc={};` +
    `for _i=1,#_pk do local _w=_pk[_i];` +
    `_enc[#_enc+1]=_w%256;_w=(_w-_enc[#_enc])/256;` +
    `_enc[#_enc+1]=_w%256;_w=(_w-_enc[#_enc])/256;` +
    `_enc[#_enc+1]=_w%256;_w=(_w-_enc[#_enc])/256;` +
    `_enc[#_enc+1]=_w%256;end;` +
    `while #_enc>${n} do _enc[#_enc]=nil end;` +
    `local _st=${pr.seed};local _stg={};` +
    `for _i=1,#_enc do local _k=_chaosK(_st,_i)%256;local _c=_enc[_i];_stg[_i]=(_c-_k+256)%256;_st=_chaosH(_st,_c,_i) end;` +
    `local _s="";for _i=1,#_stg do _s=_s..string.char(_stg[_i]) end;` +
    `local _ok,_fn=${pc}(${ld},_s);if _ok and _fn then local _g=_fn();if _g then local _nv=_g(${iatName});if _nv then ${iatName}=_nv end end end end;`
  );
}

export function sealAtLua(lua: string, iatName: string, pr: ChaosProfile): string {
  const src = lua.replace(/;+$/, "").trim();
  if (!src) return "";
  const wrapped = wrapAtChunk(src, iatName);
  const data: number[] = [];
  for (let i = 0; i < wrapped.length; i++) data.push(wrapped.charCodeAt(i) & 255);
  return emitChaosExecLua(chaosEncryptBytes(data, pr, false), pr, iatName);
}

export function chaosRoundtripOk(s: string, pr: ChaosProfile): boolean {
  return chaosDecryptString(chaosEncryptString(s, pr), pr) === s;
}

export function wrapAtChunk(lua: string, iatName: string): string {
  return `return function(${iatName}) ${lua} return ${iatName} end`;
}
