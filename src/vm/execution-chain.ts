import { emitLuaImulU32 } from "./lua-imul.js";

export type ChainRng = () => number;

export type ChainProfile = {
  master: number;
  oddMul: number;
  rot: number;
  saltO: number;
  saltA: number;
  saltB: number;
  saltC: number;
  /** 1-based physical vip indices that use the entry salt as prev */
  jumpTargets: number[];
};

function u32(x: number): number {
  return x >>> 0;
}

function rotl(x: number, n: number): number {
  n &= 31;
  if (n === 0) return u32(x);
  return u32((x << n) | (x >>> (32 - n)));
}

export function createChainProfile(
  rng: ChainRng,
  jumpTargets: number[],
  entry: number
): ChainProfile {
  const jt = new Set<number>(jumpTargets);
  jt.add(entry | 0);
  return {
    master: u32(1 + Math.floor(rng() * 0xfffffffe)),
    oddMul: (1 + Math.floor(rng() * 0x7ffffffe)) | 1,
    rot: 1 + Math.floor(rng() * 31),
    saltO: Math.floor(rng() * 256) & 0xff,
    saltA: u32(Math.floor(rng() * 0x100000000)),
    saltB: u32(Math.floor(rng() * 0x100000000)),
    saltC: u32(Math.floor(rng() * 0x100000000)),
    jumpTargets: [...jt].filter((n) => n > 0),
  };
}

/** ARX mix — TS and Luau bit32 must match. */
export function chainMix(
  p: ChainProfile,
  vip: number,
  po: number,
  pa: number,
  pb: number,
  pc: number
): number {
  let x = p.master;
  x = Math.imul(x ^ u32(vip), p.oddMul) >>> 0;
  x = rotl(x, p.rot);
  x = u32(x + (po & 0xff) + Math.imul(pa | 0, 0x9e3779b9));
  x = rotl(x ^ u32(pb | 0), (p.rot + 7) & 31);
  x = u32(x + (pc | 0) + Math.imul(vip, p.oddMul));
  return x === 0 ? 1 : x;
}

function i32(x: number): number {
  return x | 0;
}

export function encryptRow(
  o: number,
  a: number,
  b: number,
  c: number,
  key: number
): { o: number; a: number; b: number; c: number } {
  const k8 = key & 0xff;
  const kA = i32(key);
  const kB = i32(rotl(key, 11) ^ 0x165667b1);
  const kC = i32(rotl(key, 17) + 0x85ebca6b);
  return {
    o: (o ^ k8) & 0xff,
    a: i32(a + kA),
    b: i32(b + kB),
    c: i32(c + kC),
  };
}

export function decryptRow(
  o: number,
  a: number,
  b: number,
  c: number,
  key: number
): { o: number; a: number; b: number; c: number } {
  const k8 = key & 0xff;
  const kA = i32(key);
  const kB = i32(rotl(key, 11) ^ 0x165667b1);
  const kC = i32(rotl(key, 17) + 0x85ebca6b);
  return {
    o: (o ^ k8) & 0xff,
    a: i32(a - kA),
    b: i32(b - kB),
    c: i32(c - kC),
  };
}

export type SoaCols = { O: number[]; A: number[]; B: number[]; C: number[] };

/**
 * Encrypt SoA in-place. `next` is 1-based physical successor (0=halt),
 * `entry` is 1-based physical start. Jump-target rows use salt prev.
 */
export function encodeExecutionChain(
  soa: SoaCols,
  p: ChainProfile,
  next: number[],
  entry: number
): void {
  const n = soa.O.length;
  const jt = new Set(p.jumpTargets);
  jt.add(entry | 0);
  const predOf = new Array<number>(n + 1).fill(0);
  for (let i = 1; i <= n; i++) {
    const nx = next[i] ?? 0;
    if (nx > 0 && nx <= n) predOf[nx] = i;
  }
  const plainO = soa.O.slice();
  const plainA = soa.A.slice();
  const plainB = soa.B.slice();
  const plainC = soa.C.slice();
  for (let vip = 1; vip <= n; vip++) {
    const idx = vip - 1;
    let po = p.saltO;
    let pa = i32(p.saltA);
    let pb = i32(p.saltB);
    let pc = i32(p.saltC);
    if (!jt.has(vip)) {
      const pred = predOf[vip] ?? 0;
      if (pred > 0) {
        po = plainO[pred - 1]! & 0xff;
        pa = i32(plainA[pred - 1]!);
        pb = i32(plainB[pred - 1]!);
        pc = i32(plainC[pred - 1]!);
      }
    }
    const key = chainMix(p, vip, po, pa, pb, pc);
    const enc = encryptRow(plainO[idx]!, plainA[idx]!, plainB[idx]!, plainC[idx]!, key);
    soa.O[idx] = enc.o;
    soa.A[idx] = enc.a;
    soa.B[idx] = enc.b;
    soa.C[idx] = enc.c;
  }
}

/** Inverse of encodeExecutionChain (for tests). */
export function decodeExecutionChain(
  soa: SoaCols,
  p: ChainProfile,
  next: number[],
  entry: number
): void {
  const n = soa.O.length;
  const jt = new Set(p.jumpTargets);
  jt.add(entry | 0);
  const predOf = new Array<number>(n + 1).fill(0);
  for (let i = 1; i <= n; i++) {
    const nx = next[i] ?? 0;
    if (nx > 0 && nx <= n) predOf[nx] = i;
  }
  const outO = new Array<number>(n);
  const outA = new Array<number>(n);
  const outB = new Array<number>(n);
  const outC = new Array<number>(n);
  const order: number[] = [];
  const seen = new Set<number>();
  let cur = entry;
  while (cur > 0 && cur <= n && !seen.has(cur)) {
    seen.add(cur);
    order.push(cur);
    cur = next[cur] ?? 0;
  }
  for (let vip = 1; vip <= n; vip++) if (!seen.has(vip)) order.push(vip);
  for (const vip of order) {
    const idx = vip - 1;
    let po = p.saltO;
    let pa = i32(p.saltA);
    let pb = i32(p.saltB);
    let pc = i32(p.saltC);
    if (!jt.has(vip)) {
      const pred = predOf[vip] ?? 0;
      if (pred > 0) {
        po = outO[pred - 1]! & 0xff;
        pa = i32(outA[pred - 1]!);
        pb = i32(outB[pred - 1]!);
        pc = i32(outC[pred - 1]!);
      }
    }
    const key = chainMix(p, vip, po, pa, pb, pc);
    const d = decryptRow(soa.O[idx]!, soa.A[idx]!, soa.B[idx]!, soa.C[idx]!, key);
    outO[idx] = d.o;
    outA[idx] = d.a;
    outB[idx] = d.b;
    outC[idx] = d.c;
  }
  for (let i = 0; i < n; i++) {
    soa.O[i] = outO[i]!;
    soa.A[i] = outA[i]!;
    soa.B[i] = outB[i]!;
    soa.C[i] = outC[i]!;
  }
}

function emitSignedFromU32(v: string): string {
  return `if ${v}>=0x80000000 then ${v}=${v}-0x100000000 end`;
}

/**
 * Lua: locals _chPo/_chPa/_chPb/_chPc start as salts.
 * `_chJT` must already be in scope (per-activation jump-target set).
 * Body decrypts row vip in place, runs `inner`, restores ciphertext at the
 * *saved* vip (`_ov`) so JMP/FOR that rewrite vip cannot leak plaintext,
 * then updates prev (salts if the *new* vip is a jump target).
 */
export function emitChainWrapLua(
  names: { O: string; A: string; B: string; C: string; vip: string },
  p: ChainProfile,
  inner: string,
  /**
   * Operand-salt expressions (e.g. "_sa","_sb","_sc") when dynOperands is on.
   * The build applies encodeExecutionChain to the *pre-operand-salt* columns,
   * so the running prev-state must drop the salt that applyOperandSalt added
   * afterwards; otherwise every row past the entry gets a wrong chain key and
   * decrypts to garbage. O is not operand-salted, so only A/B/C adjust.
   */
  operandSalt?: { a: string; b: string; c: string }
): { prelude: string; body: string } {
  const { O, A, B, C, vip } = names;
  const subA = operandSalt ? `-(${operandSalt.a})` : "";
  const subB = operandSalt ? `-(${operandSalt.b})` : "";
  const subC = operandSalt ? `-(${operandSalt.c})` : "";
  const rot2 = (p.rot + 7) & 31;
  const prelude =
    `local _chPo=${p.saltO};local _chPa=${p.saltA | 0};local _chPb=${p.saltB | 0};local _chPc=${p.saltC | 0};` +
    `local function _chMix(_v,_po,_pa,_pb,_pc) ` +
    `local _x=bit32.bxor(${p.master >>> 0},_v);` +
    `_x=${emitLuaImulU32("_x", String(p.oddMul >>> 0))};` +
    `_x=bit32.lrotate(_x,${p.rot});` +
    `_x=bit32.band(_x+bit32.band(_po,0xFF)+${emitLuaImulU32("_pa", String(0x9e3779b9 >>> 0))},0xFFFFFFFF);` +
    `_x=bit32.lrotate(bit32.bxor(_x,bit32.band(_pb,0xFFFFFFFF)),${rot2});` +
    `_x=bit32.band(_x+_pc+${emitLuaImulU32("_v", String(p.oddMul >>> 0))},0xFFFFFFFF);` +
    `if _x==0 then return 1 end;return _x end;`;
  const body =
    `do local _ov=${vip};local _eO=${O}[_ov];local _eA=${A}[_ov];local _eB=${B}[_ov];local _eC=${C}[_ov];` +
    `local _k=_chMix(_ov,_chPo,_chPa,_chPb,_chPc);` +
    `local _k8=bit32.band(_k,0xFF);` +
    `local _kA=_k;local _kB=bit32.bxor(bit32.lrotate(_k,11),${0x165667b1 >>> 0});local _kC=bit32.band(bit32.lrotate(_k,17)+${0x85ebca6b >>> 0},0xFFFFFFFF);` +
    `${emitSignedFromU32("_kA")};${emitSignedFromU32("_kB")};${emitSignedFromU32("_kC")};` +
    `${O}[_ov]=bit32.bxor(_eO,_k8);` +
    `${A}[_ov]=${A}[_ov]-_kA;${B}[_ov]=${B}[_ov]-_kB;${C}[_ov]=${C}[_ov]-_kC;` +
    `local _dO=${O}[_ov];local _dA=${A}[_ov];local _dB=${B}[_ov];local _dC=${C}[_ov];` +
    inner +
    `;${O}[_ov]=_eO;${A}[_ov]=_eA;${B}[_ov]=_eB;${C}[_ov]=_eC;` +
    `if _chJT[${vip}] then _chPo=${p.saltO};_chPa=${p.saltA | 0};_chPb=${p.saltB | 0};_chPc=${p.saltC | 0};` +
    `else _chPo=bit32.band(_dO,0xFF);_chPa=_dA${subA};_chPb=_dB${subB};_chPc=_dC${subC};end;end`;
  return { prelude, body };
}

export function chainRoundtrip(
  soa: SoaCols,
  p: ChainProfile,
  next: number[],
  entry: number
): boolean {
  const snap = {
    O: soa.O.slice(),
    A: soa.A.slice(),
    B: soa.B.slice(),
    C: soa.C.slice(),
  };
  encodeExecutionChain(soa, p, next, entry);
  decodeExecutionChain(soa, p, next, entry);
  for (let i = 0; i < snap.O.length; i++) {
    if ((soa.O[i]! & 0xff) !== (snap.O[i]! & 0xff)) return false;
    if ((soa.A[i]! | 0) !== (snap.A[i]! | 0)) return false;
    if ((soa.B[i]! | 0) !== (snap.B[i]! | 0)) return false;
    if ((soa.C[i]! | 0) !== (snap.C[i]! | 0)) return false;
  }
  return true;
}
