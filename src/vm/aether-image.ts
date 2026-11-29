/**
 * Aether image: compact bytecode serialization + opcode shuffle + ARX.
 * Inverse of XOR is the wrong algebra on the blob. No load().
 */
import { Op, type BytecodeChunk, type Constant } from "./bytecode.js";
import { depthWord } from "./eternal-depth.js";

export type AetherRng = () => number;

export type AetherKey = {
  s0: number;
  s1: number;
  s2: number;
  s3: number;
};

export const OP_ARGS: number[] = [
  0, 0, 0, 0, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  0, 0, 0, 1, 1, 1, 1, 1, 1, 0, 1, 1, 2, 1, 1, 1, 1, 1, 1, 0, 1, 0, 1, 1, 0, 1, 2, 1, 1, 3,
  1,
  1,
];

export const OP_COUNT = OP_ARGS.length;

export function createAetherKey(rng: AetherRng): AetherKey {
  return {
    s0: ((1 + Math.floor(rng() * 254)) ^ (depthWord(40) & 255)) || 1,
    s1: ((1 + Math.floor(rng() * 254)) ^ (depthWord(41) & 255)) || 1,
    s2: ((1 + Math.floor(rng() * 254)) ^ (depthWord(42) & 255)) || 1,
    s3: ((1 + Math.floor(rng() * 254)) ^ (depthWord(43) & 255)) || 1,
  };
}

function rotl8(x: number, r: number): number {
  r &= 7;
  x &= 255;
  if (r === 0) return x;
  return ((x << r) | (x >>> (8 - r))) & 255;
}

function rotr8(x: number, r: number): number {
  r &= 7;
  x &= 255;
  if (r === 0) return x;
  return ((x >>> r) | (x << (8 - r))) & 255;
}

function ksAt(i: number, k: AetherKey): number {
  return (k.s0 + Math.imul(i + 1, k.s1) + k.s2) & 255;
}

export function aetherEncBytes(plain: number[], k: AetherKey): number[] {
  const out: number[] = [];
  let prev = k.s0 & 255;
  for (let i = 0; i < plain.length; i++) {
    const ks = ksAt(i, k);
    const rot = (ks % 7) + 1;
    let b = rotl8(plain[i]! & 255, rot);
    b = (b + ks + prev) & 255;
    b = (b ^ (k.s3 & 255)) & 255;
    out.push(b);
    prev = b;
  }
  return out;
}

export function aetherDecBytes(enc: number[], k: AetherKey): number[] {
  const out: number[] = [];
  let prev = k.s0 & 255;
  for (let i = 0; i < enc.length; i++) {
    const ks = ksAt(i, k);
    const rot = (ks % 7) + 1;
    const e = enc[i]! & 255;
    let b = (e ^ (k.s3 & 255)) & 255;
    b = (b - ks - prev + 512) & 255;
    b = rotr8(b, rot);
    out.push(b);
    prev = e;
  }
  return out;
}

export function aetherRoundtrip(data: number[], k: AetherKey): boolean {
  const enc = aetherEncBytes(data, k);
  const dec = aetherDecBytes(enc, k);
  if (dec.length !== data.length) return false;
  for (let i = 0; i < data.length; i++) if ((dec[i]! & 255) !== (data[i]! & 255)) return false;
  return true;
}

export type AetherShuffle = {
  perm: number[];
  inv: number[];
  alias: Map<number, number[]>;
  /** Wire ids that never appear in the image. Dispatch still has a leaf. */
  decoy: number[];
};

export function createAetherShuffle(rng: AetherRng): AetherShuffle {
  const n = 64;
  const perm = Array.from({ length: OP_COUNT }, (_, i) => i);
  for (let i = OP_COUNT - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const t = perm[i]!;
    perm[i] = perm[j]!;
    perm[j] = t;
  }
  const used = new Set(perm);
  const free: number[] = [];
  for (let w = 0; w < n; w++) if (!used.has(w)) free.push(w);
  const decoy: number[] = [];
  while (free.length > 2 && decoy.length < 5) decoy.push(free.pop()!);
  const alias = new Map<number, number[]>();
  const hot = [Op.ADD, Op.LOAD_L, Op.PUSH_K, Op.JMP, Op.CALL, Op.GET_TABLE, Op.STORE_L, Op.POP];
  for (const op of hot) {
    if (free.length === 0) break;
    const extra = free.pop()!;
    const wires = alias.get(op) ?? [perm[op]!];
    wires.push(extra);
    alias.set(op, wires);
  }
  const inv = new Array<number>(n).fill(255);
  for (let op = 0; op < OP_COUNT; op++) inv[perm[op]!] = op;
  for (const [op, wires] of alias) {
    for (const w of wires) inv[w] = op;
  }
  return { perm, inv, alias, decoy };
}

export function remapCode(code: number[], sh: AetherShuffle, rng: AetherRng, xorKey: number): number[] {
  const out: number[] = [];
  let i = 0;
  let slot = 0;
  while (i < code.length) {
    const op = code[i++]!;
    const n = OP_ARGS[op] ?? 0;
    const choices = sh.alias.get(op) ?? [sh.perm[op]!];
    const wire = choices[Math.floor(rng() * choices.length)]!;
    out.push((wire ^ ((xorKey + slot * 13) & 255)) & 255);
    slot++;
    for (let j = 0; j < n; j++) {
      out.push(code[i++] ?? 0);
      slot++;
    }
  }
  return out;
}

function writeU32(n: number, out: number[]): void {
  n >>>= 0;
  out.push(n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255);
}

export function writeVar(n: number, out: number[]): void {
  if (n === -1) {
    out.push(254);
    return;
  }
  if (n >= 0 && n <= 251) {
    out.push(n);
    return;
  }
  if (n >= -32768 && n <= 32767) {
    out.push(252);
    const v = n & 65535;
    out.push(v & 255, (v >> 8) & 255);
    return;
  }
  out.push(253);
  writeU32(n, out);
}

function writeStr(s: string, out: number[]): void {
  // Packed integer blobs are marked so bytes 128–255 stay one image byte.
  // A normal string is UTF-8. ASCII is identical either way.
  if (s.length >= 2 && s.charCodeAt(0) === 0 && s.charCodeAt(1) === 1) {
    const n = s.length - 2;
    writeU32(n, out);
    for (let i = 0; i < n; i++) out.push(s.charCodeAt(i + 2) & 255);
    return;
  }
  const bytes = Array.from(new TextEncoder().encode(s));
  writeU32(bytes.length, out);
  for (const b of bytes) out.push(b);
}

function writeK(k: Constant, out: number[]): void {
  if (k === null || k === undefined) {
    out.push(0);
    return;
  }
  if (k === false) {
    out.push(1);
    return;
  }
  if (k === true) {
    out.push(2);
    return;
  }
  if (typeof k === "number") {
    if (Number.isInteger(k) && k >= -2147483648 && k <= 2147483647) {
      out.push(3);
      writeU32(k, out);
      return;
    }
    out.push(4);
    writeStr(Number.isFinite(k) ? k.toString() : "0", out);
    return;
  }
  out.push(5);
  writeStr(String(k), out);
}

function writeChunk(ch: BytecodeChunk, out: number[]): void {
  const K = ch.K ?? [];
  writeU32(K.length, out);
  for (const k of K) writeK(k, out);
  const code = ch.code ?? [];
  writeU32(code.length, out);
  for (const n of code) writeVar(n, out);
  const protos = ch.protos ?? [];
  writeU32(protos.length, out);
  for (const p of protos) writeChunk(p, out);
  const nParams = ((ch as { nParams?: number }).nParams ?? 0) & 255;
  const hasVa = (ch as { hasVarargs?: boolean }).hasVarargs ? 1 : 0;
  const uv = ch.upvalues ?? [];
  out.push(nParams, hasVa, uv.length & 255);
  for (const pair of uv) {
    out.push((pair[0] ?? 0) & 255);
    writeU32(pair[1] ?? 0, out);
  }
}

export function serializeChunk(ch: BytecodeChunk): number[] {
  const out: number[] = [];
  writeChunk(ch, out);
  return out;
}

export function remapChunk(ch: BytecodeChunk, sh: AetherShuffle, rng: AetherRng, xorKey: number): BytecodeChunk {
  const extra = ch as { nParams?: number; hasVarargs?: boolean };
  return {
    K: ch.K,
    code: remapCode(ch.code, sh, rng, xorKey),
    protos: (ch.protos ?? []).map((p) => remapChunk(p, sh, rng, xorKey)),
    upvalues: ch.upvalues,
    nParams: extra.nParams,
    hasVarargs: extra.hasVarargs,
  } as BytecodeChunk;
}

/** LZSS: 12-bit offset, 4-bit (len-3), flag 1=literal. */
const LZ_W = 4096;
const LZ_MAX = 18;
const LZ_MIN = 3;

function idxKey(a: number, b: number, c: number): number {
  return ((a & 255) << 16) | ((b & 255) << 8) | (c & 255);
}

export function lzssCompress(src: number[]): number[] {
  const n = src.length;
  const out: number[] = [];
  const head = new Map<number, number>();
  const prev = new Int32Array(n).fill(-1);
  const at = (i: number) => {
    if (i + 2 >= n) return;
    const k = idxKey(src[i]!, src[i + 1]!, src[i + 2]!);
    prev[i] = head.get(k) ?? -1;
    head.set(k, i);
  };
  let i = 0;
  while (i < n) {
    const flagAt = out.length;
    out.push(0);
    let flags = 0;
    for (let b = 0; b < 8 && i < n; b++) {
      let bestLen = 0;
      let bestOff = 0;
      if (i + LZ_MIN <= n) {
        const k = idxKey(src[i]!, src[i + 1]!, src[i + 2]!);
        let p = head.get(k) ?? -1;
        let hops = 0;
        while (p >= 0 && i - p <= LZ_W && hops < 64) {
          let m = 0;
          while (m < LZ_MAX && i + m < n && src[p + m] === src[i + m]) m++;
          if (m > bestLen) {
            bestLen = m;
            bestOff = i - p;
          }
          if (bestLen === LZ_MAX) break;
          p = prev[p]!;
          hops++;
        }
      }
      if (bestLen >= LZ_MIN && bestOff > 0 && bestOff < LZ_W) {
        const lenEnc = (bestLen - LZ_MIN) & 15;
        out.push(bestOff & 255);
        out.push(((bestOff >> 8) & 15) | (lenEnc << 4));
        const end = i + bestLen;
        while (i < end) {
          at(i);
          i++;
        }
      } else {
        flags |= 1 << b;
        out.push(src[i]! & 255);
        at(i);
        i++;
      }
    }
    out[flagAt] = flags;
  }
  return out;
}

export function lzssDecompress(src: number[]): number[] {
  const n = src.length;
  const o: number[] = [];
  let i = 0;
  while (i < n) {
    let flags = src[i++]!;
    for (let b = 0; b < 8 && i < n; b++) {
      if (flags & 1) {
        o.push(src[i++]! & 255);
      } else {
        if (i + 1 >= n) break;
        const lo = src[i++]!;
        const hi = src[i++]!;
        const off = lo + ((hi & 15) << 8);
        const len = ((hi >> 4) & 15) + LZ_MIN;
        const start = o.length - off;
        for (let k = 0; k < len; k++) o.push(o[start + k] ?? 0);
      }
      flags >>= 1;
    }
  }
  return o;
}

export function imageMac(bytes: number[]): number {
  let h = 2166136261;
  for (const b of bytes) {
    h = (h + (b & 255) * 131 + (h % 251) * 17) % 4294967296;
  }
  return h;
}

export function buildAetherImage(ch: BytecodeChunk, sh: AetherShuffle, rng: AetherRng, key: AetherKey): { enc: number[]; mac: number; xorKey: number } {
  const xorKey = 1 + Math.floor(rng() * 254);
  const mapped = remapChunk(ch, sh, rng, xorKey);
  const body = serializeChunk(mapped);
  const canary = [
    (depthWord(44) ^ key.s0) & 255,
    (depthWord(45) ^ key.s1) & 255,
    (depthWord(46) ^ key.s2) & 255,
    (depthWord(47) ^ key.s3) & 255,
  ];
  const plain = [...canary, xorKey & 255, ...body];
  const mac = imageMac(plain);
  const packed = lzssCompress(plain);
  let enc = aetherEncBytes(packed, key);
  enc = aetherEncBytes(enc, { s0: key.s1, s1: key.s2, s2: key.s3, s3: key.s0 });
  enc = aetherEncBytes(enc, { s0: key.s2, s1: key.s3, s2: key.s0, s3: key.s1 });
  enc = aetherEncBytes(enc, { s0: key.s3, s1: key.s0, s2: key.s1, s3: key.s2 });
  return { enc, mac, xorKey: xorKey & 255 };
}

