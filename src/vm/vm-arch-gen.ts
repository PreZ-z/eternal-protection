/**
 * VM architecture generator.
 *
 * One seed → one dialect per proto: local wire assignment, operand-column
 * permutation, additive operand salt, state-vector slot order, dispatch
 * family, ADD implementation family, fusion band.
 *
 * The same numeric wire is allowed to mean a different canonical opcode in
 * another proto. A lifted map from one function does not transfer.
 * This raises deobfuscation cost. It is not a proof against a dedicated lifter.
 */

export type OperandFormat = "RR" | "RK" | "RI" | "WIDE";
export type DispatchTopo = "binary-tree" | "dual-bank" | "xor-masked" | "table";

export interface Dialect {
  /** canonical wire → local wire, -1 if unset */
  localOfCanon: number[];
  /** local wire → canonical wire, -1 if unset */
  canonOfLocal: number[];
  /** semantic → column order, each entry is a permutation of 1,2,3 */
  argPerm: number[][];
  salt: [number, number, number];
  /** 1-based slots inside the state vector */
  state: { reg: number; k: number; uv: number; top: number };
  operandFormat: OperandFormat;
  dispatch: DispatchTopo;
  addFamily: 0 | 1 | 2 | 3;
  fusionBand: [number, number];
  ordinal: number;
}

const ALL_PERMS: number[][] = [
  [1, 2, 3],
  [1, 3, 2],
  [2, 1, 3],
  [2, 3, 1],
  [3, 1, 2],
  [3, 2, 1],
];

function rngOf(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return (s >>> 0) / 0x100000000;
  };
}

function shuffle<T>(arr: T[], rng: () => number): void {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const t = arr[i]!;
    arr[i] = arr[j]!;
    arr[j] = t;
  }
}

export function buildProtoDialect(seed: number, ordinal: number, encode: number[]): Dialect {
  const rng = rngOf((seed ^ Math.imul(ordinal + 1, 0x9e3779b9) ^ 0x0a11ce) >>> 0);
  const locals = Array.from({ length: 256 }, (_, i) => i);
  shuffle(locals, rng);
  const localOfCanon = new Array<number>(256).fill(-1);
  const canonOfLocal = new Array<number>(256).fill(-1);
  for (let sem = 0; sem < encode.length; sem++) {
    const canon = encode[sem]! & 0xff;
    const local = locals[sem]!;
    localOfCanon[canon] = local;
    canonOfLocal[local] = canon;
  }
  const argPerm: number[][] = [];
  for (let sem = 0; sem < encode.length; sem++) {
    if (sem === 0) argPerm.push([1, 2, 3]);
    else argPerm.push(ALL_PERMS[Math.floor(rng() * ALL_PERMS.length)]!);
  }
  const salt: [number, number, number] = [
    1 + Math.floor(rng() * 97),
    1 + Math.floor(rng() * 97),
    1 + Math.floor(rng() * 97),
  ];
  const slots = [1, 2, 3, 4];
  shuffle(slots, rng);
  const formats: OperandFormat[] = ["RR", "RK", "RI", "WIDE"];
  const dispatches: DispatchTopo[] = ["binary-tree", "dual-bank", "xor-masked", "table"];
  const bands: [number, number][] = [
    [2, 2],
    [2, 4],
    [3, 7],
  ];
  return {
    localOfCanon,
    canonOfLocal,
    argPerm,
    salt,
    state: { reg: slots[0]!, k: slots[1]!, uv: slots[2]!, top: slots[3]! },
    operandFormat: formats[Math.floor(rng() * formats.length)]!,
    dispatch: dispatches[Math.floor(rng() * dispatches.length)]!,
    addFamily: (Math.floor(rng() * 4) & 3) as 0 | 1 | 2 | 3,
    fusionBand: bands[Math.floor(rng() * bands.length)]!,
    ordinal,
  };
}

export function remapSoaOpcodes(soa: { O: number[] }, d: Dialect): void {
  for (let i = 0; i < soa.O.length; i++) {
    const canon = soa.O[i]! & 0xff;
    const local = d.localOfCanon[canon]!;
    if (local >= 0) soa.O[i] = local;
  }
}

export function applyOperandSalt(
  soa: { A: number[]; B: number[]; C: number[] },
  salt: [number, number, number]
): void {
  for (let i = 0; i < soa.A.length; i++) {
    soa.A[i] = (soa.A[i]! + salt[0]) | 0;
    soa.B[i] = (soa.B[i]! + salt[1]) | 0;
    soa.C[i] = (soa.C[i]! + salt[2]) | 0;
  }
}

export function decodeLocal(d: Dialect, canonDecode: (wire: number) => number): (wire: number) => number {
  return (wire: number) => {
    const local = wire & 0xff;
    const canon = d.canonOfLocal[local];
    if (canon == null || canon < 0) return canonDecode(local);
    return canonDecode(canon);
  };
}

export function emitDialectLit(d: Dialect): string {
  // Dense 0..255. An unmapped local stores itself, matching
  // `if _cw~=nil then op=_cw` (identity, not a nil hole).
  const parts: string[] = [];
  for (let local = 0; local < 256; local++) {
    const canon = d.canonOfLocal[local]!;
    parts.push(String(canon >= 0 ? canon : local));
  }
  return `{${parts.join(",")}}`;
}

export function emitArgPermLit(perm: number[][]): string {
  const flat: number[] = [];
  for (const p of perm) flat.push(p[0] ?? 1, p[1] ?? 2, p[2] ?? 3);
  return `{${flat.join(",")}}`;
}

export function emitSaltLit(salt: [number, number, number]): string {
  return `{${salt[0]},${salt[1]},${salt[2]}}`;
}
