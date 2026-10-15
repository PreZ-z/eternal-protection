/**
 * Product automaton (Hostile dispatch)
 *
 * Three 8-state FSMs. Real dispatch key is the Cartesian product
 * (s1,s2,s3) → 512 slots, not any one machine. An LLM that explains
 * "the 8-state table" misses the other two. Tables are functions of
 * (vip, A, B) of the *current decoded row* so compile and runtime match
 * without CFG simulation.
 */

export type ProductRng = () => number;

export type ProductProfile = {
  t1: number[];
  t2: number[];
  t3: number[];
  xorTab: number[];
  idxXor: number;
  nT1: string;
  nT2: string;
  nT3: string;
  nX: string;
  nFn: string;
  nDummy: string;
  nDummyFn: string;
};

function pid(rng: ProductRng): string {
  const a = "abcdefghjkmnpqrstuvwxyz";
  let s = "_";
  for (let i = 0; i < 3; i++) s += a[Math.floor(rng() * a.length)]!;
  return s;
}

function u8(n: number): number {
  return n & 0xff;
}

export function createProductProfile(rng: ProductRng): ProductProfile {
  const t1: number[] = [];
  const t2: number[] = [];
  const t3: number[] = [];
  for (let i = 0; i < 8; i++) {
    t1.push(Math.floor(rng() * 8));
    t2.push(Math.floor(rng() * 8));
    t3.push(Math.floor(rng() * 8));
  }
  const xorTab: number[] = [];
  for (let i = 0; i < 512; i++) xorTab.push(1 + Math.floor(rng() * 254));
  const names = new Set<string>();
  const uniq = (): string => {
    let n = pid(rng);
    while (names.has(n)) n = pid(rng);
    names.add(n);
    return n;
  };
  return {
    t1,
    t2,
    t3,
    xorTab,
    idxXor: Math.floor(rng() * 8),
    nT1: uniq(),
    nT2: uniq(),
    nT3: uniq(),
    nX: uniq(),
    nFn: uniq(),
    nDummy: uniq(),
    nDummyFn: uniq(),
  };
}

export function productXor(
  p: ProductProfile,
  vip: number,
  a: number,
  b: number
): number {
  const s1 = p.t1[((vip >>> 0) ^ p.idxXor) & 7]!;
  const s2 = p.t2[((a >>> 0) ^ p.idxXor) & 7]!;
  const s3 = p.t3[((b >>> 0) ^ p.idxXor) & 7]!;
  const slot = s1 + (s2 << 3) + (s3 << 6);
  return p.xorTab[slot]! & 0xff;
}

/** XOR the wire opcode column in-place (call AFTER data-cf, BEFORE execution-chain). */
export function applyProductXorToOpcode(
  soaO: number[],
  soaA: number[],
  soaB: number[],
  p: ProductProfile
): void {
  for (let i = 0; i < soaO.length; i++) {
    const vip = i + 1;
    const x = productXor(p, vip, soaA[i]! | 0, soaB[i]! | 0);
    soaO[i] = u8(soaO[i]! ^ x);
  }
}

export function emitProductXorLua(
  p: ProductProfile,
  vip: string,
  aExpr: string,
  bExpr: string
): { prelude: string; xorExpr: string } {
  const t1 = `{${p.t1.join(",")}}`;
  const t2 = `{${p.t2.join(",")}}`;
  const t3 = `{${p.t3.join(",")}}`;
  const xorTab = `{${p.xorTab.join(",")}}`;
  const dummy = `{${p.t1.map((v) => (v + 3) & 7).join(",")}}`;
  const ix = p.idxXor & 7;
  const prelude =
    `local ${p.nT1}=${t1};local ${p.nT2}=${t2};local ${p.nT3}=${t3};local ${p.nX}=${xorTab};local ${p.nDummy}=${dummy};` +
    `local function ${p.nFn}(_v,_a,_b) ` +
    `local _s1=${p.nT1}[bit32.band(bit32.bxor(_v,${ix}),7)+1];` +
    `local _s2=${p.nT2}[bit32.band(bit32.bxor(_a,${ix}),7)+1];` +
    `local _s3=${p.nT3}[bit32.band(bit32.bxor(_b,${ix}),7)+1];` +
    `return ${p.nX}[_s1+bit32.lshift(_s2,3)+bit32.lshift(_s3,6)+1] end;` +
    `local function ${p.nDummyFn}(_z) return ${p.nDummy}[bit32.band(_z,7)+1] end;`;
  const xorExpr = `${p.nFn}(${vip},${aExpr},${bExpr})`;
  return { prelude, xorExpr };
}
