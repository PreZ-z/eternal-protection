/**
 * Move A — Non-linear VIP→SoA map (CHUNK #4)
 *
 * Permute SoA rows; VIP is physical index walking next[].
 * JMP/FOR* B rewritten at compile to absolute physical targets.
 * layoutId feeds sponge AAD (already wired).
 *
 * ZERO vanity mixer. Anti VPC-CFG (Pushan-class dense VIP).
 */

export type VipPermRng = () => number;

export interface VipPermLayout {
  /** logical 1-based → physical 1-based */
  perm: number[];
  /** physical 1-based → logical 1-based */
  inv: number[];
  /** physical → next physical (0 = halt) */
  next: number[];
  /** physical entry (logical 1) */
  entry: number;
  /** sponge AAD layout-id */
  layoutId: number;
  n: number;
}

function u32(x: number): number {
  return x >>> 0;
}

/** Fisher–Yates perm of 1..n (1-based arrays of length n+1, index 0 unused). */
export function buildVipPermLayout(
  n: number,
  rng: VipPermRng,
  layoutSalt: number
): VipPermLayout {
  const perm = new Array<number>(n + 1);
  const inv = new Array<number>(n + 1);
  const next = new Array<number>(n + 1).fill(0);
  for (let i = 1; i <= n; i++) perm[i] = i;
  for (let i = n; i >= 2; i--) {
    const j = 1 + Math.floor(rng() * i);
    const t = perm[i]!;
    perm[i] = perm[j]!;
    perm[j] = t;
  }
  for (let logical = 1; logical <= n; logical++) {
    inv[perm[logical]!] = logical;
  }
  for (let logical = 1; logical <= n; logical++) {
    const phys = perm[logical]!;
    if (logical < n) next[phys] = perm[logical + 1]!;
    else next[phys] = 0;
  }
  const layoutId = u32(
    layoutSalt ^
      Math.imul(perm[1] ?? 1, 0x9e3779b9) ^
      Math.imul(n, 0x85ebca6b) ^
      (perm[n] ?? 0)
  );
  return {
    perm,
    inv,
    next,
    entry: perm[1]!,
    layoutId: layoutId === 0 ? 1 : layoutId,
    n,
  };
}

/** Reorder SoA rows: destination physical slot p gets logical inv[p]. */
export function permuteSoaRows(
  soa: { O: number[]; A: number[]; B: number[]; C: number[] },
  layout: VipPermLayout
): void {
  const n = soa.O.length;
  const o = new Array<number>(n);
  const a = new Array<number>(n);
  const b = new Array<number>(n);
  const c = new Array<number>(n);
  for (let logical = 1; logical <= n; logical++) {
    const phys = layout.perm[logical]!;
    const src = logical - 1;
    const dst = phys - 1;
    o[dst] = soa.O[src]!;
    a[dst] = soa.A[src]!;
    b[dst] = soa.B[src]!;
    c[dst] = soa.C[src]!;
  }
  for (let i = 0; i < n; i++) {
    soa.O[i] = o[i]!;
    soa.A[i] = a[i]!;
    soa.B[i] = b[i]!;
    soa.C[i] = c[i]!;
  }
}

/**
 * While SoA is still in logical order, rewrite JMP/FOR* B from
 * (logical offset + cfKey) to (absolute physical target + cfKey).
 */
export function rewriteBranchOffsetsForVipPerm(
  soa: { O: number[]; A: number[]; B: number[]; C: number[] },
  wireToSem: (wire: number) => number,
  layout: VipPermLayout,
  cfKey: number,
  branchSems: Set<number>,
  /** Per-semantic argPerm (1-based column order for A,B,C). Semantic B lives at p[1]. */
  argPerm?: number[][]
): void {
  const n = soa.O.length;
  const cols = [soa.A, soa.B, soa.C];
  for (let i = 0; i < n; i++) {
    const sem = wireToSem(soa.O[i]! & 0xff);
    if (!branchSems.has(sem)) continue;
    const p = argPerm?.[sem] ?? [1, 2, 3];
    const bCol = (p[1]! - 1) as 0 | 1 | 2;
    const col = cols[bCol]!;
    const logical = i + 1;
    const bStored = col[i]! | 0;
    const offset = (bStored - cfKey) | 0;
    const targetLogical = logical + 1 + offset;
    let targetPhys = 0;
    if (targetLogical >= 1 && targetLogical <= n) {
      targetPhys = layout.perm[targetLogical]!;
    }
    col[i] = (targetPhys + cfKey) | 0;
  }
}

/** Emit Lua inv[] (physical 1-based → logical). Index 0 unused. */
export function emitVipInvLit(layout: VipPermLayout): string {
  const parts: string[] = [];
  for (let i = 1; i <= layout.n; i++) parts.push(String(layout.inv[i] ?? 0));
  return `{${parts.join(",")}}`;
}

/** Emit Lua next[] (physical 1-based → next physical, 0 = halt). */
export function emitVipNextLit(layout: VipPermLayout): string {
  const parts: string[] = [];
  for (let i = 1; i <= layout.n; i++) parts.push(String(layout.next[i]!));
  return `{${parts.join(",")}}`;
}

/**
 * Phase 75 — pad physical SoA with rows that next[] never walks.
 * Call AFTER rewriteBranchOffsetsForVipPerm + permuteSoaRows.
 * JMP targets stay on live physical slots; MAC/stream/Feistel cover the extra
 * rows so a dump cannot strip them without breaking the sponge tag.
 */
export function padVipJunkIslands(
  soa: { O: number[]; A: number[]; B: number[]; C: number[] },
  rng: VipPermRng,
  salt: number
): number {
  const live = soa.O.length;
  if (live <= 0) return 0;
  const count = 3 + ((salt >>> 0) % 6); // 3..8
  for (let i = 0; i < count; i++) {
    const src = Math.floor(rng() * live);
    soa.O.push((soa.O[src]! ^ ((i + 1) * 17)) & 0xff);
    soa.A.push(((soa.A[src]! | 0) + 1 + (i & 3)) | 0);
    soa.B.push(((soa.B[src]! | 0) ^ (0x21 + i)) | 0);
    soa.C.push((soa.C[src]! | 0) & 0xff);
  }
  return count;
}

/**
 * Rewrite handler/fragment bodies for physical VIP + next[] + absolute JMP.
 * Apply after emitHandlerBody / emitFragmentBody.
 */
export function applyVipPermAdvances(
  body: string,
  vip: string,
  nextName: string,
  oName: string,
  cfKeyName?: string
): string {
  let s = body;
  const n1 = `${nextName}[${vip}]`;
  const n2 = `${nextName}[${nextName}[${vip}]]`;

  // Exit past end
  s = s.split(`${vip}=#${oName}+1`).join(`${vip}=0`);

  // Absolute JMP/FOR (with optional cf): vip = vip+1+b-cf → vip = b-cf
  if (cfKeyName && cfKeyName.length > 0) {
    s = s.split(`${vip}=${vip}+1+b-${cfKeyName}`).join(`${vip}=b-${cfKeyName}`);
    s = s.split(`return vip+1+b-${cfKeyName}`).join(`return b-${cfKeyName}`);
  }
  // Numeric CF bake (load() fragments): vip+1+b-<int> → b-<int>
  {
    const esc = vip.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    s = s.replace(new RegExp(esc + "=" + esc + "\\+1\\+b-(-?\\d+)", "g"), vip + "=b-$1");
    s = s.replace(new RegExp("return " + esc + "\\+1\\+b-(-?\\d+)", "g"), "return b-$1");
  }
  s = s.split(`${vip}=${vip}+1+b`).join(`${vip}=b`);
  s = s.split(`return vip+1+b`).join(`return b`);

  // Skip / fall-through (order: +2 before +1)
  s = s.split(`${vip}=${vip}+2`).join(`${vip}=${n2}`);
  s = s.split(`${vip}=${vip}+1`).join(`${vip}=${n1}`);
  s = s.split(`return vip+2`).join(`return ${n2}`);
  s = s.split(`return vip+1`).join(`return ${n1}`);

  return s;
}
