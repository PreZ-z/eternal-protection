/**
 * Context-window saturation — instruction splitting across distance
 *
 * Split-handler fragments already exist (Weave reconstitutes them).
 * This module inserts computed-distance decoy fragments BETWEEN real
 * parts so a paste of "the ADD handler" does not contain both halves
 * in one context window. Distance is a function of seed, not random
 * junk count.
 */

export type DistSplitRng = () => number;

export type DistSplitPlan = {
  /** decoy fragments to emit before/between real ones */
  decoys: { id: number; src: string }[];
  /** permute real fragment ids by this offset in the split table */
  idBias: number;
};

export function planDistanceSplit(
  realCount: number,
  rng: DistSplitRng,
  seed: number
): DistSplitPlan {
  const span = 2 + (seed >>> 0) % 3; // 2..4 decoys between clusters
  const decoys: { id: number; src: string }[] = [];
  let id = 1000 + (seed & 0xff);
  for (let i = 0; i < span; i++) {
    id += 1;
    const n = 12 + Math.floor(rng() * 20);
    const pad = Array.from({ length: n }, () => Math.floor(rng() * 10)).join(",");
    decoys.push({
      id,
      src: `return function(...) local _=${`{${pad}}`};return select(13,...) end`,
    });
  }
  void realCount;
  return { decoys, idBias: span };
}

/** Interleave real fragments with decoys: decoy cluster, real, decoy cluster. */
export function interleaveFragments<T extends { id: number; src: string }>(
  real: T[],
  plan: DistSplitPlan
): { id: number; src: string }[] {
  const out: { id: number; src: string }[] = [];
  const mid = Math.ceil(plan.decoys.length / 2);
  for (let i = 0; i < mid; i++) out.push(plan.decoys[i]!);
  for (const r of real) out.push(r);
  for (let i = mid; i < plan.decoys.length; i++) out.push(plan.decoys[i]!);
  return out;
}
