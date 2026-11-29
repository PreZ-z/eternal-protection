/**
 * Diversity distances between two builds.
 * 0 = identical, 1 = maximally different on that axis.
 * A high score means a map from build A transfers poorly to build B.
 * It is not a security proof.
 */

export interface ArchSnapshot {
  /** semantic → local wire */
  localBySem: number[];
  handlerSrc: string;
  dispatch: string;
  operandFormat: string;
  state: { reg: number; k: number; uv: number; top: number };
  argPerm: number[][];
}

function clamp01(n: number): number {
  if (n < 0) return 0;
  if (n > 1) return 1;
  return n;
}

export function isaDistance(a: number[], b: number[]): number {
  const n = Math.max(a.length, b.length);
  if (n === 0) return 0;
  let diff = 0;
  for (let i = 0; i < n; i++) if ((a[i] ?? -1) !== (b[i] ?? -2)) diff++;
  return diff / n;
}

export function handlerAstDistance(a: string, b: string): number {
  const tok = (s: string) => s.split(/[^A-Za-z0-9_]+/).filter((t) => t.length > 1);
  const ta = tok(a);
  const tb = tok(b);
  if (ta.length === 0 && tb.length === 0) return 0;
  const ca = new Map<string, number>();
  const cb = new Map<string, number>();
  for (const t of ta) ca.set(t, (ca.get(t) ?? 0) + 1);
  for (const t of tb) cb.set(t, (cb.get(t) ?? 0) + 1);
  let inter = 0;
  let uni = 0;
  const keys = new Set([...ca.keys(), ...cb.keys()]);
  for (const k of keys) {
    const x = ca.get(k) ?? 0;
    const y = cb.get(k) ?? 0;
    inter += Math.min(x, y);
    uni += Math.max(x, y);
  }
  if (uni === 0) return 0;
  return 1 - inter / uni;
}

export function dispatchDistance(a: string, b: string): number {
  return a === b ? 0 : 1;
}

export function operandFormatDistance(a: string, b: string): number {
  return a === b ? 0 : 1;
}

export function stateLayoutDistance(
  a: ArchSnapshot["state"],
  b: ArchSnapshot["state"]
): number {
  const keys = ["reg", "k", "uv", "top"] as const;
  let d = 0;
  for (const k of keys) if (a[k] !== b[k]) d++;
  return d / keys.length;
}

export function argPermDistance(a: number[][], b: number[][]): number {
  const n = Math.max(a.length, b.length);
  if (n === 0) return 0;
  let d = 0;
  for (let i = 0; i < n; i++) {
    const x = a[i] ?? [];
    const y = b[i] ?? [];
    if (x[0] !== y[0] || x[1] !== y[1] || x[2] !== y[2]) d++;
  }
  return d / n;
}

export function diversityScore(a: ArchSnapshot, b: ArchSnapshot): {
  isa: number;
  handlerAst: number;
  dispatch: number;
  cfgLayout: number;
  operandFormat: number;
  stateLayout: number;
  mean: number;
} {
  const isa = isaDistance(a.localBySem, b.localBySem);
  const handlerAst = handlerAstDistance(a.handlerSrc, b.handlerSrc);
  const dispatch = dispatchDistance(a.dispatch, b.dispatch);
  const cfgLayout = argPermDistance(a.argPerm, b.argPerm);
  const operandFormat = operandFormatDistance(a.operandFormat, b.operandFormat);
  const stateLayout = stateLayoutDistance(a.state, b.state);
  const mean = (isa + handlerAst + dispatch + cfgLayout + operandFormat + stateLayout) / 6;
  return {
    isa: clamp01(isa),
    handlerAst: clamp01(handlerAst),
    dispatch,
    cfgLayout: clamp01(cfgLayout),
    operandFormat,
    stateLayout: clamp01(stateLayout),
    mean: clamp01(mean),
  };
}
