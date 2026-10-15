/**
 * Phase 62/63/75 — polymorphic control-flow flattening
 *
 * Real dispatcher, not the old 3-state `while true`. Live blocks run in
 * order; dead states are never entered; branch emit order is shuffled so
 * a dump does not read as sequential probes. Exit is `while st~=END`
 * (never `while true` — that is the freeze signature).
 *
 * Styles:
 *   0 if-elseif chain (bit32-free, outer Invoke-safe)
 *   1 function-table dispatch (inner / Hostile) — swallows `return`
 *   2 nested or-grouped if (bit32-free) — dump is not a linear checklist
 *   3 affine mapped states: dispatcher sees (st*odd+add), not raw ids
 *   4 dual-state product machine (st, aux) — anti-lifter CFG
 *   5 triple-state product (st, aux, grd) — anti-analyzer CFG
 *
 * State IDs, names, next-assignment (literal vs st+delta), nop islands
 * and dead bodies are per-build.
 */

import { CFF_DEAD_BASE, CFF_MINI_DEAD_BASE } from "./eternal-depth.js";

export type CffRng = () => number;

export type CffStyle = 0 | 1 | 2 | 3 | 4 | 5;

function ident(rng: CffRng, n = 3): string {
  const a = "abcdefghjkmnpqrstuvwxyz";
  let s = "_";
  for (let i = 0; i < n; i++) s += a[Math.floor(rng() * a.length)]!;
  return s;
}

function uniqStates(rng: CffRng, n: number, used: Set<number>): number[] {
  const out: number[] = [];
  let guard = 0;
  while (out.length < n && guard++ < 1200) {
    const s = 0x400 + Math.floor(rng() * 0xB800);
    if (used.has(s) || s === 0) continue;
    used.add(s);
    out.push(s);
  }
  while (out.length < n) {
    let s = 0x12000 + out.length * 17;
    while (used.has(s)) s += 13;
    used.add(s);
    out.push(s);
  }
  return out;
}

function shuffle<T>(rng: CffRng, arr: T[]): T[] {
  const a = arr.slice();
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const t = a[i]!;
    a[i] = a[j]!;
    a[j] = t;
  }
  return a;
}

function dummyBody(rng: CffRng): string {
  const q = ident(rng, 2);
  const n = 1 + Math.floor(rng() * 11);
  const k = Math.floor(rng() * 8);
  if (k === 0) return `local ${q}=${n}`;
  if (k === 1) return `do local ${q}=${n};${q}=${q}+0 end`;
  if (k === 2) return `if ${n}>0 then local ${q}=1 end`;
  if (k === 3) return `do local ${q}=${n};${q}=${q} end`;
  if (k === 4) return `do local ${q}=${n}*1;${q}=${q}-0 end`;
  if (k === 5) return `if (${n}+0)==${n} then local ${q}=0 end`;
  if (k === 6) return `do local ${q}=0;${q}=${q}+${n};${q}=${q}-${n} end`;
  return `repeat local ${q}=${n} until true`;
}

export function emitDecoyBlock(rng: CffRng): string {
  return dummyBody(rng);
}

function asBlock(body: string): string {
  const b = body.replace(/;+$/, "").trim();
  return `do ${b} end`;
}

type Br = { s: number; body: string; next: number; aux?: number; nextAux?: number };

function assignNext(rng: CffRng, st: string, from: number, next: number): string {
  const d = next - from;
  if (d === 0) return `${st}=${next}`;
  if (Math.abs(d) < 0x20000 && rng() < 0.55) {
    if (d > 0) return `${st}=${st}+${d}`;
    return `${st}=${st}-${-d}`;
  }
  if (rng() < 0.25) {
    const k = 1 + Math.floor(rng() * 90);
    return `${st}=${next + k}-${k}`;
  }
  return `${st}=${next}`;
}

function pickFreeStyle(rng: CffRng, bit32Free: boolean): CffStyle {
  if (bit32Free) {
    const opts: CffStyle[] = [0, 2, 3, 4, 5];
    return opts[Math.floor(rng() * opts.length)]!;
  }
  return Math.floor(rng() * 6) as CffStyle;
}

function affineMap(st: number, odd: number, add: number): number {
  return (Math.imul(st >>> 0, odd >>> 0) + (add >>> 0)) >>> 0;
}

/**
 * Flatten `blocks` (run in array order) through a per-build state machine.
 * Dead branches are emitted but unreachable from start. Optional nop
 * islands run between live blocks (no semantic effect).
 *
 * Each live body is wrapped in `do … end` so a `return` inside the body
 * is last in that inner block. CFF then appends `st=next` after the `do`.
 * Without the wrap, Luau reports: Expected 'end' (to close 'then'), got '_wwy'.
 */
export function emitCffMachine(
  rng: CffRng,
  blocks: string[],
  opts?: { bit32Free?: boolean; dead?: number; style?: CffStyle; nops?: number }
): string {
  const cleaned = blocks.map((b) => b.replace(/;+$/, "")).filter((b) => b.length > 0);
  if (cleaned.length === 0) return "";
  if (cleaned.length === 1 && (opts?.dead ?? 1) === 0 && (opts?.nops ?? 0) === 0) {
    return `do ${cleaned[0]!} end`;
  }

  const nopsN = opts?.nops ?? Math.floor(rng() * 3);
  const liveBodies: string[] = [];
  for (let i = 0; i < cleaned.length; i++) {
    if (nopsN > 0 && i > 0 && rng() < nopsN / (cleaned.length + 1)) {
      liveBodies.push(dummyBody(rng));
    }
    liveBodies.push(cleaned[i]!);
  }
  for (let i = 0; i < nopsN && liveBodies.length === cleaned.length; i++) {
    liveBodies.splice(1 + i, 0, dummyBody(rng));
  }

  const n = liveBodies.length;
  const deadN = opts?.dead ?? CFF_DEAD_BASE + Math.floor(rng() * 6);
  const used = new Set<number>();
  const live = uniqStates(rng, n, used);
  const dead = uniqStates(rng, deadN, used);
  const end = uniqStates(rng, 1, used)[0]!;
  const st = ident(rng, 3);
  const bit32Free = opts?.bit32Free === true;
  let style: CffStyle = opts?.style ?? pickFreeStyle(rng, bit32Free);
  if (style === 1 && bit32Free) style = pickFreeStyle(rng, true);

  const br: Br[] = [];
  for (let i = 0; i < n; i++) {
    br.push({
      s: live[i]!,
      body: liveBodies[i]!,
      next: i + 1 < n ? live[i + 1]! : end,
    });
  }
  for (let i = 0; i < dead.length; i++) {
    br.push({ s: dead[i]!, body: dummyBody(rng), next: end });
  }
  const shuffled = shuffle(rng, br);
  const start = live[0]!;

  if (style === 1) {
    const t = ident(rng, 3);
    let lua = `do local ${st}=${start};local ${t}={};`;
    for (const b of shuffled) {
      lua += `${t}[${b.s}]=function() ${asBlock(b.body)}; ${assignNext(rng, st, b.s, b.next)} end;`;
    }
    lua += `while ${st}~=${end} do local _f=${t}[${st}];if _f then _f() else ${st}=${end} end end end`;
    return lua;
  }

  if (style === 3) {
    let odd = 3 + 2 * Math.floor(rng() * 40);
    const add = 1 + Math.floor(rng() * 0x7fff);
    const mapped = new Map<number, number>();
    const seen = new Set<number>();
    let guard = 0;
    const allIds = [start, end, ...shuffled.map((b) => b.s)];
    const uniqueIds = [...new Set(allIds)];
    while (guard++ < 40) {
      seen.clear();
      mapped.clear();
      let clash = false;
      for (const id of uniqueIds) {
        const m = affineMap(id, odd, add);
        if (seen.has(m)) {
          clash = true;
          break;
        }
        seen.add(m);
        mapped.set(id, m);
      }
      if (!clash) break;
      odd += 2;
    }
    const od = ident(rng, 2);
    const ad = ident(rng, 2);
    const mv = ident(rng, 2);
    let lua =
      `do local ${st}=${start};local ${od}=${odd};local ${ad}=${add};` +
      `while ${st}~=${end} do local ${mv}=(${st}*${od}+${ad})%4294967296; `;
    for (let i = 0; i < shuffled.length; i++) {
      const b = shuffled[i]!;
      const kw = i === 0 ? "if" : "elseif";
      lua += `${kw} ${mv}==${mapped.get(b.s)!} then ${asBlock(b.body)}; ${assignNext(rng, st, b.s, b.next)} `;
    }
    lua += `else ${st}=${end} end end end`;
    return lua;
  }

  if (style === 4) {
    const ax = ident(rng, 2);
    const auxUsed = new Set<number>();
    const auxFor = new Map<number, number>();
    const pickAux = () => {
      let a = 1 + Math.floor(rng() * 0x7fff);
      while (auxUsed.has(a)) a++;
      auxUsed.add(a);
      return a;
    };
    for (const b of shuffled) {
      b.aux = pickAux();
      auxFor.set(b.s, b.aux);
    }
    const startA = auxFor.get(start) ?? pickAux();
    for (const b of shuffled) {
      b.nextAux = b.next === end ? 0 : auxFor.get(b.next) ?? pickAux();
    }
    let lua = `do local ${st}=${start};local ${ax}=${startA};while ${st}~=${end} do `;
    for (let i = 0; i < shuffled.length; i++) {
      const b = shuffled[i]!;
      const kw = i === 0 ? "if" : "elseif";
      lua +=
        `${kw} ${st}==${b.s} and ${ax}==${b.aux} then ${asBlock(b.body)}; ` +
        `${assignNext(rng, st, b.s, b.next)};${ax}=${b.nextAux ?? 0} `;
    }
    lua += `else ${st}=${end} end end end`;
    return lua;
  }

  if (style === 5) {
    const ax = ident(rng, 2);
    const gd = ident(rng, 2);
    const auxUsed = new Set<number>();
    const grdUsed = new Set<number>();
    const pick = (set: Set<number>) => {
      let a = 1 + Math.floor(rng() * 0x7fff);
      while (set.has(a)) a++;
      set.add(a);
      return a;
    };
    const auxFor = new Map<number, number>();
    const grdFor = new Map<number, number>();
    for (const b of shuffled) {
      b.aux = pick(auxUsed);
      auxFor.set(b.s, b.aux);
      grdFor.set(b.s, pick(grdUsed));
    }
    const startA = auxFor.get(start) ?? pick(auxUsed);
    const startG = grdFor.get(start) ?? pick(grdUsed);
    for (const b of shuffled) {
      b.nextAux = b.next === end ? 0 : auxFor.get(b.next) ?? pick(auxUsed);
    }
    let lua = `do local ${st}=${start};local ${ax}=${startA};local ${gd}=${startG};while ${st}~=${end} do `;
    for (let i = 0; i < shuffled.length; i++) {
      const b = shuffled[i]!;
      const kw = i === 0 ? "if" : "elseif";
      const g = grdFor.get(b.s) ?? 0;
      const ng = b.next === end ? 0 : grdFor.get(b.next) ?? 0;
      lua +=
        `${kw} ${st}==${b.s} and ${ax}==${b.aux} and ${gd}==${g} then ${asBlock(b.body)}; ` +
        `${assignNext(rng, st, b.s, b.next)};${ax}=${b.nextAux ?? 0};${gd}=${ng} `;
    }
    lua += `else ${st}=${end} end end end`;
    return lua;
  }

  if (style === 2) {
    const gsz = 3 + Math.floor(rng() * 2);
    const groups: Br[][] = [];
    for (let i = 0; i < shuffled.length; i += gsz) {
      groups.push(shuffled.slice(i, i + gsz));
    }
    let lua = `do local ${st}=${start};while ${st}~=${end} do `;
    for (let gi = 0; gi < groups.length; gi++) {
      const g = groups[gi]!;
      const kw = gi === 0 ? "if" : "elseif";
      const cond = g.map((b) => `${st}==${b.s}`).join(" or ");
      lua += `${kw} ${cond} then `;
      for (let j = 0; j < g.length; j++) {
        const b = g[j]!;
        lua += `${j === 0 ? "if" : "elseif"} ${st}==${b.s} then ${asBlock(b.body)}; ${assignNext(rng, st, b.s, b.next)} `;
      }
      lua += `end `;
    }
    lua += `else ${st}=${end} end end end`;
    return lua;
  }

  let lua = `do local ${st}=${start};while ${st}~=${end} do `;
  for (let i = 0; i < shuffled.length; i++) {
    const b = shuffled[i]!;
    const kw = i === 0 ? "if" : "elseif";
    lua += `${kw} ${st}==${b.s} then ${asBlock(b.body)}; ${assignNext(rng, st, b.s, b.next)} `;
  }
  lua += `else ${st}=${end} end end end`;
  return lua;
}

/** Tiny 1-block CFF used as an AT wrap style. Always bit32-free. */
export function emitMiniCff(rng: CffRng, body: string): string {
  const styles: CffStyle[] = [0, 2, 3, 4];
  const style = styles[Math.floor(rng() * styles.length)]!;
  const wrapped = `(function() ${body} end)()`;
  return emitCffMachine(rng, [wrapped], {
    bit32Free: true,
    dead: CFF_MINI_DEAD_BASE + Math.floor(rng() * 3),
    style,
    nops: Math.floor(rng() * 2),
  });
}

export function rngFromSeed(seed: number): CffRng {
  let x = seed >>> 0;
  if (x === 0) x = 0x51edc001;
  return () => {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    return x / 0x100000000;
  };
}
