/**
 * Geometry / physics inner-AT (ported from Eternal 5.x geom-at, 8-law subset)
 *
 * Residue lives in the inner-AT accumulator so skipping the site
 * garbles Weave/Tide/VIP-mac keys. Laws run over Z/65536Z —
 * TS and Lua must match exactly (negative-safe modulo).
 */

const W = 65536;

export type GeomAtRng = () => number;

export type GeomAtPlan = {
  a: number;
  b: number;
  n: number;
  x0: number;
  y0: number;
  z0: number;
  vx: number;
  vy: number;
  law: number;
  residue: number;
};

function m16(n: number): number {
  n %= W;
  if (n < 0) n += W;
  return n;
}

function step(
  law: number,
  a: number,
  b: number,
  st: { x: number; y: number; z: number; vx: number; vy: number }
): void {
  if (law === 0) {
    st.x = m16(st.x + a * st.y);
    st.y = m16(st.y + b * st.x);
  } else if (law === 1) {
    st.vx = m16(st.vx - a * st.x);
    st.x = m16(st.x + st.vx);
  } else if (law === 2) {
    const t = st.x;
    st.x = m16(-st.y);
    st.y = t;
  } else if (law === 3) {
    const nx = m16(st.x + a * st.y);
    const ny = m16(b * st.x + (a * b + 1) * st.y);
    st.x = nx;
    st.y = ny;
  } else if (law === 4) {
    st.z = m16(st.z + a);
    st.x = m16(st.x + b * st.y);
    st.y = m16(st.y + st.z);
  } else if (law === 5) {
    st.vx = m16(st.vx + a);
    st.vy = m16(st.vy - a);
    st.x = m16(st.x + st.vx);
    st.y = m16(st.y + st.vy);
  } else if (law === 6) {
    st.z = m16(st.z + st.x * st.y);
    st.x = m16(st.x + a);
    st.y = m16(st.y + b);
  } else {
    st.x = m16(st.x + a * st.z);
    st.y = m16(st.y + b * st.x);
    st.z = m16(st.z + st.y);
  }
}

export function createGeomAtPlan(rng: GeomAtRng): GeomAtPlan {
  const a = 1 + Math.floor(rng() * 13);
  const b = 1 + Math.floor(rng() * 13);
  const n = 2 + Math.floor(rng() * 4);
  const x0 = 1 + Math.floor(rng() * 200);
  const y0 = 1 + Math.floor(rng() * 200);
  const z0 = 1 + Math.floor(rng() * 200);
  const vx = 1 + Math.floor(rng() * 50);
  const vy = 1 + Math.floor(rng() * 50);
  const law = Math.floor(rng() * 8);
  const st = { x: x0, y: y0, z: z0, vx, vy };
  for (let i = 0; i < n; i++) step(law, a, b, st);
  const residue = (st.x ^ st.y ^ st.z ^ st.vx ^ st.vy ^ (n * 17)) & 0xffff;
  return { a, b, n, x0, y0, z0, vx, vy, law, residue: residue === 0 ? 1 : residue };
}

function luaMod(expr: string): string {
  return `((${expr})%${W}+${W})%${W}`;
}

function gident(plan: GeomAtPlan, salt: number, used: Set<string>): string {
  const a = "abcdefghjkmnpqrstuvwxyz";
  let x = (plan.a * 131 + plan.b * 17 + plan.law * 91 + salt) >>> 0;
  let s = "_";
  for (let i = 0; i < 3; i++) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    s += a[x % a.length]!;
  }
  let n = 0;
  while (used.has(s)) {
    n++;
    s = "_" + a[(x + n) % a.length]! + (n + salt).toString(16);
  }
  used.add(s);
  return s;
}

/** Lua site: xor residue into inner-AT accumulator `outName`. */
export function emitGeomAtSite(plan: GeomAtPlan, outName: string): string {
  const used = new Set<string>();
  const x = gident(plan, 1, used);
  const y = gident(plan, 2, used);
  const z = gident(plan, 3, used);
  const vx = gident(plan, 4, used);
  const vy = gident(plan, 5, used);
  const t = gident(plan, 6, used);
  const nx = gident(plan, 7, used);
  const gr = gident(plan, 8, used);
  const lp = gident(plan, 9, used);
  let loopBody: string;
  if (plan.law === 0) {
    loopBody = `${x}=${luaMod(`${x}+${plan.a}*${y}`)};${y}=${luaMod(`${y}+${plan.b}*${x}`)}`;
  } else if (plan.law === 1) {
    loopBody = `${vx}=${luaMod(`${vx}-${plan.a}*${x}`)};${x}=${luaMod(`${x}+${vx}`)}`;
  } else if (plan.law === 2) {
    loopBody = `local ${t}=${x};${x}=${luaMod(`-${y}`)};${y}=${t}`;
  } else if (plan.law === 3) {
    loopBody =
      `local ${nx}=${luaMod(`${x}+${plan.a}*${y}`)};${y}=${luaMod(`${plan.b}*${x}+(${plan.a * plan.b + 1})*${y}`)};${x}=${nx}`;
  } else if (plan.law === 4) {
    loopBody = `${z}=${luaMod(`${z}+${plan.a}`)};${x}=${luaMod(`${x}+${plan.b}*${y}`)};${y}=${luaMod(`${y}+${z}`)}`;
  } else if (plan.law === 5) {
    loopBody =
      `${vx}=${luaMod(`${vx}+${plan.a}`)};${vy}=${luaMod(`${vy}-${plan.a}`)};${x}=${luaMod(`${x}+${vx}`)};${y}=${luaMod(`${y}+${vy}`)}`;
  } else if (plan.law === 6) {
    loopBody = `${z}=${luaMod(`${z}+${x}*${y}`)};${x}=${luaMod(`${x}+${plan.a}`)};${y}=${luaMod(`${y}+${plan.b}`)}`;
  } else {
    loopBody = `${x}=${luaMod(`${x}+${plan.a}*${z}`)};${y}=${luaMod(`${y}+${plan.b}*${x}`)};${z}=${luaMod(`${z}+${y}`)}`;
  }
  return (
    `do local ${x},${y},${z},${vx},${vy}=${plan.x0},${plan.y0},${plan.z0},${plan.vx},${plan.vy};` +
    `for ${lp}=1,${plan.n} do ${loopBody};end;` +
    `local ${gr}=bit32.band(bit32.bxor(${x},${y},${z},${vx},${vy},${plan.n * 17}),0xFFFF);` +
    `if ${gr}==0 then ${gr}=1 end;` +
    `${outName}=bit32.bxor(${outName},${gr});end`
  );
}
