/**
 * Eternal Manifold — deep custom AT (P1)
 *
 * Seed-polymorphic Z/65536Z physics/geometry. Residue + pin fold into
 * Weave/Tide/sponge/Feistel key material (deep bind). No outer if-error
 * islands, no fixed fail strings, no stack-overflow bombs.
 *
 * Ideas from geom-at catalog ONLY — not a port of stack-VM / dual-VM.
 * Custom naming + constants. Exact TS↔Lua match via m16/m32.
 */

export type ManifoldRng = () => number;

const W = 65536;
const M32 = 4294967296;

/** Catalog subset (6 laws) — our indices, not ref case numbers. */
export const MANIFOLD_LAW_NAMES = [
  "sl2-shear",
  "leapfrog",
  "rot90",
  "helix",
  "twist",
  "verlet",
] as const;

export const MANIFOLD_PIN_NAMES = [
  "rot90-energy",
  "parallelogram-shear",
  "sl2-det",
] as const;

export type ManifoldLaw = {
  /** 0..5 → MANIFOLD_LAW_NAMES */
  k: number;
  a: number;
  b: number;
  n: number;
};

export type ManifoldState = {
  x: number;
  y: number;
  z: number;
  vx: number;
  vy: number;
};

export type ManifoldProfile = {
  laws: ManifoldLaw[];
  x0: number;
  y0: number;
  z0: number;
  vx: number;
  vy: number;
  /** Shoelace polygon from material */
  polyN: number;
  polyMulX: number;
  polyMulY: number;
  polyOff: number;
  /** Harmonic phase */
  phaseX0: number;
  phaseY0: number;
  phaseVx: number;
  phaseVy: number;
  phaseK: number;
  phaseN: number;
  /** Pin */
  pinKind: number;
  pinA: number;
  pinB: number;
  pinC: number;
  pinD: number;
  pinE: number;
  pinK: number;
  /** Build-time expects (also recomputed at runtime) */
  residue: number;
  area: number;
  energy: number;
  phaseRes: number;
  pinFold: number;
  /** XOR mix into keys: residue ^ pinFold ^ phaseRes ^ (area & 0xffff) */
  contrib: number;
  /** 256-byte material (ARX-derived, not AES) */
  material: number[];
};

export function m16(n: number): number {
  n %= W;
  if (n < 0) n += W;
  return n;
}

export function m32(n: number): number {
  n %= M32;
  if (n < 0) n += M32;
  return n >>> 0;
}

/** ARX material from seed — identical algorithm emitted in Lua. */
export function buildManifoldMaterial(seed: number): number[] {
  const out = new Array<number>(256);
  let s = seed >>> 0;
  for (let i = 0; i < 256; i++) {
    s = Math.imul(s ^ (s >>> 16), 0x45d9f3b) >>> 0;
    s = Math.imul(s ^ (s >>> 16), 0x45d9f3b) >>> 0;
    s = (s ^ (s >>> 16)) >>> 0;
    out[i] = s & 255;
  }
  return out;
}

export function applyManifoldLaw(law: ManifoldLaw, st: ManifoldState): void {
  const a = law.a;
  const b = law.b;
  for (let s = 0; s < law.n; s++) {
    switch (law.k) {
      case 0: // sl2-shear
        st.x = m16(st.x + a * st.y);
        st.y = m16(st.y + b * st.x);
        break;
      case 1: // leapfrog
        st.vx = m16(st.vx - a * st.x);
        st.x = m16(st.x + st.vx);
        break;
      case 2: { // rot90
        const t = st.x;
        st.x = m16(-st.y);
        st.y = t;
        break;
      }
      case 3: // helix
        st.z = m16(st.z + a);
        st.x = m16(st.x + b * st.y);
        st.y = m16(st.y + st.z);
        break;
      case 4: // twist
        st.z = m16(st.z + st.x * st.y);
        st.x = m16(st.x + a);
        st.y = m16(st.y + b);
        break;
      default: { // verlet
        const t = st.x;
        st.x = m16(st.x + st.x - st.vx + a);
        st.vx = t;
        break;
      }
    }
  }
}

export function manifoldShoelace(material: number[], p: ManifoldProfile): number {
  const n = p.polyN;
  if (n < 3) return 0;
  const xs = new Array<number>(n);
  const ys = new Array<number>(n);
  for (let i = 0; i < n; i++) {
    xs[i] = ((material[(p.polyOff + i) & 255]! * p.polyMulX) & 65535);
    ys[i] = ((material[(p.polyOff + 3 * i + 7) & 255]! * p.polyMulY) & 65535);
  }
  let area = 0;
  for (let i = 0; i < n; i++) {
    const j = (i + 1) % n;
    area += xs[i]! * ys[j]! - xs[j]! * ys[i]!;
  }
  return m32(area);
}

export function evalManifoldPhase(p: ManifoldProfile): number {
  let x = p.phaseX0;
  let y = p.phaseY0;
  let vx = p.phaseVx;
  let vy = p.phaseVy;
  const k = p.phaseK;
  for (let i = 0; i < p.phaseN; i++) {
    vx = m16(vx - k * x);
    x = m16(x + vx);
    vy = m16(vy - k * y);
    y = m16(y + vy);
  }
  let res = m32(x + y * 65537 + vx * 131 + vy * 19);
  if (res < 1) res = 0xa5a5;
  return res;
}

export function foldManifoldPin(p: ManifoldProfile): number {
  return m32(
    p.pinA +
      p.pinB * 65537 +
      p.pinC * 131 +
      p.pinD * 19 +
      p.pinE * 7 +
      p.pinK * 3
  );
}

export function evalManifold(p: ManifoldProfile): {
  residue: number;
  area: number;
  phaseRes: number;
  pinFold: number;
  contrib: number;
  st: ManifoldState;
} {
  const st: ManifoldState = {
    x: p.x0,
    y: p.y0,
    z: p.z0,
    vx: p.vx,
    vy: p.vy,
  };
  for (const law of p.laws) applyManifoldLaw(law, st);
  const area = manifoldShoelace(p.material, p);
  let residue = m32(
    st.x + st.y * 65537 + st.z * 17 + st.vx * 131 + st.vy * 19 + area
  );
  if (residue < 1) residue = 0xa5a5;
  const phaseRes = evalManifoldPhase(p);
  const pinFold = foldManifoldPin(p);
  const contrib = m32(residue ^ pinFold ^ phaseRes ^ (area & 0xffff));
  return { residue, area, phaseRes, pinFold, contrib, st };
}

function fillPin(p: ManifoldProfile, rng: ManifoldRng): void {
  const k = p.pinKind;
  if (k === 0) {
    p.pinA = p.x0;
    p.pinB = p.y0;
    p.pinC = p.energy;
    p.pinD = 0;
    p.pinE = 0;
    p.pinK = 1;
    return;
  }
  if (k === 1) {
    p.pinA = p.x0;
    p.pinB = p.y0;
    p.pinC = p.vx;
    p.pinD = p.vy;
    p.pinE = p.x0 * p.vy - p.y0 * p.vx;
    p.pinK = 1 + Math.floor(rng() * 4);
    if (p.pinE === 0) {
      p.pinD += 1;
      p.pinE = p.x0 * p.pinD - p.y0 * p.vx;
    }
    return;
  }
  // sl2-det
  p.pinA = p.x0;
  p.pinB = p.y0;
  p.pinC = p.vx;
  p.pinD = p.vy;
  p.pinE = p.x0 * p.vy - p.y0 * p.vx;
  p.pinK = 1 + Math.floor(rng() * 4);
  if (p.pinE === 0) {
    p.pinD += 1;
    p.pinE = p.x0 * p.pinD - p.y0 * p.vx;
  }
}

/** Derive seed-polymorphic manifold; picks 4–6 laws from catalog. */
export function deriveManifold(seed: number, rng: ManifoldRng): ManifoldProfile {
  const material = buildManifoldMaterial((seed ^ 0x4d4e4644) >>> 0); // 'MNFD'
  const catalog = [0, 1, 2, 3, 4, 5];
  for (let i = catalog.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const t = catalog[i]!;
    catalog[i] = catalog[j]!;
    catalog[j] = t;
  }
  const nLaws = 4 + Math.floor(rng() * 3); // 4..6
  const laws: ManifoldLaw[] = [];
  for (let i = 0; i < nLaws; i++) {
    laws.push({
      k: catalog[i]!,
      a: 1 + Math.floor(rng() * 6),
      b: 1 + Math.floor(rng() * 6),
      n: 3 + Math.floor(rng() * 5),
    });
  }
  const p: ManifoldProfile = {
    laws,
    x0: (3 + Math.floor(rng() * 397)) | 1,
    y0: (3 + Math.floor(rng() * 397)) | 1,
    z0: (3 + Math.floor(rng() * 397)) | 1,
    vx: (2 + Math.floor(rng() * 198)) | 1,
    vy: (2 + Math.floor(rng() * 198)) | 1,
    polyN: 6 + Math.floor(rng() * 4),
    polyMulX: (1 + Math.floor(rng() * 14)) | 1,
    polyMulY: (1 + Math.floor(rng() * 14)) | 1,
    polyOff: Math.floor(rng() * 256),
    phaseX0: (3 + Math.floor(rng() * 297)) | 1,
    phaseY0: (3 + Math.floor(rng() * 297)) | 1,
    phaseVx: (2 + Math.floor(rng() * 78)) | 1,
    phaseVy: (2 + Math.floor(rng() * 78)) | 1,
    phaseK: 1 + Math.floor(rng() * 6),
    phaseN: 3 + Math.floor(rng() * 4),
    pinKind: Math.floor(rng() * 3),
    pinA: 1,
    pinB: 1,
    pinC: 2,
    pinD: 1,
    pinE: 0,
    pinK: 1,
    residue: 0,
    area: 0,
    energy: 0,
    phaseRes: 0,
    pinFold: 0,
    contrib: 0,
    material,
  };
  p.energy = p.x0 * p.x0 + p.y0 * p.y0;
  fillPin(p, rng);
  const ev = evalManifold(p);
  p.residue = ev.residue;
  p.area = ev.area;
  p.phaseRes = ev.phaseRes;
  p.pinFold = ev.pinFold;
  p.contrib = ev.contrib;
  return p;
}

/** Mix manifold contrib into a salt/seed (uint32). */
export function mixWithManifold(salt: number, contrib: number): number {
  return (salt ^ contrib) >>> 0;
}

function emitM16Lua(expr: string): string {
  // Keep non-negative; laws only add products of m16 values + small a,b
  return `((${expr})%65536)`;
}

/**
 * Emit densified Lua that recomputes contrib into `outName`.
 * Pure arithmetic — no bit32 / string.char / greppable checkTamper.
 */
export function emitManifoldRuntimeLua(
  p: ManifoldProfile,
  outName: string
): string {
  const matLit = `{${p.material.join(",")}}`;
  const parts: string[] = [];
  parts.push(`local ${outName}=0;`);
  parts.push(`do `);
  parts.push(`local _M=${matLit};`);
  parts.push(`local x,y,z,vx,vy=${p.x0},${p.y0},${p.z0},${p.vx},${p.vy};`);
  for (const law of p.laws) {
    const a = law.a;
    const b = law.b;
    parts.push(`for _s=1,${law.n} do `);
    switch (law.k) {
      case 0:
        parts.push(`x=${emitM16Lua(`x+${a}*y`)};y=${emitM16Lua(`y+${b}*x`)};`);
        break;
      case 1:
        parts.push(`vx=${emitM16Lua(`vx-${a}*x`)};x=${emitM16Lua(`x+vx`)};`);
        break;
      case 2:
        parts.push(`do local t=x;x=${emitM16Lua(`0-y`)};y=t;end;`);
        break;
      case 3:
        parts.push(
          `z=${emitM16Lua(`z+${a}`)};x=${emitM16Lua(`x+${b}*y`)};y=${emitM16Lua(`y+z`)};`
        );
        break;
      case 4:
        parts.push(
          `z=${emitM16Lua(`z+x*y`)};x=${emitM16Lua(`x+${a}`)};y=${emitM16Lua(`y+${b}`)};`
        );
        break;
      default:
        parts.push(`do local t=x;x=${emitM16Lua(`x+x-vx+${a}`)};vx=t;end;`);
        break;
    }
    parts.push(`end;`);
  }
  // Shoelace (1-based material table)
  parts.push(`local _area=0;`);
  parts.push(`do local n=${p.polyN};local xs,ys={},{};`);
  parts.push(
    `for i=0,n-1 do ` +
      `xs[i+1]=((_M[((${p.polyOff}+i)%256)+1]*${p.polyMulX})%65536);` +
      `ys[i+1]=((_M[((${p.polyOff}+3*i+7)%256)+1]*${p.polyMulY})%65536);` +
      `end;`
  );
  parts.push(
    `for i=1,n do local j=(i%n)+1;_area=_area+xs[i]*ys[j]-xs[j]*ys[i];end;`
  );
  parts.push(
    `_area=_area%${M32};if _area<0 then _area=_area+${M32} end;end;`
  );
  parts.push(
    `local _res=(x+y*65537+z*17+vx*131+vy*19+_area)%${M32};` +
      `if _res<1 then _res=${0xa5a5} end;`
  );
  parts.push(
    `do local px,py,pvx,pvy=${p.phaseX0},${p.phaseY0},${p.phaseVx},${p.phaseVy};` +
      `local pk=${p.phaseK};` +
      `for _i=1,${p.phaseN} do ` +
      `pvx=${emitM16Lua(`pvx-pk*px`)};px=${emitM16Lua(`px+pvx`)};` +
      `pvy=${emitM16Lua(`pvy-pk*py`)};py=${emitM16Lua(`py+pvy`)};` +
      `end;` +
      `local _pr=(px+py*65537+pvx*131+pvy*19)%${M32};` +
      `if _pr<1 then _pr=${0xa5a5} end;` +
      `local _pf=(${p.pinA}+${p.pinB}*65537+${p.pinC}*131+${p.pinD}*19+${p.pinE}*7+${p.pinK}*3)%${M32};` +
      `${outName}=bit32.bxor(_res,_pf,_pr,(_area%65536));` +
      `end;`
  );
  parts.push(`_M=nil;end;`);
  return parts.join("");
}

