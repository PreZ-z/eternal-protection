/**
 * Polymorphic inner-AT (Phase 52 + 53)
 *
 * Fourteen identity probes, nine of which fire per build (shuffled).
 * Each probe has three algebraic emit forms — same residue, different AST —
 * and sixteen wrap styles, so a signature matcher cannot pin "the AT block".
 *
 * Mix is a non-commutative ARX lattice (rotl(acc+site+k,r) xor site), not
 * XOR. Skip-one cannot be patched by XORing a captured term; order matters.
 *
 * Residue folds into the inner-AT accumulator so skip/patch garbles
 * Weave/Tide/mac. ZERO outer islands. Envelope-only.
 */

import { emitMiniCff, rngFromSeed } from "./cff-state-machine.js";

export type PolyAtRng = () => number;

export type AtWrapStyle = number;
export const AT_WRAP_COUNT = 16;

export const POLY_FAMILY_COUNT = 14;
export const POLY_PICK = 9;

export type PolyAtPlan = {
  mix: number[];
  form: number[];
  order: number[];
  wrap: AtWrapStyle;
  latK: number;
  latRot: number;
  residue: number;
};

function u32(n: number): number {
  return n >>> 0;
}

function rotl(x: number, n: number): number {
  n &= 31;
  if (n === 0) return u32(x);
  return u32((x << n) | (x >>> (32 - n)));
}

/** Non-commutative fold — TS must match Lua bit32.lrotate / band. */
export function latticeMix(acc: number, site: number, k: number, rot: number): number {
  const r = (rot & 31) || 1;
  const s = u32(acc + site + k);
  return u32(rotl(s, r) ^ site);
}

export function foldPolyLattice(acc: number, plan: PolyAtPlan): number {
  let x = u32(acc);
  for (const idx of plan.order) {
    x = latticeMix(x, polyContrib(plan, idx), plan.latK, plan.latRot);
  }
  return x === 0 ? 1 : x;
}

/** Semantic-preserving wrap — mutates outer locals the same way. 16 styles. */
export function wrapAtSite(src: string, style: AtWrapStyle, salt = 0): string {
  const body = src.replace(/;+$/, "");
  const s = ((style % AT_WRAP_COUNT) + AT_WRAP_COUNT) % AT_WRAP_COUNT;
  if (s === 1) return `(function() ${body} end)();`;
  if (s === 2) return `do ${body} end`;
  if (s === 3) return `do local _wf=function() ${body} end;_wf();_wf=nil;end`;
  if (s === 4) return `repeat ${body} until true`;
  if (s === 5) return `for _atw=1,1 do ${body} end`;
  if (s === 6) return emitMiniCff(rngFromSeed((style * 0x10001 + (salt >>> 0)) >>> 0), body);
  if (s === 7) return `do local _=0; ${body}; _=_+1; end`;
  if (s === 8) return `if (1+0)==1 then ${body} end`;
  if (s === 9) return `do local function _w() ${body} end;if _w then _w() end end`;
  if (s === 10) return `do local _q=1;repeat ${body};_q=_q+1 until _q>1 end`;
  if (s === 11) return `do do ${body} end end`;
  if (s === 12) return `if not not (1==1) then ${body} end`;
  if (s === 13) return `do local _z=0;while _z<1 do ${body};_z=_z+1 end end`;
  if (s === 14) return `do local _a,_b=1,1;if _a==_b then ${body} end end`;
  if (s === 15)
    return emitMiniCff(rngFromSeed((style * 0x9001 + (salt >>> 0) + 17) >>> 0), body);
  return body + ";";
}

/** Bit32-free split of a decimal so a dump never sees the raw constant. */
export function emitSplitDec(n: number, form: number): string {
  const v = n | 0;
  const k = ((form % 5) + 5) % 5;
  if (k === 0) {
    const a = 4099 + form * 13;
    return `(${a}+${v - a})`;
  }
  if (k === 1) {
    const a = 7777 + (form % 50);
    return `(${v + a}-${a})`;
  }
  if (k === 2) {
    const m = 7 + (form % 7);
    const q = Math.trunc(v / m);
    const r = v - q * m;
    return `(${q}*${m}+${r})`;
  }
  if (k === 3) {
    const hi = Math.trunc(v / 65536);
    const lo = v - hi * 65536;
    return `(${hi}*65536+${lo})`;
  }
  const a = 10007;
  const b = 10009;
  return `(${a}+${b}+${v - a - b})`;
}

function latticeAssign(outName: string, contribExpr: string, k: number, rot: number): string {
  const r = (rot & 31) || 1;
  return (
    `do local _pc=(${contribExpr});` +
    `${outName}=bit32.bxor(bit32.lrotate(bit32.band(${outName}+_pc+${k >>> 0},0xFFFFFFFF),${r}),_pc);end`
  );
}

/**
 * Good-path contribution for family `idx`. Must match emit on a correct env.
 * Hooked / weird types take the 0x51ED poison path in Lua and diverge.
 */
export function polyContrib(plan: PolyAtPlan, idx: number): number {
  const m = plan.mix[idx] ?? 1;
  switch (idx) {
    case 0:
      return u32(2 ^ m); // #"Ab"
    case 1:
      return u32(3 ^ m); // select('#', 1,2,3)
    case 2:
      return u32(0x33 ^ m); // rawequal self + not rawequal other
    case 3:
      return u32(m); // abs/floor identity leftover
    case 4:
      return u32(1 ^ (m & 0xff)); // #{m} == 1
    case 5:
      return u32(m); // type(type)/type(pcall) functions
    case 6:
      return u32(m); // newproxy absent OR function
    case 7:
      return u32(2 ^ m); // #{1,2}
    case 8:
      return u32(4 ^ m); // tonumber("4")
    case 9:
      return u32(11 ^ m); // select(2, 0, 11, 0)
    case 10:
      return u32(6 ^ m); // math.min(9, 6)
    case 11:
      return u32(1 ^ m); // pcall(empty) ok
    case 12:
      return u32(66 ^ m); // string.byte("B")
    case 13:
      return u32(8 ^ m); // ({[1]=8})[1]
    default:
      return u32(m);
  }
}

export function createPolyAtPlan(rng: PolyAtRng): PolyAtPlan {
  const mix: number[] = [];
  const form: number[] = [];
  for (let i = 0; i < POLY_FAMILY_COUNT; i++) {
    mix.push((1 + Math.floor(rng() * 0xfffffffe)) >>> 0);
    form.push(Math.floor(rng() * 3) | 0);
  }
  const all = Array.from({ length: POLY_FAMILY_COUNT }, (_, i) => i);
  for (let i = all.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const t = all[i]!;
    all[i] = all[j]!;
    all[j] = t;
  }
  const order = all.slice(0, POLY_PICK);
  const wrap = (Math.floor(rng() * AT_WRAP_COUNT) >>> 0) as AtWrapStyle;
  const latK = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const latRot = 1 + Math.floor(rng() * 31);
  const plan: PolyAtPlan = {
    mix,
    form,
    order,
    wrap,
    latK,
    latRot,
    residue: 1,
  };
  plan.residue = foldPolyLattice(0, plan);
  return plan;
}

function siteWedge(p: PolyAtPlan, o: string, form: number): string {
  const m = p.mix[0]! >>> 0;
  const ident =
    form === 1
      ? `#("A".."b")`
      : form === 2
        ? `select("#","A","b")`
        : `(function(_s) _s=string.reverse(string.reverse(_s));return #_s end)("Ab")`;
  return (
    `do local _w=${m};local _n=${ident};` +
    `if type(_n)=="number" then _w=bit32.bxor(_w,_n) else _w=bit32.bxor(_w,0x51ED) end;` +
    latticeAssign(o, "_w", p.latK, p.latRot) +
    `end`
  );
}

function siteSel(p: PolyAtPlan, o: string, form: number): string {
  const m = p.mix[1]! >>> 0;
  const ident =
    form === 1
      ? `select("#",true,false,nil)`
      : form === 2
        ? `#{1,2,3}`
        : `select("#",1,2,3)`;
  return (
    `do local _s=${m};local _n=${ident};` +
    `if type(_n)=="number" then _s=bit32.bxor(_s,_n) else _s=bit32.bxor(_s,0x51ED) end;` +
    latticeAssign(o, "_s", p.latK, p.latRot) +
    `end`
  );
}

function siteEq(p: PolyAtPlan, o: string, form: number): string {
  const m = p.mix[2]! >>> 0;
  const pred =
    form === 1
      ? `if _x==_x then _k=_k+0x11 end;if _x~=_x+1 then _k=_k+0x22 end;`
      : form === 2
        ? `if not not rawequal(_x,_x) then _k=_k+0x11 end;if rawequal(_x,_x+1)==false then _k=_k+0x22 end;`
        : `if rawequal(_x,_x) then _k=_k+0x11 end;if not rawequal(_x,_x+1) then _k=_k+0x22 end;`;
  return (
    `do local _x=${m};local _k=0;${pred}` +
    latticeAssign(o, `bit32.bxor(_k,${m})`, p.latK, p.latRot) +
    `end`
  );
}

function siteAbs(p: PolyAtPlan, o: string, form: number): string {
  const m = p.mix[3]! >>> 0;
  const z =
    form === 1
      ? `(math.abs(-_n)-_n)`
      : form === 2
        ? `(math.floor(_n)-_n)`
        : `(math.abs(-_n)+math.floor(_n))-(_n+_n)`;
  return (
    `do local _n=${m};local _z=${z};local _a=${m};` +
    `if _z==0 then ` +
    latticeAssign(o, "_a", p.latK, p.latRot) +
    ` else ` +
    latticeAssign(o, `bit32.bxor(_a,0x51ED)`, p.latK, p.latRot) +
    ` end;end`
  );
}

function sitePack(p: PolyAtPlan, o: string, form: number): string {
  const m = p.mix[4]! & 0xff;
  const nExpr =
    form === 1
      ? `(function(_t) return #_t end)({${m}})`
      : form === 2
        ? `select("#",${m})`
        : `#({${m}})`;
  return (
    `do local _p=${m};local _n=${nExpr};` +
    `if type(_n)=="number" then _p=bit32.bxor(_p,_n) else _p=bit32.bxor(_p,0x51ED) end;` +
    latticeAssign(o, "_p", p.latK, p.latRot) +
    `end`
  );
}

function siteType(p: PolyAtPlan, o: string, form: number): string {
  const m = p.mix[5]! >>> 0;
  const pred =
    form === 1
      ? `type(type)=="function" and type(select)=="function"`
      : form === 2
        ? `type(pcall)=="function" and type(type)=="function"`
        : `type(type)=="function" and type(pcall)=="function"`;
  return (
    `do local _t=${m};` +
    `if ${pred} then ${latticeAssign(o, "_t", p.latK, p.latRot)} ` +
    `else ${latticeAssign(o, `bit32.bxor(_t,0xFF)`, p.latK, p.latRot)} end;end`
  );
}

function siteProxy(p: PolyAtPlan, o: string, form: number): string {
  const m = p.mix[6]! >>> 0;
  const probe =
    form === 1
      ? `local _ok,_np=pcall(function() return _G and newproxy end);`
      : form === 2
        ? `local _ok,_np=pcall(function() return (rawget(_G,"newproxy")) end);`
        : `local _ok,_np=pcall(function() return newproxy end);`;
  return (
    `do local _p=${m};${probe}` +
    `if _ok and _np~=nil and type(_np)~="function" then _p=bit32.bxor(_p,0x51EDC001) end;` +
    latticeAssign(o, "_p", p.latK, p.latRot) +
    `end`
  );
}

function siteHash2(p: PolyAtPlan, o: string, form: number): string {
  const m = p.mix[7]! >>> 0;
  const ident =
    form === 1 ? `#{true,false}` : form === 2 ? `select("#",1,2)` : `#{1,2}`;
  return (
    `do local _h=${m};local _n=${ident};` +
    `if type(_n)=="number" then _h=bit32.bxor(_h,_n) else _h=bit32.bxor(_h,0x51ED) end;` +
    latticeAssign(o, "_h", p.latK, p.latRot) +
    `end`
  );
}

function siteTonumber(p: PolyAtPlan, o: string, form: number): string {
  const m = p.mix[8]! >>> 0;
  const ident =
    form === 1
      ? `tonumber("4",10)`
      : form === 2
        ? `(4+0)`
        : `tonumber("4")`;
  return (
    `do local _t=${m};local _n=${ident};` +
    `if type(_n)=="number" then _t=bit32.bxor(_t,_n) else _t=bit32.bxor(_t,0x51ED) end;` +
    latticeAssign(o, "_t", p.latK, p.latRot) +
    `end`
  );
}

function siteSel2(p: PolyAtPlan, o: string, form: number): string {
  const m = p.mix[9]! >>> 0;
  const ident =
    form === 1
      ? `select(3,1,2,11)`
      : form === 2
        ? `(function(...) return select(2,...) end)(0,11,0)`
        : `select(2,0,11,0)`;
  return (
    `do local _s=${m};local _n=${ident};` +
    `if type(_n)=="number" then _s=bit32.bxor(_s,_n) else _s=bit32.bxor(_s,0x51ED) end;` +
    latticeAssign(o, "_s", p.latK, p.latRot) +
    `end`
  );
}

function siteMin(p: PolyAtPlan, o: string, form: number): string {
  const m = p.mix[10]! >>> 0;
  const ident =
    form === 1 ? `math.max(6,1)` : form === 2 ? `(9-3)` : `math.min(9,6)`;
  return (
    `do local _m=${m};local _n=${ident};` +
    `if type(_n)=="number" then _m=bit32.bxor(_m,_n) else _m=bit32.bxor(_m,0x51ED) end;` +
    latticeAssign(o, "_m", p.latK, p.latRot) +
    `end`
  );
}

function sitePcall(p: PolyAtPlan, o: string, form: number): string {
  const m = p.mix[11]! >>> 0;
  const call =
    form === 1
      ? `pcall(function() return 0 end)`
      : form === 2
        ? `pcall(function() end)`
        : `pcall(function() return nil end)`;
  return (
    `do local _c=${m};local _ok=${call};` +
    `if _ok then _c=bit32.bxor(_c,1) else _c=bit32.bxor(_c,0x51ED) end;` +
    latticeAssign(o, "_c", p.latK, p.latRot) +
    `end`
  );
}

function siteByte(p: PolyAtPlan, o: string, form: number): string {
  const m = p.mix[12]! >>> 0;
  const ident =
    form === 1
      ? `string.byte("AB")`
      : form === 2
        ? `(65+1)`
        : `string.byte("B")`;
  return (
    `do local _b=${m};local _n=${ident};` +
    `if type(_n)=="number" then _b=bit32.bxor(_b,_n) else _b=bit32.bxor(_b,0x51ED) end;` +
    latticeAssign(o, "_b", p.latK, p.latRot) +
    `end`
  );
}

function siteIdx(p: PolyAtPlan, o: string, form: number): string {
  const m = p.mix[13]! >>> 0;
  const ident =
    form === 1
      ? `(function(_t) return _t[1] end)({8})`
      : form === 2
        ? `({[1]=8,[2]=0})[1]`
        : `({[1]=8})[1]`;
  return (
    `do local _i=${m};local _n=${ident};` +
    `if type(_n)=="number" then _i=bit32.bxor(_i,_n) else _i=bit32.bxor(_i,0x51ED) end;` +
    latticeAssign(o, "_i", p.latK, p.latRot) +
    `end`
  );
}

const EMITTERS = [
  siteWedge,
  siteSel,
  siteEq,
  siteAbs,
  sitePack,
  siteType,
  siteProxy,
  siteHash2,
  siteTonumber,
  siteSel2,
  siteMin,
  sitePcall,
  siteByte,
  siteIdx,
];

export function emitPolyAtSites(plan: PolyAtPlan, outName: string): string[] {
  return plan.order.map((idx, i) => {
    const emit = EMITTERS[idx] ?? EMITTERS[0]!;
    const form = plan.form[idx] ?? 0;
    const src = emit(plan, outName, form);
    return wrapAtSite(src, ((plan.wrap + i) % AT_WRAP_COUNT) as AtWrapStyle, i + 1);
  });
}
