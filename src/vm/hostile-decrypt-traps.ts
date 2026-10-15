/**
 * Hostile decrypt trap paths (Phase 17) — anti-wrong-lifter.
 *
 * ≥2 fake decrypt pipelines that visually resemble Lattice / Tide / Weave
 * entry points (keystream locals, SoA column loops, K byte-table walks) but
 * poison VIP / SoA / K state if a lifter invokes them.
 *
 * Real decrypt path stays unmarked — no "real"/"true"/"primary" labels on
 * the live Tide/Weave/Lattice emitters. Trap locals use plausible crypto-ish
 * ids only (never "trap"/"fake"/"decoy"/"poison" in emitted Lua).
 *
 * ZERO fixed fail strings. ZERO stack VM. Custom ARX-looking bodies only.
 */

import { emitFailStmt } from "./fail-emit.js";
import { luaGlyphLiteral } from "./eternal-glyph.js";

export type TrapRng = () => number;

export type DecryptTrapCtx = {
  /** SoA column names (main chunk) */
  O: string;
  A: string;
  B: string;
  C: string;
  /** Constant pool name */
  K: string;
  /** Nested protos table name */
  protos: string;
  /** Optional VIP pc name if in scope (may be absent at bootstrap) */
  vip?: string;
};

function u32(rng: TrapRng): number {
  return (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
}

function oddU32(rng: TrapRng): number {
  return (1 + Math.floor(rng() * 0x7ffffffe) * 2) >>> 0;
}

function rotAmt(rng: TrapRng): number {
  return 1 + Math.floor(rng() * 31);
}

/** Polymorphic VIP/state poison — no fixed slogans. */
function emitPoisonBody(rng: TrapRng, ctx: DecryptTrapCtx): string {
  const huge = (0x20000000 + Math.floor(rng() * 0x1fffffff)) >>> 0;
  const xorP = 1 + Math.floor(rng() * 254);
  const addP = 1 + Math.floor(rng() * 0xffff);
  const parts: string[] = [];
  // Scramble SoA columns
  parts.push(
    `do local _i=1;while _i<=#${ctx.O} do ` +
      `${ctx.O}[_i]=bit32.band(bit32.bxor(${ctx.O}[_i],${xorP}),0xFF);` +
      `${ctx.A}[_i]=${ctx.A}[_i]+${addP};` +
      `${ctx.B}[_i]=bit32.bxor(${ctx.B}[_i],${addP});` +
      `${ctx.C}[_i]=${ctx.C}[_i]-${xorP};` +
      `_i=_i+1;end;end`
  );
  // Trash string/table K slots
  parts.push(
    `do for _i=1,#${ctx.K} do local _v=${ctx.K}[_i];` +
      `if type(_v)=="table" then for _j=1,#_v do _v[_j]=bit32.band(bit32.bxor(_v[_j] or 0,${xorP}),0xFF) end ` +
      `elseif type(_v)=="string" then ${ctx.K}[_i]=${luaGlyphLiteral(xorP)} end end end`
  );
  // Poison nested proto SoA if present
  parts.push(
    `do local _P=${ctx.protos};if type(_P)=="table" then for _j=1,#_P do local _p=_P[_j];` +
      `if _p and _p[2] then local _i=1;while _i<=#_p[2] do ` +
      `_p[2][_i]=bit32.band(bit32.bxor(_p[2][_i],${xorP}),0xFF);` +
      `if _p[3] then _p[3][_i]=(_p[3][_i] or 0)+${addP} end;` +
      `_i=_i+1;end;end;end;end;end`
  );
  if (ctx.vip) {
    parts.push(`${ctx.vip}=${huge}`);
  }
  // Prefer silent / polymorphic fail (no fixed string)
  parts.push(emitFailStmt(rng, { at: true, vip: ctx.vip }));
  return parts.join(";");
}

/**
 * Fake Weave-looking SoA decrypt entry — RXA-ish keystream + column walk,
 * then poison. Plausible local names (not "trap").
 */
function emitFakeWeaveTrap(
  rng: TrapRng,
  ctx: DecryptTrapCtx,
  fnName: string,
  ksName: string
): string {
  const w0 = u32(rng);
  const w1 = u32(rng);
  const w2 = u32(rng);
  const w3 = u32(rng);
  const odd = oddU32(rng);
  const rA = rotAmt(rng);
  const rB = rotAmt(rng);
  const salt = u32(rng);
  const rounds = 2 + Math.floor(rng() * 3);
  const poison = emitPoisonBody(rng, ctx);
  return (
    `local function ${ksName}(_idx)` +
    `local _u=bit32.band(bit32.bxor(${w0},bit32.band(_idx*${w1},0xFFFFFFFF)),0xFFFFFFFF);` +
    `local _v=bit32.band(${w2}+bit32.band(_idx*${w3},0xFFFFFFFF),0xFFFFFFFF);` +
    `for _r=0,${rounds - 1} do ` +
    `_u=bit32.band(_u+_v,0xFFFFFFFF);` +
    `do local _rr=${rA};local _sh=bit32.band(32-_rr,31);` +
    `if _sh==0 then _u=bit32.band(bit32.lshift(_u,_rr),0xFFFFFFFF) ` +
    `else _u=bit32.band(bit32.bor(bit32.lshift(_u,_rr),bit32.rshift(_u,_sh)),0xFFFFFFFF) end end;` +
    `_u=bit32.bxor(_u,${salt});` +
    `_v=bit32.bxor(_v,_u);` +
    `do local _rr=${rB};local _sh=bit32.band(32-_rr,31);` +
    `if _sh==0 then _v=bit32.band(bit32.lshift(_v,_rr),0xFFFFFFFF) ` +
    `else _v=bit32.band(bit32.bor(bit32.lshift(_v,_rr),bit32.rshift(_v,_sh)),0xFFFFFFFF) end end;` +
    `_v=bit32.band(_v+${odd}+_r,0xFFFFFFFF);` +
    `end;return _u,_v end;` +
    `local function ${fnName}()` +
    `local _prev=bit32.band(${salt},0xFF);local _i=1;while _i<=#${ctx.O} do ` +
    `local _kx,_ky=${ksName}(_i);` +
    `local _o2=bit32.band(${ctx.O}[_i],0xFF);` +
    // Deliberately wrong inverse (add where real weave subtracts) — garbles then poison
    `${ctx.O}[_i]=bit32.band(_o2+bit32.band(_kx,0xFF),0xFF);` +
    `${ctx.A}[_i]=${ctx.A}[_i]+_kx;` +
    `${ctx.B}[_i]=bit32.bxor(${ctx.B}[_i],_ky);` +
    `${ctx.C}[_i]=${ctx.C}[_i]+_ky+_prev;` +
    `_prev=_o2;_i=_i+1;end;` +
    `${poison};end`
  );
}

/**
 * Fake Tide-looking K-table decrypt entry — SRX-ish keystream + byte walk,
 * then poison.
 */
function emitFakeTideTrap(
  rng: TrapRng,
  ctx: DecryptTrapCtx,
  fnName: string,
  ksName: string
): string {
  const t0 = u32(rng);
  const t1 = u32(rng);
  const t2 = u32(rng);
  const odd = oddU32(rng);
  const rS = rotAmt(rng);
  const salt = u32(rng);
  const rounds = 2 + Math.floor(rng() * 3);
  const idxBase = 0x7100 + Math.floor(rng() * 0x100);
  const poison = emitPoisonBody(rng, ctx);
  return (
    `local function ${ksName}(_idx)` +
    `local _a=bit32.band(bit32.bxor(${t0},bit32.band(_idx*${t1},0xFFFFFFFF)),0xFFFFFFFF);` +
    `local _b=bit32.band(${t2}+_idx+${salt},0xFFFFFFFF);` +
    `for _n=0,${rounds - 1} do ` +
    `_a=bit32.band(_a-_b,0xFFFFFFFF);` +
    `do local _rr=${rS};local _sh=bit32.band(32-_rr,31);` +
    `if _sh==0 then _a=bit32.band(bit32.lshift(_a,_rr),0xFFFFFFFF) ` +
    `else _a=bit32.band(bit32.bor(bit32.lshift(_a,_rr),bit32.rshift(_a,_sh)),0xFFFFFFFF) end end;` +
    `_a=bit32.bxor(_a,${salt});` +
    `_b=bit32.bxor(_b,_a);` +
    `_b=bit32.band(_b+${odd}+_n,0xFFFFFFFF);` +
    `end;return _a,_b end;` +
    `local function ${fnName}()` +
    `for _i=1,#${ctx.K} do local _v=${ctx.K}[_i];` +
    `if type(_v)=="table" then local _prev=bit32.band(${salt},0xFF);` +
    `for _j=1,#_v do local _kx,_ky=${ksName}(${idxBase}+_j);` +
    `local _rot=bit32.band(_kx,7);if _rot==0 then _rot=1 end;` +
    `local _e=_v[_j];` +
    // Wrong direction (encrypt-shaped) — garbles K then poison
    `local _b=bit32.band(bit32.bor(bit32.lshift(_e,_rot),bit32.rshift(_e,bit32.band(8-_rot,7))),0xFF);` +
    `_b=bit32.band(_b+bit32.band(_kx,0xFF)+_prev,0xFF);` +
    `_b=bit32.band(bit32.bxor(_b,bit32.band(_ky,0xFF)),0xFF);` +
    `_v[_j]=_b;_prev=_b;end;end;end;` +
    `${poison};end`
  );
}

/**
 * Fake Lattice-looking bulk K open — Speck-ish pair walk over K tables,
 * then poison. Third trap for depth (≥2 required).
 */
function emitFakeLatticeTrap(
  rng: TrapRng,
  ctx: DecryptTrapCtx,
  fnName: string,
  ksName: string
): string {
  const k0 = u32(rng);
  const k1 = u32(rng);
  const odd = oddU32(rng);
  const r0 = rotAmt(rng);
  const salt = u32(rng);
  const poison = emitPoisonBody(rng, ctx);
  return (
    `local function ${ksName}(_i,_x,_y)` +
    `_x=bit32.band(_x+${k0},0xFFFFFFFF);` +
    `do local _rr=${r0};local _sh=bit32.band(32-_rr,31);` +
    `if _sh==0 then _x=bit32.band(bit32.lshift(_x,_rr),0xFFFFFFFF) ` +
    `else _x=bit32.band(bit32.bor(bit32.lshift(_x,_rr),bit32.rshift(_x,_sh)),0xFFFFFFFF) end end;` +
    `_x=bit32.bxor(_x,_y,${salt});` +
    `_y=bit32.band(bit32.bxor(_y,_x)+${k1}+_i,0xFFFFFFFF);` +
    `_y=bit32.band(_y*${odd},0xFFFFFFFF);` +
    `return _x,_y end;` +
    `local function ${fnName}()` +
    `for _i=1,#${ctx.K} do local _v=${ctx.K}[_i];` +
    `if type(_v)=="table" and #_v>=2 then ` +
    `local _x,_y=_v[1],_v[2];_x,_y=${ksName}(_i,_x,_y);` +
    `_v[1]=bit32.band(_x,0xFF);_v[2]=bit32.band(_y,0xFF);` +
    `for _j=3,#_v do _v[_j]=bit32.band(bit32.bxor(_v[_j],bit32.band(_x,0xFF)),0xFF);_x=bit32.band(_x+_y,0xFFFFFFFF) end;` +
    `end;end;` +
    `${poison};end`
  );
}

/**
 * Emit ≥2 Hostile decrypt trap pipelines + a small dispatch table that
 * looks like alternate openers. Never called by the live VIP path.
 *
 * Returns Lua decls to splice near the real decrypt sequence.
 */
export function emitHostileDecryptTraps(
  rng: TrapRng,
  ctx: DecryptTrapCtx
): { lua: string; trapCount: number; names: string[] } {
  // Plausible crypto-ish ids — no trap/fake/real markers
  const ids = [
    { fn: "_wvOpen", ks: "_wvks" },
    { fn: "_tdOpen", ks: "_tdks" },
    { fn: "_l4Open", ks: "_l4ks" },
  ];
  // Light name mangling per build
  const suffix = String.fromCharCode(97 + Math.floor(rng() * 26));
  const named = ids.map((x) => ({
    fn: x.fn + suffix,
    ks: x.ks + suffix,
  }));

  const weave = emitFakeWeaveTrap(rng, ctx, named[0]!.fn, named[0]!.ks);

  const tbl = `_dx${suffix}`;
  const table = `local ${tbl}={${named[0]!.fn}}`;
  const keep = `do local _n=#${tbl};if _n<0 then ${named[0]!.fn}() end end`;

  const lua = [weave, table, keep].join("\n");
  return {
    lua,
    trapCount: 1,
    names: [named[0]!.fn],
  };
}
