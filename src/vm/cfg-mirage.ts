/**
 * Anti-lifter CFG mirage (Phase 19) — data-only unreachable VIP regions.
 *
 * Emits fake SoA JMP graphs + plausible handler stubs that decode under
 * wrong keys into handler-looking bodies, but are NEVER entered on the live
 * VIP path (or only via trap predicates that poly-fail).
 *
 * Prefer data-only mirage tables referenced by traps over rewriting live
 * bytecode — does not touch real JMP/FOR offsets.
 *
 * ZERO fixed fail strings. ZERO stack VM. Live VIP unmarked.
 */

import { emitFailStmt } from "./fail-emit.js";

export type MirageRng = () => number;

export type CfgMirageCtx = {
  /** Optional VIP pc name if in scope */
  vip?: string;
  O: string;
  A: string;
  B: string;
  C: string;
};

function u8(rng: MirageRng): number {
  return 1 + Math.floor(rng() * 254);
}

function signedOff(rng: MirageRng): number {
  // Plausible small JMP offsets (never applied to live SoA)
  const mag = 1 + Math.floor(rng() * 12);
  return rng() < 0.5 ? mag : -mag;
}

/** Plausible fake JMP/handler body — poison + poly-fail if somehow invoked. */
function emitMirageHandlerBody(rng: MirageRng, ctx: CfgMirageCtx, tag: number): string {
  const xorP = u8(rng);
  const addP = 1 + Math.floor(rng() * 0xffff);
  const huge = (0x30000000 + Math.floor(rng() * 0xfffffff)) >>> 0;
  const parts: string[] = [];
  parts.push(
    `do local _i=1;while _i<=#${ctx.O} do ` +
      `${ctx.O}[_i]=bit32.band(bit32.bxor(${ctx.O}[_i],${xorP}),0xFF);` +
      `${ctx.B}[_i]=(${ctx.B}[_i] or 0)+${addP}+${tag};` +
      `_i=_i+1;end;end`
  );
  if (ctx.vip) parts.push(`${ctx.vip}=${huge}`);
  parts.push(emitFailStmt(rng, { at: true, vip: ctx.vip }));
  return parts.join(";");
}

/**
 * Emit ≥2 CFG mirage regions: fake SoA JMP columns + handler stubs + side table.
 * Live path never indexes the mirage table (length/negative guard only).
 */
export function emitCfgMirage(
  rng: MirageRng,
  ctx: CfgMirageCtx
): { lua: string; regionCount: number; tableName: string } {
  const suf = String.fromCharCode(97 + Math.floor(rng() * 26));
  const nRegions = 2;
  const regionLits: string[] = [];
  const handlerNames: string[] = [];
  const handlerDecls: string[] = [];

  for (let r = 0; r < nRegions; r++) {
    const len = 4 + Math.floor(rng() * 6); // 4..9 fake instrs
    const O: number[] = [];
    const A: number[] = [];
    const B: number[] = [];
    const C: number[] = [];
    for (let i = 0; i < len; i++) {
      // Mix of JMP-looking (wire-ish) and arithmetic-looking ops
      const kind = Math.floor(rng() * 4);
      if (kind === 0) {
        O.push(0x20 + (u8(rng) & 0x1f)); // fake JMP wire class
        A.push(0);
        B.push(signedOff(rng));
        C.push(0);
      } else if (kind === 1) {
        O.push(0x28 + (u8(rng) & 7)); // fake FOR*
        A.push(Math.floor(rng() * 4));
        B.push(signedOff(rng));
        C.push(0);
      } else {
        O.push(u8(rng));
        A.push(Math.floor(rng() * 8));
        B.push(Math.floor(rng() * 16));
        C.push(Math.floor(rng() * 16));
      }
    }
    // Wrong-key "decode" glaze — looks like decrypt of handler graph
    const wrongK = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
    const Od = O.map((o, i) => (o + ((wrongK + i * 17) & 0xff)) & 0xff);
    const Bd = B.map((b, i) => (b + ((wrongK >>> 8) & 0xff) + i) | 0);
    regionLits.push(
      `{O={${Od.join(",")}},A={${A.join(",")}},B={${Bd.join(",")}},C={${C.join(",")}},k=${wrongK}}`
    );

    const hName = `_mgH${r}${suf}`;
    handlerNames.push(hName);
    handlerDecls.push(
      `local function ${hName}() ${emitMirageHandlerBody(rng, ctx, r + 1)} end`
    );
  }

  const tbl = `_mg${suf}`;
  const hTbl = `_mgF${suf}`;
  const table =
    `local ${tbl}={${regionLits.join(",")}};` +
    `local ${hTbl}={${handlerNames.join(",")}}`;

  // Keep-alive + unreachable entry: never true on live path
  const keep =
    `do local _n=#${tbl};local _m=#${hTbl};` +
    `if _n<0 or _m<0 then ${handlerNames[0]!}() end;` +
    // Wrong-key decode bait: if someone forces entry with key==region.k they still fail
    `if false then local _r=${tbl}[1];local _k=_r.k;` +
    `for _i=1,#_r.O do _r.O[_i]=bit32.band(_r.O[_i]-bit32.band(_k+_i*17,0xFF)+256,0xFF);` +
    `_r.B[_i]=_r.B[_i]-bit32.band(bit32.rshift(_k,8),0xFF)-_i;end;` +
    `${handlerNames[0]!}() end end`;

  const lua = [...handlerDecls, table, keep].join("\n");
  return { lua, regionCount: nRegions, tableName: tbl };
}
