import {
  emitHardMbaAdd,
  emitHardMbaSub,
  pickMbaFamily,
  randomMbaK,
  createMbaLut,
  type MbaFamily,
  type MbaLut,
} from "./hard-mba.js";
import {
  emitDriftAddLua,
  type DriftProfile,
} from "./semantic-drift.js";
import { RK_OFFSET } from "./bytecode.js";

/**
 * Unique-VM engine (build-unique ISA surface)
 *
 * Research basis:
 *  - VMProtect: unique handlers per binary, duplicate handler bodies at different sites
 *  - xollvm handlerVariants: N structural variants per opcode, pick per-build
 *  - VMorph: metamorphic ISA + emulator mutation per build
 *
 * This module makes every max build produce a structurally different handler set:
 *  1. N semantic variants per opcode (MBA / temp / identity wrap)
 *  2. Decoy handlers for unused opcode ids (realistic dead bodies)
 *  3. Dual-bank dispatch tables (H0/H1) keyed by build salt
 *  4. Metamorphic noise + unique local names per handler emission
 *  5. Hostile: nonlinear 8-var MBA + semantic-drift ADD (same opcode, 4 shapes)
 */

export type UVRng = () => number;

export interface UniqueVmProfile {
  salt: number;
  banks: 2;
  decoyCount: number;
  variantSeed: number;
  mbaFamily?: MbaFamily;
  mbaK?: [number, number, number, number];
  mbaLut?: MbaLut;
  drift?: DriftProfile;
}

export function createUniqueVmProfile(rng: UVRng): UniqueVmProfile {
  return {
    salt: 1 + Math.floor(rng() * 0x7fffff),
    banks: 2,
    decoyCount: 2 + Math.floor(rng() * 3),
    variantSeed: Math.floor(rng() * 0xffffffff) >>> 0,
    mbaFamily: pickMbaFamily(Math.floor(rng() * 0xffffffff)),
    mbaK: randomMbaK(rng),
    mbaLut: createMbaLut(rng),
  };
}

/** Stable pick of variant index from op + build seed */
export function variantIndex(op: number, profile: UniqueVmProfile, mod: number): number {
  let x = (op * (profile.salt | 1)) ^ profile.variantSeed;
  x = Math.imul(x ^ (x >>> 16), profile.variantSeed | 1) >>> 0;
  return x % mod;
}

/** MBA-equivalent ADD forms (value-preserving) */
export function mbaAdd(dst: string, a: string, b: string, vi: number): string {
  const forms = [
    `${dst}=(${a} or 0)+(${b} or 0)`,
    `do local _u=${a} or 0;local _v=${b} or 0;${dst}=_u+_v end`,
    `${dst}=((${a} or 0)+(${b} or 0))`,
    `do local _s=${a} or 0;${dst}=_s+(${b} or 0) end`,
    `${dst}=((${a} or 0)+(${b} or 0))`,
    `do local _x=(${a} or 0);local _y=(${b} or 0);${dst}=_x+_y+_x-_x end`,
    `${dst}=((${a} or 0)*1)+((${b} or 0)*1)`,
    `do local _t=0;_t=(${a} or 0);${dst}=_t+(${b} or 0) end`,
    `${dst}=((${a} or 0)+(${b} or 0)+0)`,
    `do local _p=(${a} or 0)+0;${dst}=_p+(${b} or 0) end`,
    `${dst}=(0+(${a} or 0))+(${b} or 0)`,
    `do local _m=(${a} or 0);local _n=(${b} or 0);${dst}=(_m+_n) end`,
    `${dst}=-(-(${a} or 0))+(${b} or 0)`,
    `${dst}=(${a} or 0)-0+(${b} or 0)`,
    `do local _a=(${a} or 0);${dst}=(_a)+(${b} or 0)+0 end`,
    `${dst}=(1*(${a} or 0))+(1*(${b} or 0))`,
    `do local _s=(${a} or 0)+(${b} or 0);${dst}=_s end`,
    `${dst}=((${a} or 0)+(${b} or 0))*1`,
  ];
  return forms[vi % forms.length]!;
}

export function mbaSub(dst: string, a: string, b: string, vi: number): string {
  const forms = [
    `${dst}=(${a} or 0)-(${b} or 0)`,
    `do local _u=${a} or 0;${dst}=_u-(${b} or 0) end`,
    `${dst}=(${a} or 0)+(-(${b} or 0))`,
    `do local _p=(${a} or 0);local _q=(${b} or 0);${dst}=_p+_q-_q-_q end`,
    `${dst}=((${a} or 0)-0)-(${b} or 0)`,
    `${dst}=(${a} or 0)+0-(${b} or 0)`,
    `do local _a=(${a} or 0);local _b=(${b} or 0);${dst}=_a-_b+0 end`,
    `${dst}=((${a} or 0)-(${b} or 0))*1`,
    `do local _d=(${a} or 0);${dst}=_d-(${b} or 0)-0 end`,
    `${dst}=-(${b} or 0)+(${a} or 0)`,
  ];
  return forms[vi % forms.length]!;
}

export function mbaMul(dst: string, a: string, b: string, vi: number): string {
  const forms = [
    `${dst}=${a}*${b}`,
    `do local _u=${a};${dst}=_u*${b} end`,
    `${dst}=(${a})*(${b})*1`,
    `${dst}=(${a}*${b})+0`,
    `do local _p=${a};local _q=${b};${dst}=_p*_q end`,
    `${dst}=1*(${a})*(${b})`,
    `do local _m=${a}*${b};${dst}=_m end`,
  ];
  return forms[vi % forms.length]!;
}

/** LOADK variants */
export function loadkVariant(R: string, K: string, vi: number): string {
  const forms = [
    `${R}[A+1]=${K}[B+1]`,
    `do local _k=${K}[B+1];${R}[A+1]=_k end`,
    `${R}[A+1]=(function(_x)return _x end)(${K}[B+1])`,
    `do local _t=${K};${R}[A+1]=_t[B+1] end`,
    `${R}[A+1]=(${K}[B+1])`,
    `do local _i=B+1;${R}[A+1]=${K}[_i] end`,
    `${R}[A+1]=${K}[B+1] or ${K}[B+1]`,
    `do local _v=${K}[B+1];${R}[A+1]=_v end`,
    `${R}[A+1]=(function() return ${K}[B+1] end)()`,
  ];
  return forms[vi % forms.length]!;
}

export function moveVariant(R: string, vi: number): string {
  const forms = [
    `${R}[A+1]=${R}[B+1]`,
    `do local _m=${R}[B+1];${R}[A+1]=_m end`,
    `${R}[A+1]=(${R}[B+1])`,
    `do local _r=${R};_r[A+1]=_r[B+1] end`,
    `do local _b=B+1;${R}[A+1]=${R}[_b] end`,
    `${R}[A+1]=(${R}[B+1] or ${R}[B+1])`,
    `do local _v=${R}[B+1];${R}[A+1]=_v end`,
    `do local _i=A+1;local _j=B+1;${R}[_i]=${R}[_j] end`,
    `${R}[A+1]=(function() return ${R}[B+1] end)()`,
  ];
  return forms[vi % forms.length]!;
}

/** Realistic decoy handler body (never executed if opcode unused) */
export function decoyHandlerBody(rng: UVRng, R: string, ip: string): string {
  const kind = Math.floor(rng() * 10);
  const t = "_" + Math.floor(rng() * 9999);
  if (kind === 0) return `local ${t}=${R}[1];${R}[1]=${t}`;
  if (kind === 1) return `do local ${t}=bit32.bxor(${ip},0) end`;
  if (kind === 2) return `do local ${t}=(A or 0)+(B or 0)+(C or 0);${t}=${t} end`;
  if (kind === 3) return `if false then ${ip}=${ip}+4 end`;
  if (kind === 4) return `do local ${t}=type(${R}) end`;
  if (kind === 5) return `do local ${t}=bit32.band(${ip}*3+7,0xFF) end`;
  if (kind === 6) return `do local ${t}=#${R}; if ${t}<0 then ${ip}=${ip} end end`;
  if (kind === 7) return `do local ${t}=bit32.bxor(A or 0,B or 0) end`;
  if (kind === 8) return `do local ${t}=1; for _=1,2 do ${t}=bit32.band(${t}+1,0xFF) end end`;
  return `do local ${t}=#${R} end`;
}

/**
 * Emit dual-bank handler tables + dispatch for max unique-VM.
 * H0 and H1 hold the same semantics at different keys; bank chosen by salt bit.
 */
export function emitDualBankDispatch(opts: {
  bodies: Map<number, string>;
  opVar: string;
  rng: UVRng;
  profile: UniqueVmProfile;
  bBand: string;
  R: string;
  ip: string;
}): string[] {
  const { bodies, opVar, rng, profile, R, ip } = opts;
  const lines: string[] = [];
  const h0 = "H" + Math.floor(rng() * 900 + 100);
  const h1 = "H" + Math.floor(rng() * 900 + 100);
  const fn = "F" + Math.floor(rng() * 900 + 100);
  const salt = profile.salt;

  lines.push(`local ${h0}, ${h1} = {}, {}`);

  const ops = Array.from(bodies.keys());
  for (let i = ops.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [ops[i], ops[j]] = [ops[j]!, ops[i]!];
  }

  for (const sOp of ops) {
    const body = bodies.get(sOp)!;
    const k1 = sOp ^ (salt & 0xff);
    const bodyB = `do ${body} end`;
    const bodyC = `do local _q=0;_q=_q; ${body} end`;
    lines.push(
      `${h0}[${sOp}]=function() local _s=bit32.band(${ip}+${salt},3);` +
      `if _s==0 then ${body} elseif _s==1 then ${bodyB} else ${bodyC} end end`
    );
    lines.push(`${h1}[${k1}]=${h0}[${sOp}]`);
  }

  const used = new Set(ops);
  const decoys = profile.decoyCount + 4;
  for (let d = 0; d < decoys; d++) {
    let id = Math.floor(rng() * 250);
    while (used.has(id)) id = Math.floor(rng() * 250);
    used.add(id);
    const decoy = decoyHandlerBody(rng, R, ip);
    lines.push(`${h0}[${id}]=function() ${decoy} end`);
    lines.push(`${h1}[${id ^ (salt & 0xff)}]=${h0}[${id}]`);
  }

  const epoch = "E" + Math.floor(rng() * 900 + 100);
  lines.push(`local ${epoch}=bit32.band(${salt}+bit32.rshift(${ip},6),0xFF)`);
  lines.push(`local ${fn}=${h0}[${opVar}];if ${fn} then ${fn}() end`);

  return lines;
}

/* ─── Phase 6: VIP SoA hot-op body variants (a,b,c locals already loaded) ─── */

export type VipHotNames = {
  R: string;
  K: string;
  env: string;
  vip: string;
  RK: string;
  top: string;
};

/** 2–3 MBA/algebraic equivalents for ADD (no bit32 on floats) + hard MBA / drift. */
export function vipAddVariants(n: VipHotNames, profile?: UniqueVmProfile): string[] {
  const { R, vip, RK } = n;
  const base = [
    `${R}[a+1]=(${RK}(b) or 0)+(${RK}(c) or 0);${vip}=${vip}+1`,
    `do local _u=(${RK}(b) or 0);local _v=(${RK}(c) or 0);${R}[a+1]=_u+_v;${vip}=${vip}+1 end`,
    `do local _u=(${RK}(b) or 0);${R}[a+1]=_u+(${RK}(c) or 0);${vip}=${vip}+1 end`,
  ];
  if (profile?.drift) {
    return [
      `${emitDriftAddLua(`${R}[a+1]`, `(${RK}(b) or 0)`, `(${RK}(c) or 0)`, profile.drift)};${vip}=${vip}+1`,
      ...base,
    ];
  }
  if (profile?.mbaFamily !== undefined && profile.mbaK) {
    return [
      `${emitHardMbaAdd(`${R}[a+1]`, `(${RK}(b) or 0)`, `(${RK}(c) or 0)`, profile.mbaFamily, profile.mbaK)};${vip}=${vip}+1`,
      ...base,
    ];
  }
  return base;
}

export function vipMoveVariants(n: VipHotNames): string[] {
  const { R, vip } = n;
  return [
    `${R}[a+1]=${R}[b+1];${vip}=${vip}+1`,
    `do local _m=${R}[b+1];${R}[a+1]=_m;${vip}=${vip}+1 end`,
    `do local _r=${R};_r[a+1]=_r[b+1];${vip}=${vip}+1 end`,
  ];
}

/**
 * Phase 28 anti-dump LOADK: copy via temp then aggressively nil the temp so
 * env-loggers / mid-handler dumps see less plaintext residue. K slots stay
 * intact for RK reuse — Pulse-sealed pool already re-encrypts string materialize.
 */
export function vipLoadkVariants(n: VipHotNames): string[] {
  const { R, RK, vip } = n;
  return [
    `${R}[a+1]=${RK}(b+${RK_OFFSET});${vip}=${vip}+1`,
    `do local _k=${RK}(b+${RK_OFFSET});${R}[a+1]=_k;_k=nil;${vip}=${vip}+1 end`,
    `do local _i=b+${RK_OFFSET};local _k=${RK}(_i);${R}[a+1]=_k;_k=nil;${vip}=${vip}+1 end`,
  ];
}

/**
 * Phase 29 anti-logger: GETGLOBAL variants scrub key temps after use so
 * env-loggers / tostring hooks see less plaintext residue mid-handler.
 */
export function vipGetglobalVariants(n: VipHotNames): string[] {
  const { R, RK, env, vip } = n;
  return [
    `${R}[a+1]=${env}[${RK}(b+${RK_OFFSET})];${vip}=${vip}+1`,
    `do local _k=${RK}(b+${RK_OFFSET});${R}[a+1]=${env}[_k];_k=nil;${vip}=${vip}+1 end`,
    `do local _e=${env};local _k=${RK}(b+${RK_OFFSET});${R}[a+1]=_e[_k];_k=nil;${vip}=${vip}+1 end`,
  ];
}

/** Structural wraps only — CALL semantics must stay identical. */
export function vipCallVariants(n: VipHotNames): string[] {
  const core =
    `do local _cfn=${n.R}[a+1];local _nargs=(b==0) and (math.max(0,(${n.top} or #${n.R})-a-1)) or (b-1);` +
    `local _cargs={};for _i=1,_nargs do _cargs[_i]=${n.R}[a+1+_i] end;` +
    `local _crets={_cfn(unpack(_cargs,1,_nargs))};` +
    `local _cnr=(c==0) and #_crets or (c-1);` +
    `for _i=1,_cnr do ${n.R}[a+_i]=_crets[_i] end;` +
    `if c==0 then ${n.top}=a+_cnr end;` +
    `${n.vip}=${n.vip}+1 end`;
  return [
    core,
    `do local _z=0;_z=_z; ${core} end`,
  ];
}

/** Phase 19: SUB MBA/algebraic (no bit32 on floats). */
export function vipSubVariants(n: VipHotNames, profile?: UniqueVmProfile): string[] {
  const { R, vip, RK } = n;
  const base = [
    `${R}[a+1]=(${RK}(b) or 0)-(${RK}(c) or 0);${vip}=${vip}+1`,
    `do local _u=(${RK}(b) or 0);${R}[a+1]=_u-(${RK}(c) or 0);${vip}=${vip}+1 end`,
    `do local _u=(${RK}(b) or 0);local _v=(${RK}(c) or 0);${R}[a+1]=_u+(-_v);${vip}=${vip}+1 end`,
  ];
  if (profile?.mbaFamily !== undefined && profile.mbaK) {
    return [
      `${emitHardMbaSub(`${R}[a+1]`, `(${RK}(b) or 0)`, `(${RK}(c) or 0)`, profile.mbaFamily, profile.mbaK)};${vip}=${vip}+1`,
      ...base,
    ];
  }
  return base;
}

export function vipMulVariants(n: VipHotNames): string[] {
  const { R, vip, RK } = n;
  return [
    `${R}[a+1]=(${RK}(b) or 0)*(${RK}(c) or 0);${vip}=${vip}+1`,
    `do local _u=(${RK}(b) or 0);${R}[a+1]=_u*(${RK}(c) or 0);${vip}=${vip}+1 end`,
    `do local _u=(${RK}(b) or 0);local _v=(${RK}(c) or 0);${R}[a+1]=(_u*_v)*1;${vip}=${vip}+1 end`,
  ];
}

/** Structural wraps only — GETTABLE semantics identical. */
export function vipGettableVariants(n: VipHotNames): string[] {
  const { R, vip, RK } = n;
  return [
    `${R}[a+1]=${R}[b+1][${RK}(c)];${vip}=${vip}+1`,
    `do local _t=${R}[b+1];${R}[a+1]=_t[${RK}(c)];_t=nil;${vip}=${vip}+1 end`,
    `do local _k=${RK}(c);${R}[a+1]=${R}[b+1][_k];_k=nil;${vip}=${vip}+1 end`,
  ];
}

export function vipSettableVariants(n: VipHotNames): string[] {
  const { R, vip, RK } = n;
  return [
    `${R}[a+1][${RK}(b)]=${RK}(c);${vip}=${vip}+1`,
    `do local _t=${R}[a+1];_t[${RK}(b)]=${RK}(c);_t=nil;${vip}=${vip}+1 end`,
    `do local _k=${RK}(b);local _v=${RK}(c);${R}[a+1][_k]=_v;_k=nil;_v=nil;${vip}=${vip}+1 end`,
  ];
}

/** Structural wraps only — TEST branch polarity must stay identical. */
export function vipTestVariants(n: VipHotNames): string[] {
  const { R, vip } = n;
  return [
    `if (not ${R}[a+1])==(c~=0) then ${vip}=${vip}+1 else ${vip}=${vip}+2 end`,
    `do local _v=${R}[a+1];if (not _v)==(c~=0) then ${vip}=${vip}+1 else ${vip}=${vip}+2 end end`,
    `do local _c=(c~=0);if (not ${R}[a+1])==_c then ${vip}=${vip}+1 else ${vip}=${vip}+2 end end`,
  ];
}

/** Pick one variant body for a hot semantic op; undefined if not a hot op. */
export function pickVipHotVariant(
  semantic: number,
  n: VipHotNames,
  profile: UniqueVmProfile,
  hotOps: {
    ADD: number;
    MOVE: number;
    LOADK: number;
    GETGLOBAL: number;
    CALL: number;
    SUB?: number;
    MUL?: number;
    GETTABLE?: number;
    SETTABLE?: number;
    TEST?: number;
  }
): string | undefined {
  if (semantic === hotOps.ADD) {
    const forms = vipAddVariants(n, profile);
    if (profile.drift) return forms[0]!;
    const vi = variantIndex(semantic, profile, forms.length);
    return forms[vi]!;
  }
  const vi = variantIndex(semantic, profile, 3);
  if (semantic === hotOps.MOVE) return vipMoveVariants(n)[vi % 3]!;
  if (semantic === hotOps.LOADK) return vipLoadkVariants(n)[vi % 3]!;
  if (semantic === hotOps.GETGLOBAL) return vipGetglobalVariants(n)[vi % 3]!;
  if (semantic === hotOps.CALL) {
    const forms = vipCallVariants(n);
    return forms[vi % forms.length]!;
  }
  if (hotOps.SUB !== undefined && semantic === hotOps.SUB) {
    const forms = vipSubVariants(n, profile);
    return forms[variantIndex(semantic, profile, forms.length)]!;
  }
  if (hotOps.MUL !== undefined && semantic === hotOps.MUL) return vipMulVariants(n)[vi % 3]!;
  if (hotOps.GETTABLE !== undefined && semantic === hotOps.GETTABLE) return vipGettableVariants(n)[vi % 3]!;
  if (hotOps.SETTABLE !== undefined && semantic === hotOps.SETTABLE) return vipSettableVariants(n)[vi % 3]!;
  if (hotOps.TEST !== undefined && semantic === hotOps.TEST) return vipTestVariants(n)[vi % 3]!;
  return undefined;
}
