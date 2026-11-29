/**
 * Opaque predicates that resist trivial constant-folding.
 *
 * Prefer build-secret / runtime state (e.g. #K after Lattice decrypt, seed mix)
 * over pure literals like `7*7==49` or `bit32.bxor(7,7)==0`.
 *
 * Phase 75: arithmetic / IEEE / quadratic families — no bit32, no string.char,
 * no pcall. Safe on the VIP surface that env loggers can see after envelope open.
 */

export type OpaqueRng = () => number;

/** Runtime value known at emit time (e.g. decrypted K length). */
export type OpaqueSecret = {
  /** Luau expression evaluated at runtime — e.g. `#K` or a local */
  expr: string;
  /** Compile-time known value of expr */
  value: number;
  /** Build-unique mix salt */
  seedMix: number;
};

export function createOpaqueSecret(
  rng: OpaqueRng,
  expr: string,
  value: number
): OpaqueSecret {
  return {
    expr,
    value: value | 0,
    seedMix: 1 + Math.floor(rng() * 0x7fffff),
  };
}

/**
 * Always-true predicate mixing runtime expr with build secret.
 * Luau cannot fold `#K` / post-decrypt locals at protect-time.
 */
export function opaqueTrueSecret(rng: OpaqueRng, s: OpaqueSecret): string {
  const mix = s.seedMix >>> 0;
  const v = s.value | 0;
  const k = Math.floor(rng() * 6);
  const e = s.expr;
  if (k === 0) {
    const expect = (v ^ mix) >>> 0;
    return `bit32.bxor(${e},${mix})==${expect}`;
  }
  if (k === 1) {
    const expect = (v + mix) & 0xff;
    return `bit32.band(${e}+${mix},0xFF)==${expect}`;
  }
  if (k === 2) {
    const expect = (v * 1 + 0) | 0;
    return `((${e})+0)==${expect}`;
  }
  if (k === 3) {
    const expect = (mix ^ (v & 0xff)) >>> 0;
    return `bit32.bxor(${mix},bit32.band(${e},0xFF))==${expect}`;
  }
  if (k === 4) {
    const add = 1 + Math.floor(rng() * 40);
    return `(${e}+${add})==(${v}+${add})`;
  }
  const expect = (v ^ (mix & 0xff) ^ ((mix >>> 8) & 0xff)) >>> 0;
  return `bit32.bxor(bit32.bxor(${e},bit32.band(${mix},0xFF)),bit32.band(bit32.rshift(${mix},8),0xFF))==${expect}`;
}

/** Always-false twin (dead-branch bait). */
export function opaqueFalseSecret(rng: OpaqueRng, s: OpaqueSecret): string {
  const mix = s.seedMix >>> 0;
  const v = s.value | 0;
  if (Math.floor(rng() * 2) === 0) {
    const wrong = ((v ^ mix) + 1 + Math.floor(rng() * 7)) >>> 0;
    return `bit32.bxor(${s.expr},${mix})==${wrong}`;
  }
  return `(${s.expr})==${(v + 1 + Math.floor(rng() * 3)) | 0}`;
}

/**
 * Runtime loop accum — no dependency on K. Harder than literal XOR identities
 * for naive const-prop (loop + local). Still weaker than OpaqueSecret.
 */
export function opaqueTrueLoop(rng: OpaqueRng): string {
  const mix = 1 + Math.floor(rng() * 200);
  const rounds = 3 + Math.floor(rng() * 4);
  let expect = 0;
  for (let i = 1; i <= rounds; i++) expect = (expect ^ Math.imul(i, mix)) >>> 0;
  const t = "_o" + Math.floor(rng() * 9000 + 100);
  const style = Math.floor(rng() * 5);
  if (style === 0) {
    return `(function() local ${t}=0;for _i=1,${rounds} do ${t}=bit32.bxor(${t},_i*${mix}) end;return ${t}==${expect} end)()`;
  }
  if (style === 1) {
    return `(function() local ${t}={0};for _i=1,${rounds} do ${t}[1]=bit32.bxor(${t}[1],_i*${mix}) end;return ${t}[1]==${expect} end)()`;
  }
  if (style === 2) {
    return `(function() local ${t}=0;local _r=${rounds};while _r>0 do ${t}=bit32.bxor(${t},_r*${mix});_r=_r-1 end;return ${t}==${expect} end)()`;
  }
  if (style === 3) {
    return `(function() local ${t}=0;local _i=1;repeat ${t}=bit32.bxor(${t},_i*${mix});_i=_i+1 until _i>${rounds};return ${t}==${expect} end)()`;
  }
  return `(function() local ${t}=0;for _a=1,${rounds} do for _b=1,1 do ${t}=bit32.bxor(${t},_a*${mix}) end end;return ${t}==${expect} end)()`;
}

export function opaqueFalseLoop(rng: OpaqueRng): string {
  const mix = 1 + Math.floor(rng() * 200);
  const rounds = 3 + Math.floor(rng() * 3);
  let expect = 0;
  for (let i = 1; i <= rounds; i++) expect = (expect ^ Math.imul(i, mix)) >>> 0;
  const wrong = (expect + 1 + Math.floor(rng() * 5)) >>> 0;
  const t = "_o" + Math.floor(rng() * 9000 + 100);
  return `(function() local ${t}=0;for _i=1,${rounds} do ${t}=bit32.bxor(${t},_i*${mix}) end;return ${t}==${wrong} end)()`;
}

/** Gate: if opaque-true then continue else fail. */
export function emitOpaqueGateSecret(
  rng: OpaqueRng,
  s: OpaqueSecret,
  failStmt: string
): string {
  return `if not(${opaqueTrueSecret(rng, s)}) then ${failStmt} end`;
}

export function emitOpaqueGateLoop(rng: OpaqueRng, failStmt: string): string {
  return `if not(${opaqueTrueLoop(rng)}) then ${failStmt} end`;
}

/**
 * n(n+1) is always even → n(n+1)%2==0. Loop + local so const-prop cannot
 * fold the whole predicate without simulating the loop.
 */
export function opaqueTrueQuad(rng: OpaqueRng): string {
  const n = 3 + Math.floor(rng() * 11);
  const t = "_q" + Math.floor(rng() * 8000 + 100);
  const style = Math.floor(rng() * 3);
  if (style === 0) {
    return `(function() local ${t}=${n};return (${t}*(${t}+1))%2==0 end)()`;
  }
  if (style === 1) {
    return `(function() local ${t}=0;for _i=1,${n} do ${t}=${t}+_i end;return (${t}*2)==${n}*${n + 1} end)()`;
  }
  return `(function() local ${t}=${n}*${n}-${n}*(${n}-1);return ${t}==${n} end)()`;
}

/** 2^53 == 2^53+1 and 1e16+1==1e16 on IEEE doubles (Luau / JS / Lua 5.3). */
export function opaqueTrueIeee(rng: OpaqueRng): string {
  const style = Math.floor(rng() * 4);
  if (style === 0) return `(2^53==(2^53+1))`;
  if (style === 1) return `((1e16+1)==1e16)`;
  if (style === 2) return `((2^53+1)==(2^53))`;
  return `(1e16==(1e16+1))`;
}

/**
 * Arithmetic always-true: dense-table length, hash-only length, 3-square identity,
 * triangular numbers. No bit32 / char / pcall.
 */
export function opaqueTrueArith(rng: OpaqueRng): string {
  const style = Math.floor(rng() * 6);
  const t = "_a" + Math.floor(rng() * 8000 + 100);
  if (style === 0) {
    return `(function() local ${t}={1,2,3};return #${t}==3 end)()`;
  }
  if (style === 1) {
    return `(function() local ${t}={a=1,b=2};return #${t}==0 end)()`;
  }
  if (style === 2) {
    const n = 2 + Math.floor(rng() * 6);
    return `(function() local ${t}=${n};return ${t}*${t}*${t}==${n * n * n} end)()`;
  }
  if (style === 3) {
    return `(function() local ${t}=#"xy";return ${t}==2 end)()`;
  }
  if (style === 4) {
    return `((1+2)*3==9)`;
  }
  const n = 4 + Math.floor(rng() * 5);
  const tri = (n * (n + 1)) / 2;
  return `(function() local ${t}=0;for _i=1,${n} do ${t}=${t}+_i end;return ${t}==${tri} end)()`;
}

export function opaqueFalseArith(rng: OpaqueRng): string {
  const style = Math.floor(rng() * 3);
  if (style === 0) return `(2^53==(2^53-1))`;
  if (style === 1) return `(function() local _t={1,2,3};return #_t==4 end)()`;
  return `((1+2)*3==8)`;
}

export function emitOpaqueGateArith(rng: OpaqueRng, failStmt: string): string {
  const k = Math.floor(rng() * 4);
  const pred =
    k === 0
      ? opaqueTrueArith(rng)
      : k === 1
        ? opaqueTrueIeee(rng)
        : k === 2
          ? opaqueTrueQuad(rng)
          : opaqueTrueCubic(rng);
  return `if not(${pred}) then ${failStmt} end`;
}

/**
 * Sum of squares: n(n+1)(2n+1)/6. Loop accum so const-prop must simulate.
 */
export function opaqueTrueCubic(rng: OpaqueRng): string {
  const n = 3 + Math.floor(rng() * 8);
  const expect = (n * (n + 1) * (2 * n + 1)) / 6;
  const t = "_c" + Math.floor(rng() * 8000 + 100);
  const style = Math.floor(rng() * 3);
  if (style === 0) {
    return `(function() local ${t}=0;for _i=1,${n} do ${t}=${t}+_i*_i end;return ${t}==${expect} end)()`;
  }
  if (style === 1) {
    return `(function() local ${t}=${n};return (${t}*(${t}+1)*(2*${t}+1))%6==0 end)()`;
  }
  return `(function() local ${t}=${n};return ${t}*(${t}+1)*(2*${t}+1)==${n * (n + 1) * (2 * n + 1)} end)()`;
}

