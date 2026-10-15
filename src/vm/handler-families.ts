/**
 * Semantic handler families.
 *
 * Four ADD implementations that are not spelling variants of the same
 * expression: a direct operator, a two-step reduction, a helper call, and
 * an accessor pair. Float-safe (no integer-only MBA).
 */

export interface FamNames {
  R: string;
  RK: string;
  vip: string;
}

/** 0 direct, 1 temporary reduction, 2 helper, 3 accessor. vip advance included. */
export function emitAddFamily(id: number, n: FamNames): string {
  const { R, RK, vip } = n;
  const dst = `${R}[a+1]`;
  const lhs = `(${RK}(b) or 0)`;
  const rhs = `(${RK}(c) or 0)`;
  switch (id & 3) {
    case 1:
      return (
        `do local _p={${lhs},${rhs}};local _s=0;_s=_s+_p[1];_s=_s+_p[2];` +
        `${dst}=_s;_p=nil;${vip}=${vip}+1 end`
      );
    case 2:
      return `${dst}=_hAdd(${lhs},${rhs});${vip}=${vip}+1`;
    case 3:
      return `do local _x=_rget(b);local _y=_rget(c);_rset(a,(_x or 0)+(_y or 0));${vip}=${vip}+1 end`;
    default:
      return `${dst}=${lhs}+${rhs};${vip}=${vip}+1`;
  }
}

export function emitHelperPrelude(R: string, RK: string, rkOffset: number): string {
  return (
    `local function _hAdd(_x,_y) return (_x or 0)+(_y or 0) end;` +
    `local function _rget(_i) if _i>=${rkOffset} then return ${RK}(_i) else return ${R}[_i+1] end end;` +
    `local function _rset(_i,_v) ${R}[_i+1]=_v end;`
  );
}
