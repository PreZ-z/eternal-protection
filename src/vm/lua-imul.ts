/**
 * Luau-safe uint32 multiply matching Math.imul.
 * Plain `a*b` then bit32.band loses low bits when |a*b| > 2^53.
 */
export function emitLuaImulU32(a: string, b: string): string {
  return (
    `(function(_a,_b) ` +
    `local _al=bit32.band(_a,0xFFFF);local _ah=bit32.rshift(_a,16);` +
    `local _bl=bit32.band(_b,0xFFFF);local _bh=bit32.rshift(_b,16);` +
    `local _lo=_al*_bl;local _mid=_al*_bh+_ah*_bl;` +
    `return bit32.band(_lo+bit32.lshift(bit32.band(_mid,0xFFFF),16),0xFFFFFFFF) end)(${a},${b})`
  );
}

/** Wrap a multiply that was `bit32.band((expr)*K,0xFFFFFFFF)` */
export function emitLuaImulBand(expr: string, kLit: string): string {
  return emitLuaImulU32(`(${expr})`, kLit);
}

/**
 * JS uint32 mul matching Luau `bit32.band(a*b,0xFFFFFFFF)` (lossy above 2^53).
 * Use in layers whose Lua still emits `a*b` rather than emitLuaImulU32.
 */
export function mulU32Lua(a: number, b: number): number {
  return ((a >>> 0) * (b >>> 0)) >>> 0;
}
