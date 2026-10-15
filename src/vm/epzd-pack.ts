/**
 * Transport pack for already-encrypted number columns.
 *
 * Not a cipher. SoA / K / ciphers15 stay ciphertext. This only stops Aether
 * from recompiling every decimal into a stack op: zigzag varints, a count,
 * a checksum, a position mask, then base85. `_epZd` restores the same
 * 1-based number array before Feistel / Weave / Tide / sponge.
 * A bad pack returns {} so the existing sponge fail-closed path trips.
 */

import { base85Encode } from "./eternal-envelope.js";

export const EPZD_NAME = "_epZd";

/** Signed int32 zigzag. Matches Lua `(u%2); v=(u-u%2)/2; if odd then -v-1`. */
export function zigzag32(v: number): number {
  const s = v | 0;
  return ((s << 1) ^ (s >> 31)) >>> 0;
}

export function unzigzag32(u: number): number {
  const n = u >>> 0;
  const odd = n & 1;
  let v = n >>> 1;
  if (odd) v = (-v - 1) | 0;
  return v;
}

/**
 * 0 = every value is already an int32 (decode signed).
 * 1 = integers in uint32, at least one above 2^31-1 (decode unsigned).
 * -1 = not packable (float / out of range).
 */
export function packMode(values: number[]): 0 | 1 | -1 {
  let unsigned = false;
  for (const v of values) {
    if (!Number.isFinite(v) || !Number.isInteger(v)) return -1;
    if (Object.is(v, -0)) return -1;
    if (v !== (v | 0)) {
      if (v < 0 || v > 0xffffffff) return -1;
      unsigned = true;
    }
  }
  return unsigned ? 1 : 0;
}

function pushVarint(out: number[], n: number): void {
  let u = n >>> 0;
  while (u >= 0x80) {
    out.push((u & 0x7f) | 0x80);
    u >>>= 7;
  }
  out.push(u & 0x7f);
}

function readVarint(bytes: number[], p: { i: number }): number | null {
  let v = 0;
  let sh = 1;
  while (true) {
    if (p.i >= bytes.length) return null;
    const b = bytes[p.i]!;
    p.i++;
    v += (b & 0x7f) * sh;
    if (b < 128) {
      if (v > 0xffffffff) return null;
      return v >>> 0;
    }
    sh *= 128;
    if (sh >= 4294967296) return null;
  }
}

export function zdChecksum(mode: number, count: number, zs: number[]): number {
  let cs = (count + mode * 17) >>> 0;
  for (let k = 1; k <= count; k++) {
    cs = (cs + zs[k - 1]! + k * 13) >>> 0;
  }
  const mix = (count * 131 + mode) >>> 0;
  return (cs ^ mix) >>> 0;
}

export function packZdBytes(values: number[], mask: number): Uint8Array | null {
  const mode = packMode(values);
  if (mode < 0) return null;
  const m = (mask & 255) || 1;
  const zs: number[] = new Array(values.length);
  for (let i = 0; i < values.length; i++) zs[i] = zigzag32(values[i]!);
  const raw: number[] = [];
  pushVarint(raw, mode);
  pushVarint(raw, values.length);
  for (const z of zs) pushVarint(raw, z);
  pushVarint(raw, zdChecksum(mode, values.length, zs));
  const masked = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) {
    masked[i] = (raw[i]! ^ ((i * 13 + m) & 255)) & 255;
  }
  return masked;
}

/** Inverse of packZdBytes. null = fail closed. */
export function unpackZdBytes(masked: Uint8Array, mask: number): number[] | null {
  const m = (mask & 255) || 1;
  const raw = new Array<number>(masked.length);
  for (let i = 0; i < masked.length; i++) {
    raw[i] = (masked[i]! ^ ((i * 13 + m) & 255)) & 255;
  }
  const p = { i: 0 };
  const mode = readVarint(raw, p);
  const count = readVarint(raw, p);
  if (mode === null || count === null) return null;
  if (mode !== 0 && mode !== 1) return null;
  if (count > 8_000_000) return null;
  const zs: number[] = new Array(count);
  const out: number[] = new Array(count);
  for (let k = 1; k <= count; k++) {
    const z = readVarint(raw, p);
    if (z === null) return null;
    zs[k - 1] = z;
    let v = unzigzag32(z);
    if (mode === 1 && v < 0) v = (v + 4294967296) >>> 0;
    out[k - 1] = v;
  }
  const got = readVarint(raw, p);
  if (got === null) return null;
  if (got !== zdChecksum(mode, count, zs)) return null;
  return out;
}

function luaLongLiteral(s: string): string {
  let level = 0;
  for (;;) {
    const eq = "=".repeat(level);
    const close = "]" + eq + "]";
    // A trailing `]` in s must not complete the closer (`[[abc]]]` ends one `]` early).
    if ((s + close).indexOf(close) === s.length) return "[" + eq + "[" + s + close;
    level++;
    if (level > 40) {
      let esc = "";
      for (let j = 0; j < s.length; j++) {
        const ch = s[j]!;
        if (ch === "\\" || ch === '"') esc += "\\" + ch;
        else esc += ch;
      }
      return `"${esc}"`;
    }
  }
}

/**
 * Lua expression that evaluates to the 1-based array, or null if the column
 * is too short / not an integer column (caller keeps the decimal table).
 */
export function emitEpzdExpr(values: number[], mask: number, minLen = 12): string | null {
  if (values.length < minLen) return null;
  const bytes = packZdBytes(values, mask);
  if (!bytes) return null;
  const m = (mask & 255) || 1;
  return `${EPZD_NAME}(${luaLongLiteral(base85Encode(bytes))},${m})`;
}

/**
 * One decoder for every packed column. Yields every 4096 steps so a long
 * boot can task.wait. Direct wait — not inside pcall (Roblox will not
 * yield across pcall). Checksum or truncation returns {}.
 */
export function emitEpzdDecoder(): string {
  return (
    `local function ${EPZD_NAME}(_s,_m)\n` +
    `if _s==nil or _m==nil then return {} end\n` +
    `_m=_m%256;if _m==0 then _m=1 end\n` +
    `local _raw={};local _n=#_s;local _i=1;local _yc=0\n` +
    `local function _yy()\n` +
    `_yc=_yc+1;if _yc<4096 then return end;_yc=0;local _yd=false\n` +
    `if task~=nil then local _tw=task.wait;if _tw~=nil then _tw(0);_yd=true end end\n` +
    `if not _yd and wait~=nil then wait(0) end\n` +
    `end\n` +
    `while _i<=_n do\n` +
    `_yy();local _c=_s:sub(_i,_i)\n` +
    `if _c=="z" then _raw[#_raw+1]=0;_raw[#_raw+1]=0;_raw[#_raw+1]=0;_raw[#_raw+1]=0;_i=_i+1\n` +
    `else\n` +
    `if _i+4>_n then break end\n` +
    `local _v=0;local _j=0;local _bad=false\n` +
    `while _j<5 do\n` +
    `local _d=_s:byte(_i+_j);if _d==nil then _bad=true;break end;_d=_d-33\n` +
    `if _d<0 or _d>84 then _bad=true;break end\n` +
    `_v=_v*85+_d;_j=_j+1\n` +
    `end\n` +
    `if _bad then return {} end\n` +
    `_raw[#_raw+1]=math.floor(_v/16777216)%256\n` +
    `_raw[#_raw+1]=math.floor(_v/65536)%256\n` +
    `_raw[#_raw+1]=math.floor(_v/256)%256\n` +
    `_raw[#_raw+1]=_v%256\n` +
    `_i=_i+5\n` +
    `end\n` +
    `end\n` +
    `local _p=0\n` +
    `local function _rd()\n` +
    `local _v=0.0;local _sh=1.0\n` +
    `while true do\n` +
    `_p=_p+1;local _b=_raw[_p];if _b==nil then return nil end\n` +
    `local _ix=_p-1\n` +
    `_b=bit32.band(bit32.bxor(_b,bit32.band(_ix*13+_m,255)),255)\n` +
    `_v=_v+(_b%128)*_sh\n` +
    `if _b<128 then if _v>=4294967296 then return nil end;return _v end\n` +
    `_sh=_sh*128.0;if _sh>=4294967296 then return nil end\n` +
    `end\n` +
    `end\n` +
    `local _md=_rd();if _md==nil or (_md~=0 and _md~=1) then return {} end\n` +
    `local _cnt=_rd();if _cnt==nil or _cnt<0 or _cnt>8000000 then return {} end\n` +
    `local _out={};local _cs=(_cnt+_md*17)%4294967296\n` +
    `local _k=1\n` +
    `while _k<=_cnt do\n` +
    `if _k%4096==0 then _yy() end\n` +
    `local _z=_rd();if _z==nil then return {} end\n` +
    `local _odd=_z%2;local _sv=(_z-_odd)/2;if _odd==1 then _sv=-_sv-1 end\n` +
    `if _md==1 and _sv<0 then _sv=_sv+4294967296 end\n` +
    `_out[_k]=_sv\n` +
    `_cs=(_cs+_z+_k*13)%4294967296\n` +
    `_k=_k+1\n` +
    `end\n` +
    `local _mix=(_cnt*131+_md)%4294967296\n` +
    `_cs=bit32.bxor(_cs,_mix)\n` +
    `local _got=_rd();if _got==nil or _got~=_cs then return {} end\n` +
    `return _out\n` +
    `end\n`
  );
}
