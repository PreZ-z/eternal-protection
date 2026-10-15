/**
 * Transport for pure integer tables inside the Aether image.
 *
 * Not a cipher. The numbers are already VIP ciphertext. One blob, one opcode.
 * The blob is raw bytes inside the Aether image (the image is already ARX + base85).
 * A second ASCII layer only made the ship larger.
 *
 * Mode 2 is raw bytes (K / S-boxes). Mode 0 is signed int32. Mode 1 is uint32.
 * Mode 3 is a sparse int32 map. Mode 4 is a set of int keys whose value is true.
 * Mode 5 is a list of byte-rows (nil holes allowed) so a constant pool is one blob.
 * Mixed negative and above-2^31 values stay as ordinary tables.
 */
import { base85Decode } from "./eternal-envelope.js";

const MIN_LEN = 8;
const MAX_COUNT = 8_000_000;

/** Leading bytes so the image writer stores the payload 1:1, not as UTF-8. */
const RAW_MARK = "\u0000\u0001";

function blobStr(bytes: Uint8Array): string {
  const parts: string[] = [RAW_MARK];
  const CHUNK = 4096;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    parts.push(String.fromCharCode(...bytes.subarray(i, Math.min(bytes.length, i + CHUNK))));
  }
  return parts.join("");
}

function payloadOf(s: string): Uint8Array | null {
  if (!s) return null;
  if (s.charCodeAt(0) === 0 && s.charCodeAt(1) === 1) {
    const n = s.length - 2;
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) out[i] = s.charCodeAt(i + 2) & 255;
    return out;
  }
  try {
    return base85Decode(s);
  } catch {
    return null;
  }
}

export function packNumBlob(values: number[]): string | null {
  if (values.length < MIN_LEN || values.length > MAX_COUNT) return null;
  let sawNeg = false;
  let sawWide = false;
  let allByte = true;
  for (const v of values) {
    if (!Number.isFinite(v) || !Number.isInteger(v) || Object.is(v, -0)) return null;
    if (v < -2147483648 || v > 4294967295) return null;
    if (v < 0) {
      sawNeg = true;
      allByte = false;
    } else if (v > 255) {
      allByte = false;
      if (v > 2147483647) sawWide = true;
    }
  }
  if (sawNeg && sawWide) return null;
  const mode = allByte ? 2 : sawWide ? 1 : 0;
  const n = values.length;
  const bytes: number[] = [mode & 255, n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255];
  if (mode === 2) {
    for (const v of values) bytes.push(v & 255);
  } else {
    for (const v of values) {
      const u = v >>> 0;
      bytes.push(u & 255, (u >>> 8) & 255, (u >>> 16) & 255, (u >>> 24) & 255);
    }
  }
  return blobStr(Uint8Array.from(bytes));
}

/** Sparse `{[k]=v}` of int32s. Fewer than 4 pairs stays a literal table. */
export function packIndexMap(pairs: Array<[number, number]>): string | null {
  if (pairs.length < 4 || pairs.length > MAX_COUNT) return null;
  const n = pairs.length;
  const bytes: number[] = [3, n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255];
  for (const [k, v] of pairs) {
    if (!Number.isInteger(k) || !Number.isInteger(v) || Object.is(k, -0) || Object.is(v, -0)) return null;
    if (k !== (k | 0) || v !== (v | 0)) return null;
    const uk = k >>> 0;
    const uv = v >>> 0;
    bytes.push(uk & 255, (uk >>> 8) & 255, (uk >>> 16) & 255, (uk >>> 24) & 255);
    bytes.push(uv & 255, (uv >>> 8) & 255, (uv >>> 16) & 255, (uv >>> 24) & 255);
  }
  return blobStr(Uint8Array.from(bytes));
}

/** `{[k]=true}` sets. Fewer than 4 keys stays a literal table. */
export function packBoolKeys(keys: number[]): string | null {
  if (keys.length < 4 || keys.length > MAX_COUNT) return null;
  const n = keys.length;
  const bytes: number[] = [4, n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255];
  for (const k of keys) {
    if (!Number.isInteger(k) || Object.is(k, -0) || k !== (k | 0)) return null;
    const u = k >>> 0;
    bytes.push(u & 255, (u >>> 8) & 255, (u >>> 16) & 255, (u >>> 24) & 255);
  }
  return blobStr(Uint8Array.from(bytes));
}

/**
 * Array of byte rows. `null` is a hole so constant indices stay put.
 * One blob instead of one Aether table per slot.
 */
export function packRows(rows: Array<number[] | null>): string | null {
  if (rows.length < 2 || rows.length > MAX_COUNT) return null;
  let nbytes = 5;
  let lived = false;
  for (const row of rows) {
    if (row === null) {
      nbytes += 1;
      continue;
    }
    if (row.length > 65535) return null;
    for (const v of row) {
      if (!Number.isInteger(v) || v < 0 || v > 255 || Object.is(v, -0)) return null;
    }
    if (row.length > 0) lived = true;
    nbytes += 3 + row.length;
  }
  if (!lived || nbytes > MAX_COUNT) return null;
  const n = rows.length;
  const bytes = new Uint8Array(nbytes);
  bytes[0] = 5;
  bytes[1] = n & 255;
  bytes[2] = (n >>> 8) & 255;
  bytes[3] = (n >>> 16) & 255;
  bytes[4] = (n >>> 24) & 255;
  let p = 5;
  for (const row of rows) {
    if (row === null) {
      bytes[p++] = 0;
      continue;
    }
    bytes[p++] = 1;
    bytes[p++] = row.length & 255;
    bytes[p++] = (row.length >>> 8) & 255;
    for (const v of row) bytes[p++] = v & 255;
  }
  return blobStr(bytes);
}

/** Inverse of packNumBlob / packIndexMap / packBoolKeys. null = fail closed. Mode 5 is unpackRows. */
export function unpackNumBlob(b85: string): number[] | null {
  if (!b85) return null;
  const raw = payloadOf(b85);
  if (!raw || raw.length < 5) return null;
  const mode = raw[0]!;
  if (mode !== 0 && mode !== 1 && mode !== 2 && mode !== 3 && mode !== 4) return null;
  const count = (raw[1]! | (raw[2]! << 8) | (raw[3]! << 16) | (raw[4]! << 24)) >>> 0;
  if (count > MAX_COUNT) return null;
  const width = mode === 2 ? 1 : mode === 3 ? 8 : 4;
  if (raw.length < 5 + count * width) return null;
  const out = new Array<number>(mode === 3 ? count * 2 : count);
  let p = 5;
  const readI32 = (): number => {
    const u = (raw[p]! | (raw[p + 1]! << 8) | (raw[p + 2]! << 16) | (raw[p + 3]! << 24)) >>> 0;
    p += 4;
    return mode === 0 || mode === 3 || mode === 4 ? (u >= 0x80000000 ? u - 0x100000000 : u) : u;
  };
  if (mode === 3) {
    for (let i = 0; i < count; i++) {
      out[i * 2] = readI32();
      out[i * 2 + 1] = readI32();
    }
    return out;
  }
  for (let i = 0; i < count; i++) {
    if (mode === 2) out[i] = raw[p++]!;
    else out[i] = readI32();
  }
  return out;
}

/** Inverse of packRows. null = fail closed. */
export function unpackRows(b85: string): Array<number[] | null> | null {
  if (!b85) return null;
  const raw = payloadOf(b85);
  if (!raw || raw.length < 5 || raw[0] !== 5) return null;
  const count = (raw[1]! | (raw[2]! << 8) | (raw[3]! << 16) | (raw[4]! << 24)) >>> 0;
  if (count > MAX_COUNT) return null;
  const out: Array<number[] | null> = new Array(count);
  let p = 5;
  for (let i = 0; i < count; i++) {
    if (p >= raw.length) return null;
    const tag = raw[p++]!;
    if (tag === 0) {
      out[i] = null;
      continue;
    }
    if (tag !== 1 || p + 1 >= raw.length) return null;
    const len = raw[p]! | (raw[p + 1]! << 8);
    p += 2;
    if (p + len > raw.length) return null;
    const row = new Array<number>(len);
    for (let j = 0; j < len; j++) row[j] = raw[p++]!;
    out[i] = row;
  }
  return out;
}

/**
 * Lua 5.3 / Luau function. Bad base85 or a short blob returns {}.
 * Statements are semicolon-terminated so the Aether one-line densifier
 * cannot glue `end` onto the next keyword. Yields on long columns.
 * Direct task.wait — not inside pcall.
 */
export function emitUnpackFn(name: string): string {
  return (
    `local function ${name}(_s)` +
    `if _s==nil or _s=="" then return {} end;` +
    `local _raw={};local _i=1;local _n=#_s;local _yc=0;` +
    `local function _yy()` +
    `_yc=_yc+1;if _yc<8192 then return end;_yc=0;local _yd=false;` +
    `if task~=nil then local _tw=task.wait;if _tw~=nil then _tw(0);_yd=true end end;` +
    `if not _yd and wait~=nil then wait(0) end;` +
    `end;` +
    `local _h=_s:byte(1);` +
    `if _h~=nil and _h<=5 then ` +
    `local _j=1;while _j<=_n do if _j%8192==0 then _yy() end;_raw[_j]=_s:byte(_j);_j=_j+1 end ` +
    `else ` +
    `while _i<=_n do ` +
    `_yy();local _c=_s:sub(_i,_i);` +
    `if _c=="z" then _raw[#_raw+1]=0;_raw[#_raw+1]=0;_raw[#_raw+1]=0;_raw[#_raw+1]=0;_i=_i+1 ` +
    `else ` +
    `if _i+4>_n then break end;` +
    `local _v=0.0;local _j=0;local _bad=false;` +
    `while _j<5 do ` +
    `local _d=_s:byte(_i+_j);if _d==nil then _bad=true;break end;_d=_d-33;` +
    `if _d<0 or _d>84 then _bad=true;break end;` +
    `_v=_v*85.0+_d;_j=_j+1 ` +
    `end;` +
    `if _bad then return {} end;` +
    `_raw[#_raw+1]=math.floor(_v/16777216)%256;` +
    `_raw[#_raw+1]=math.floor(_v/65536)%256;` +
    `_raw[#_raw+1]=math.floor(_v/256)%256;` +
    `_raw[#_raw+1]=_v%256;` +
    `_i=_i+5 ` +
    `end ` +
    `end;` +
    `end;` +
    `local _p=0;` +
    `local function _b()` +
    `_p=_p+1;local _x=_raw[_p];if _x==nil then return nil end;return _x ` +
    `end;` +
    `local _mode=_b();` +
    `if _mode~=0 and _mode~=1 and _mode~=2 and _mode~=3 and _mode~=4 and _mode~=5 then return {} end;` +
    `local _b0,_b1,_b2,_b3=_b(),_b(),_b(),_b();` +
    `if _b0==nil or _b1==nil or _b2==nil or _b3==nil then return {} end;` +
    `local _cnt=_b0+_b1*256.0+_b2*65536.0+_b3*16777216.0;` +
    `if _cnt<0 or _cnt>8000000 then return {} end;` +
    `local _need=5;` +
    `if _mode==2 then _need=_need+_cnt elseif _mode==3 then _need=_need+_cnt*8 elseif _mode==4 then _need=_need+_cnt*4 elseif _mode==5 then _need=5 else _need=_need+_cnt*4 end;` +
    `if #_raw<_need then return {} end;` +
    `local _t={};local _k=1;` +
    `while _k<=_cnt do ` +
    `if _k%8192==0 then _yy() end;` +
    `if _mode==2 then local _x=_b();if _x==nil then return {} end;_t[_k]=_x ` +
    `elseif _mode==3 then ` +
    `local _k0,_k1,_k2,_k3=_b(),_b(),_b(),_b();` +
    `local _v0,_v1,_v2,_v3=_b(),_b(),_b(),_b();` +
    `if _k0==nil or _k1==nil or _k2==nil or _k3==nil or _v0==nil or _v1==nil or _v2==nil or _v3==nil then return {} end;` +
    `local _uk=_k0+_k1*256.0+_k2*65536.0+_k3*16777216.0;` +
    `local _uv=_v0+_v1*256.0+_v2*65536.0+_v3*16777216.0;` +
    `if _uk>=2147483648 then _uk=_uk-4294967296 end;` +
    `if _uv>=2147483648 then _uv=_uv-4294967296 end;` +
    `_t[_uk]=_uv ` +
    `elseif _mode==4 then ` +
    `local _w0,_w1,_w2,_w3=_b(),_b(),_b(),_b();` +
    `if _w0==nil or _w1==nil or _w2==nil or _w3==nil then return {} end;` +
    `local _u=_w0+_w1*256.0+_w2*65536.0+_w3*16777216.0;` +
    `if _u>=2147483648 then _u=_u-4294967296 end;` +
    `_t[_u]=true ` +
    `elseif _mode==5 then ` +
    `local _tag=_b();if _tag==nil then return {} end;` +
    `if _tag==1 then ` +
    `local _l0,_l1=_b(),_b();if _l0==nil or _l1==nil then return {} end;` +
    `local _ln=_l0+_l1*256.0;local _row={};local _j=1;` +
    `while _j<=_ln do if _j%8192==0 then _yy() end;local _x=_b();if _x==nil then return {} end;_row[_j]=_x;_j=_j+1 end;` +
    `_t[_k]=_row ` +
    `elseif _tag~=0 then return {} end ` +
    `else ` +
    `local _w0,_w1,_w2,_w3=_b(),_b(),_b(),_b();` +
    `if _w0==nil or _w1==nil or _w2==nil or _w3==nil then return {} end;` +
    `local _u=_w0+_w1*256.0+_w2*65536.0+_w3*16777216.0;` +
    `if _mode==0 and _u>=2147483648 then _t[_k]=_u-4294967296 else _t[_k]=_u end ` +
    `end;` +
    `_k=_k+1 ` +
    `end;` +
    `return _t ` +
    `end;`
  );
}
