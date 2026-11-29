/**
 * Phase 66 — typed sealed constants + fragment packing
 *
 * Luraph v14.7 dumps string constants in the clear (string.sub of the
 * payload). v15 encrypts the VM buffer but still leaves numbers as
 * immediate operands. We seal *every* K slot that is not nil:
 *
 *   tag 1 string  — utf8 bytes
 *   tag 2 i32     — two's-complement 4-byte LE
 *   tag 3 bool    — 0/1
 *   tag 4 decimal — utf8 of non-integer / out-of-i32 numbers
 *   tag 5 spec    — nan / +inf / -inf / -0
 *
 * Then the same mill+Lattice+Aegis (and Hostile Tide) wrap as strings.
 * Dump-after-init of K is ciphertext tables, not `true` / `42` / `"hi"`.
 *
 * Fragment packing splits the sealed byte array into nested tables so a
 * lifter looking for `{n,n,n,...}` misses the pool. Flatten is the first
 * step of every slot walker (Tide, mill peel, openK).
 * Hostile long slots may instead be one `_epZd` call (flat bytes, same order).
 */
import { surfaceGlyphName } from "./surface-pool.js";

const enum KTag {
  STR = 1,
  I32 = 2,
  BOOL = 3,
  DEC = 4,
  SPEC = 5,
}

const enum KSpec {
  NAN = 0,
  PINF = 1,
  NINF = 2,
  NZERO = 3,
}

export function toUTF8Bytes(s: string): number[] {
  const bytes: number[] = [];
  for (let i = 0; i < s.length; i++) {
    let c = s.charCodeAt(i);
    if (c < 0x80) bytes.push(c);
    else if (c < 0x800) bytes.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      const lo = s.charCodeAt(++i);
      c = ((c - 0xd800) << 10) + (lo - 0xdc00) + 0x10000;
      bytes.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    } else bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
  }
  return bytes;
}

/** nil stays nil (LOADNIL). Everything else becomes tagged bytes. */
export function encodeTypedConst(v: unknown): number[] | null {
  if (v === null || v === undefined) return null;
  if (typeof v === "boolean") return [KTag.BOOL, v ? 1 : 0];
  if (typeof v === "number") {
    if (Object.is(v, -0)) return [KTag.SPEC, KSpec.NZERO];
    if (v === Infinity) return [KTag.SPEC, KSpec.PINF];
    if (v === -Infinity) return [KTag.SPEC, KSpec.NINF];
    if (Number.isNaN(v)) return [KTag.SPEC, KSpec.NAN];
    if (Number.isInteger(v) && v >= -2147483648 && v <= 2147483647) {
      const u = v >>> 0;
      return [KTag.I32, u & 0xff, (u >>> 8) & 0xff, (u >>> 16) & 0xff, (u >>> 24) & 0xff];
    }
    return [KTag.DEC, ...toUTF8Bytes(String(v))];
  }
  if (typeof v === "string") return [KTag.STR, ...toUTF8Bytes(v)];
  return null;
}

export function decodeTypedConst(bytes: number[]): unknown {
  const tag = bytes[0] ?? 0;
  if (tag === KTag.BOOL) return (bytes[1] ?? 0) !== 0;
  if (tag === KTag.I32) {
    const u =
      ((bytes[1] ?? 0) |
        ((bytes[2] ?? 0) << 8) |
        ((bytes[3] ?? 0) << 16) |
        ((bytes[4] ?? 0) << 24)) >>>
      0;
    return u >= 0x80000000 ? u - 0x100000000 : u;
  }
  if (tag === KTag.SPEC) {
    const k = bytes[1] ?? 0;
    if (k === KSpec.PINF) return Infinity;
    if (k === KSpec.NINF) return -Infinity;
    if (k === KSpec.NZERO) return -0;
    return NaN;
  }
  const rest = bytes.slice(1);
  const s = Buffer.from(rest).toString("utf8");
  if (tag === KTag.DEC) {
    const n = Number(s);
    return Number.isFinite(n) || s === "NaN" ? n : s;
  }
  return s;
}

export function packByteFragments(bytes: number[], slot: number, k0: number): number[][] {
  if (bytes.length <= 8) return [bytes.slice()];
  const stride = 4 + ((k0 + slot * 7) & 3);
  const out: number[][] = [];
  for (let i = 0; i < bytes.length; i += stride) out.push(bytes.slice(i, i + stride));
  return out.length > 1 ? out : [bytes.slice()];
}

export function flattenFragments(packed: number[] | number[][]): number[] {
  if (packed.length === 0) return [];
  if (typeof packed[0] === "number") return (packed as number[]).slice();
  const out: number[] = [];
  for (const f of packed as number[][]) {
    for (const b of f) out.push(b);
  }
  return out;
}

export function emitPackedByteTable(
  bytes: number[],
  slot: number,
  k0: number,
  pack?: boolean,
  /** Hostile: long flat slot is one `_epZd` call. Same bytes, no nested decimals. */
  packMask?: number
): string {
  if (packMask != null) {
    // Flat decimals. Aether UNPACK_NUM collapses a long column into one blob.
    // Nested fragments would stay under the pack threshold and bring the op bomb back.
    return `{${bytes.join(",")}}`;
  }
  if (!pack || bytes.length <= 8) return `{${bytes.join(",")}}`;
  const frags = packByteFragments(bytes, slot, k0);
  if (frags.length <= 1) return `{${bytes.join(",")}}`;
  return `{${frags.map((f) => `{${f.join(",")}}`).join(",")}}`;
}

/** In-place flatten of nested fragment tables. Spaces keep Luau from gluing `doif`. */
export function emitFlattenInPlaceLua(vName: string): string {
  return (
    `if type(${vName})=="table" and type(${vName}[1])=="table" then ` +
    `local _f={};` +
    `for _a=1,#${vName} do local _g=${vName}[_a];` +
    `if type(_g)=="table" then for _b=1,#_g do _f[#_f+1]=_g[_b] end else _f[#_f+1]=_g end end;` +
    `for _a=#${vName},1,-1 do ${vName}[_a]=nil end;` +
    `for _a=1,#_f do ${vName}[_a]=_f[_a] end end`
  );
}

/**
 * Materialize a peeled tagged byte table.
 * bmName: 0-255 → char glyph table. nil → per-build surface glyph LUT.
 */
export function emitTypedMaterializeLua(tName: string, bmName?: string): string {
  const g = surfaceGlyphName();
  const glyph = bmName
    ? `(${bmName} and ${bmName}[${tName}[j]]) or ""`
    : `(${g} and ${g}[((${tName}[j] or 0)%256)+1]) or ""`;
  return (
    `local tag=${tName}[1] or 0;local r;` +
    `if tag==1 then local o={};for j=2,#${tName} do o[j-1]=${glyph} end;r=table.concat(o)` +
    ` elseif tag==2 then local u=(${tName}[2] or 0)+(${tName}[3] or 0)*256+(${tName}[4] or 0)*65536+(${tName}[5] or 0)*16777216;` +
    `if u>=2147483648 then r=u-4294967296 else r=u end` +
    ` elseif tag==3 then r=(${tName}[2] or 0)~=0` +
    ` elseif tag==4 then local o={};for j=2,#${tName} do o[j-1]=${glyph} end;r=tonumber(table.concat(o))` +
    ` elseif tag==5 then local k=${tName}[2] or 0;` +
    `if k==1 then r=(1/0) elseif k==2 then r=(-1/0) elseif k==3 then r=-0 else r=(0/0) end` +
    ` else local o={};for j=1,#${tName} do o[j]=${glyph} end;r=table.concat(o) end`
  );
}

/** Bulk nFin: peel already ran; flatten + typed materialize in place. */
export function emitTypedFinLua(fnName: string, bmName?: string): string {
  const flat = emitFlattenInPlaceLua("_0v");
  const mat = emitTypedMaterializeLua("_0v", bmName);
  return (
    `${fnName}=function(_0K) for _0i,_0v in ipairs(_0K) do ` +
    `if type(_0v)=="table" then ${flat};${mat};_0K[_0i]=r end end end`
  );
}
