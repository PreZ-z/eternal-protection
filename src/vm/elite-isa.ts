/**
 * Eternal Special Bytecode (ESB) — proprietary ISA encoding
 *
 * Research basis:
 *  - Custom virtual ISA (EPFL Kinder, ByteHide virtualization)
 *  - Variable field layout / diversified opcode encoding (US9459893)
 *  - Micro-op composition + non-linear stream (delta / XOR chain)
 *  - xollvm IP-keyed + operand-field permutation
 *
 * Design (NOT shuffled Lua bytecode):
 *  1. Each instruction packs into ONE 32-bit word with BUILD-UNIQUE bit field layout
 *  2. Opcode is NEVER in the low 8 bits (defeats naive "first byte = opcode" lifters)
 *  3. Delta-XOR chain: word[i] ^= word[i-1] * mix  (stream is sequential-dependent)
 *  4. Format class nibble (high 4 bits) is decoy noise
 *  5. SoA optional parallel view of scrambled fields
 *
 * Runtime: materialize → proven flat interpreter (correctness first)
 */

export type EIRng = () => number;

/** Bit field placement for op,A,B,C within 28 usable bits (4 decoy high) */
export interface FieldLayout {
  opShift: number;
  aShift: number;
  bShift: number;
  cShift: number;
  /** which 8-bit lanes are used — permutation of [0,8,16,24] but op not at 0 */
  lanes: [number, number, number, number];
}

export interface EliteIsaProfile {
  salt: number;
  opMix: number;
  aMix: number;
  bMix: number;
  cMix: number;
  deltaMix: number;
  layout: FieldLayout;
  /** decoy format class (0-15) stamped on every word */
  fmtClass: number;
}

function shuffleLanes(rng: EIRng): [number, number, number, number] {
  // Opcode NEVER in lane 0 (bits 0-7) — anti pattern "byte0=opcode"
  const lanes = [8, 16, 24] as number[];
  // pick op lane from non-zero
  const opLane = lanes[Math.floor(rng() * 3)]!;
  const rest = [0, 8, 16, 24].filter((x) => x !== opLane);
  // shuffle rest for A,B,C
  for (let i = rest.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [rest[i], rest[j]] = [rest[j]!, rest[i]!];
  }
  return [opLane, rest[0]!, rest[1]!, rest[2]!];
}

export function createEliteIsaProfile(rng: EIRng): EliteIsaProfile {
  const lanes = shuffleLanes(rng);
  return {
    salt: 1 + Math.floor(rng() * 0x7fffff),
    opMix: 1 + Math.floor(rng() * 254),
    aMix: 1 + Math.floor(rng() * 254),
    bMix: 1 + Math.floor(rng() * 254),
    cMix: 1 + Math.floor(rng() * 254),
    deltaMix: 1 + Math.floor(rng() * 254) | 1, // odd
    layout: {
      opShift: lanes[0],
      aShift: lanes[1],
      bShift: lanes[2],
      cShift: lanes[3],
      lanes,
    },
    fmtClass: Math.floor(rng() * 15) + 1,
  };
}

function packWord(
  op: number,
  A: number,
  B: number,
  C: number,
  profile: EliteIsaProfile
): number {
  const L = profile.layout;
  let w = 0;
  w |= (op & 0xff) << L.opShift;
  w |= (A & 0xff) << L.aShift;
  w |= (B & 0xff) << L.bShift;
  w |= (C & 0xff) << L.cShift;
  // stamp decoy format class into bits that overlap? use rotate of high — keep in salt xor
  w = (w ^ (profile.fmtClass * 0x01010101)) >>> 0;
  return w >>> 0;
}

function unpackWord(
  w: number,
  profile: EliteIsaProfile
): { op: number; A: number; B: number; C: number } {
  w = (w ^ (profile.fmtClass * 0x01010101)) >>> 0;
  const L = profile.layout;
  return {
    op: (w >>> L.opShift) & 0xff,
    A: (w >>> L.aShift) & 0xff,
    B: (w >>> L.bShift) & 0xff,
    C: (w >>> L.cShift) & 0xff,
  };
}

/**
 * Flat [op,A,B,C,...] → Eternal Special Bytecode word stream (delta-chained)
 */
export function encodeEsb(flat: number[], profile: EliteIsaProfile): number[] {
  const words: number[] = [];
  let prev = profile.salt >>> 0;
  for (let i = 0; i < flat.length; i += 4) {
    const idx = (i / 4) + 1;
    // secondary operand keys before pack
    const A = (flat[i + 1]! ^ ((profile.aMix + idx * 13) & 0xff)) & 0xff;
    const B = (flat[i + 2]! ^ ((profile.bMix + idx * 17) & 0xff)) & 0xff;
    const C = (flat[i + 3]! ^ ((profile.cMix + idx * 19) & 0xff)) & 0xff;
    const op = flat[i]! & 0xff;
    let w = packWord(op, A, B, C, profile);
    // delta-XOR chain (pure XOR — identical in JS/Luau bit32)
    w = (w ^ prev ^ ((idx * profile.deltaMix) & 0xffffffff)) >>> 0;
    words.push(w);
    prev = w;
  }
  return words;
}

/**
 * ESB stream → flat [op,A,B,C,...] (inverse of encodeEsb)
 */
export function decodeEsb(words: number[], profile: EliteIsaProfile): number[] {
  const flat: number[] = [];
  let prev = profile.salt >>> 0;
  for (let i = 0; i < words.length; i++) {
    const idx = i + 1;
    const enc = words[i]! >>> 0;
    const w = (enc ^ prev ^ ((idx * profile.deltaMix) & 0xffffffff)) >>> 0;
    prev = enc;
    const u = unpackWord(w, profile);
    const A = (u.A ^ ((profile.aMix + idx * 13) & 0xff)) & 0xff;
    const B = (u.B ^ ((profile.bMix + idx * 17) & 0xff)) & 0xff;
    const C = (u.C ^ ((profile.cMix + idx * 19) & 0xff)) & 0xff;
    flat.push(u.op, A, B, C);
  }
  return flat;
}

/** Legacy SoA helpers (still available) */
export function packSoa(
  flat: number[],
  profile: EliteIsaProfile
): { O: number[]; A: number[]; B: number[]; C: number[] } {
  const O: number[] = [];
  const A: number[] = [];
  const B: number[] = [];
  const C: number[] = [];
  for (let i = 0; i < flat.length; i += 4) {
    const idx = O.length + 1;
    O.push(flat[i]! & 0xff);
    A.push((flat[i + 1]! ^ ((profile.aMix + idx * 13) & 0xff)) & 0xff);
    B.push((flat[i + 2]! ^ ((profile.bMix + idx * 17) & 0xff)) & 0xff);
    C.push((flat[i + 3]! ^ ((profile.cMix + idx * 19) & 0xff)) & 0xff);
  }
  return { O, A, B, C };
}

export function emitSoaTables(
  soa: { O: number[]; A: number[]; B: number[]; C: number[] },
  names: { O: string; A: string; B: string; C: string }
): string {
  const fmt = (arr: number[]) => `{${arr.join(",")}}`;
  return (
    `local ${names.O}=${fmt(soa.O)};` +
    `local ${names.A}=${fmt(soa.A)};` +
    `local ${names.B}=${fmt(soa.B)};` +
    `local ${names.C}=${fmt(soa.C)};`
  );
}

/**
 * Emit Lua decoder that materializes ESB → flat code array.
 * Layout constants inlined (build-unique).
 */
export function emitEsbMaterializeLua(
  words: number[],
  profile: EliteIsaProfile,
  codeVar: string
): string {
  const L = profile.layout;
  const stream = `_W${(profile.salt % 100000) | 0}`;
  const chunks: string[] = [];
  const CS = 32;
  for (let i = 0; i < words.length; i += CS) {
    chunks.push(`{${words.slice(i, i + CS).join(",")}}`);
  }
  // Decoder mirrors decodeEsb in Lua
  return (
    `do local ${stream}={${chunks.join(",")}}; local _p={}; local _prev=${profile.salt >>> 0};` +
    `for _i=1,#${stream} do local _row=${stream}[_i]; for _j=1,#_row do ` +
    `local _enc=_row[_j]; local _idx=math.floor(#_p/4)+1; local _w=bit32.bxor(_enc,_prev,bit32.band(_idx*${profile.deltaMix},0xFFFFFFFF)); _prev=_enc;` +
    `local _x=bit32.bxor(_w,${(profile.fmtClass * 0x01010101) >>> 0});` +
    `local _op=bit32.band(bit32.rshift(_x,${L.opShift}),0xFF);` +
    `local _A=bit32.band(bit32.rshift(_x,${L.aShift}),0xFF);` +
    `local _B=bit32.band(bit32.rshift(_x,${L.bShift}),0xFF);` +
    `local _C=bit32.band(bit32.rshift(_x,${L.cShift}),0xFF);` +
    `_A=bit32.bxor(_A,bit32.band(${profile.aMix}+_idx*13,0xFF));` +
    `_B=bit32.bxor(_B,bit32.band(${profile.bMix}+_idx*17,0xFF));` +
    `_C=bit32.bxor(_C,bit32.band(${profile.cMix}+_idx*19,0xFF));` +
    `_p[#_p+1]=_op;_p[#_p+1]=_A;_p[#_p+1]=_B;_p[#_p+1]=_C;` +
    `end end; ${codeVar}=_p; ${stream}=nil end`
  );
}

/** Unit-test helper */
export function esbRoundtrip(flat: number[], profile: EliteIsaProfile): boolean {
  const enc = encodeEsb(flat, profile);
  const dec = decodeEsb(enc, profile);
  if (dec.length !== flat.length) return false;
  for (let i = 0; i < flat.length; i++) if ((dec[i]! & 0xff) !== (flat[i]! & 0xff)) return false;
  return true;
}

/* ─── SoA stream cipher (VIP path) ─────────────────────────────────────────
 * NOT 8-bit packed ESB. VIP keeps O/A/B/C as full integers so RK (>255) and
 * signed JMP offsets survive. This is an ESB-*inspired* build-unique stream
 * applied *after* fields are already expanded into SoA columns.
 *
 *   O: XOR position mix + delta-XOR chain (byte)
 *   A/B/C: additive position mix + additive delta chain (|0 / i32 wrap)
 *          — never stuffed into 8-bit lanes
 *
 * Runtime: emitSoaStreamDecryptLua then VIP field decrypt (inverse order).
 */

export interface SoaStreamProfile {
  salt: number;
  saltA: number;
  saltB: number;
  saltC: number;
  oMix: number;
  aMix: number;
  bMix: number;
  cMix: number;
  deltaMix: number; // odd
}

export function createSoaStreamProfile(rng: EIRng): SoaStreamProfile {
  return {
    salt: (1 + Math.floor(rng() * 0x7fffffff)) >>> 0,
    saltA: (Math.floor(rng() * 0x100000000) | 0),
    saltB: (Math.floor(rng() * 0x100000000) | 0),
    saltC: (Math.floor(rng() * 0x100000000) | 0),
    oMix: 1 + Math.floor(rng() * 254),
    aMix: (1 + Math.floor(rng() * 0xffff)) | 1,
    bMix: (1 + Math.floor(rng() * 0xffff)) | 1,
    cMix: (1 + Math.floor(rng() * 0xffff)) | 1,
    deltaMix: (1 + Math.floor(rng() * 254)) | 1,
  };
}

/** Signed int32 wrap — mirrors JS `| 0` and Luau `_i32`. */
function i32(x: number): number {
  return x | 0;
}

/**
 * Encrypt SoA columns in-place with a build-unique stream (full-width A/B/C).
 * Call AFTER VIP field protect; runtime must stream-decrypt then VIP-decrypt.
 */
export function encodeSoaStreams(
  soa: { O: number[]; A: number[]; B: number[]; C: number[] },
  profile: SoaStreamProfile
): void {
  let prevO = profile.salt & 0xff;
  let prevA = i32(profile.saltA);
  let prevB = i32(profile.saltB);
  let prevC = i32(profile.saltC);
  const n = soa.O.length;
  for (let i = 0; i < n; i++) {
    const idx = i + 1;
    const dm = i32(Math.imul(idx, profile.deltaMix));
    let o = (soa.O[i]! ^ ((profile.oMix + idx * 13) & 0xff)) & 0xff;
    o = (o ^ prevO ^ (dm & 0xff)) & 0xff;
    const a = i32(soa.A[i]! + Math.imul(profile.aMix, idx) + prevA + dm);
    const b = i32(soa.B[i]! + Math.imul(profile.bMix, idx) + prevB + dm);
    const c = i32(soa.C[i]! + Math.imul(profile.cMix, idx) + prevC + dm);
    soa.O[i] = o;
    soa.A[i] = a;
    soa.B[i] = b;
    soa.C[i] = c;
    prevO = o;
    prevA = a;
    prevB = b;
    prevC = c;
  }
}

/** Inverse of encodeSoaStreams (in-place). */
export function decodeSoaStreams(
  soa: { O: number[]; A: number[]; B: number[]; C: number[] },
  profile: SoaStreamProfile
): void {
  let prevO = profile.salt & 0xff;
  let prevA = i32(profile.saltA);
  let prevB = i32(profile.saltB);
  let prevC = i32(profile.saltC);
  const n = soa.O.length;
  for (let i = 0; i < n; i++) {
    const idx = i + 1;
    const dm = i32(Math.imul(idx, profile.deltaMix));
    const encO = soa.O[i]!;
    const encA = i32(soa.A[i]!);
    const encB = i32(soa.B[i]!);
    const encC = i32(soa.C[i]!);
    let o = (encO ^ prevO ^ (dm & 0xff)) & 0xff;
    o = (o ^ ((profile.oMix + idx * 13) & 0xff)) & 0xff;
    const a = i32(encA - prevA - Math.imul(profile.aMix, idx) - dm);
    const b = i32(encB - prevB - Math.imul(profile.bMix, idx) - dm);
    const c = i32(encC - prevC - Math.imul(profile.cMix, idx) - dm);
    prevO = encO & 0xff;
    prevA = encA;
    prevB = encB;
    prevC = encC;
    soa.O[i] = o;
    soa.A[i] = a;
    soa.B[i] = b;
    soa.C[i] = c;
  }
}

/** Luau helper: reinterpret uint32 low bits as signed int32 (JS `| 0`). */
function emitI32Helper(): string {
  return (
    `local function _i32(x) ` +
    `x=bit32.band(x,0xFFFFFFFF);` +
    `if x>=0x80000000 then return x-0x100000000 end;` +
    `return x end`
  );
}

/** Optional salt expressions (Phase 30 Drift-opened locals). */
export type SoaStreamSaltExprs = {
  /** u32 salt — runtime uses band(salt,0xFF) for prevO init */
  salt: string;
  saltA: string;
  saltB: string;
  saltC: string;
};

/**
 * Emit Lua that decrypts SoA columns in-place (mirrors decodeSoaStreams).
 * Does NOT rematerialize to flat.
 * Phase 30: optional saltExprs replace plaintext embedded salts (Drift-open).
 */
export function emitSoaStreamDecryptLua(
  names: { O: string; A: string; B: string; C: string },
  profile: SoaStreamProfile,
  saltExprs?: SoaStreamSaltExprs
): string {
  const { O, A, B, C } = names;
  const sO = saltExprs
    ? `bit32.band(${saltExprs.salt},0xFF)`
    : String(profile.salt & 0xff);
  const sA = saltExprs ? `_i32(${saltExprs.saltA})` : String(i32(profile.saltA));
  const sB = saltExprs ? `_i32(${saltExprs.saltB})` : String(i32(profile.saltB));
  const sC = saltExprs ? `_i32(${saltExprs.saltC})` : String(i32(profile.saltC));
  return (
    `do ${emitI32Helper()};` +
    `local _pO=${sO};local _pA=${sA};local _pB=${sB};local _pC=${sC};` +
    `local _i=1;while _i<=#${O} do ` +
    `local _dm=_i32(_i*${profile.deltaMix});` +
    `local _eO=${O}[_i];local _eA=_i32(${A}[_i]);local _eB=_i32(${B}[_i]);local _eC=_i32(${C}[_i]);` +
    `local _dvO=bit32.band(bit32.bxor(_eO,_pO,bit32.band(_dm,0xFF)),0xFF);` +
    `_dvO=bit32.bxor(_dvO,bit32.band(${profile.oMix}+_i*13,0xFF));` +
    `local _dvA=_i32(_eA-_pA-(${profile.aMix}*_i)-_dm);` +
    `local _dvB=_i32(_eB-_pB-(${profile.bMix}*_i)-_dm);` +
    `local _dvC=_i32(_eC-_pC-(${profile.cMix}*_i)-_dm);` +
    `_pO=bit32.band(_eO,0xFF);_pA=_eA;_pB=_eB;_pC=_eC;` +
    `${O}[_i]=_dvO;${A}[_i]=_dvA;${B}[_i]=_dvB;${C}[_i]=_dvC;` +
    `_i=_i+1;end;end`
  );
}

/**
 * Recursive decrypt for nested VIP protos' SoA columns (positional [2..5]=O,A,B,C).
 * Phase 30: optional saltExprs (Drift-opened) replace plaintext salts.
 */
export function emitSoaStreamProtoDecryptLua(
  protosName: string,
  profile: SoaStreamProfile,
  saltExprs?: SoaStreamSaltExprs
): string {
  const sO = saltExprs
    ? `bit32.band(${saltExprs.salt},0xFF)`
    : String(profile.salt & 0xff);
  const sA = saltExprs ? `_i32(${saltExprs.saltA})` : String(i32(profile.saltA));
  const sB = saltExprs ? `_i32(${saltExprs.saltB})` : String(i32(profile.saltB));
  const sC = saltExprs ? `_i32(${saltExprs.saltC})` : String(i32(profile.saltC));
  return (
    `do ${emitI32Helper()};` +
    `local function _ds(_p) if not _p then return end ` +
    `local _O,_A,_B,_C=_p[2],_p[3],_p[4],_p[5];` +
    `local _pO=${sO};local _pA=${sA};local _pB=${sB};local _pC=${sC};` +
    `local _i=1;while _i<=#_O do ` +
    `local _dm=_i32(_i*${profile.deltaMix});` +
    `local _eO=_O[_i];local _eA=_i32(_A[_i]);local _eB=_i32(_B[_i]);local _eC=_i32(_C[_i]);` +
    `local _dvO=bit32.band(bit32.bxor(_eO,_pO,bit32.band(_dm,0xFF)),0xFF);` +
    `_dvO=bit32.bxor(_dvO,bit32.band(${profile.oMix}+_i*13,0xFF));` +
    `local _dvA=_i32(_eA-_pA-(${profile.aMix}*_i)-_dm);` +
    `local _dvB=_i32(_eB-_pB-(${profile.bMix}*_i)-_dm);` +
    `local _dvC=_i32(_eC-_pC-(${profile.cMix}*_i)-_dm);` +
    `_pO=bit32.band(_eO,0xFF);_pA=_eA;_pB=_eB;_pC=_eC;` +
    `_O[_i]=_dvO;_A[_i]=_dvA;_B[_i]=_dvB;_C[_i]=_dvC;` +
    `_i=_i+1;end;` +
    `local _P=_p[6];if _P then for _j=1,#_P do _ds(_P[_j]) end end end;` +
    `for _j=1,#${protosName} do _ds(${protosName}[_j]) end end`
  );
}

/** Roundtrip helper for encodeSoaStreams */
export function soaStreamRoundtrip(
  soa: { O: number[]; A: number[]; B: number[]; C: number[] },
  profile: SoaStreamProfile
): boolean {
  const snap = {
    O: [...soa.O],
    A: [...soa.A],
    B: [...soa.B],
    C: [...soa.C],
  };
  encodeSoaStreams(soa, profile);
  decodeSoaStreams(soa, profile);
  for (let i = 0; i < snap.O.length; i++) {
    if ((soa.O[i]! & 0xff) !== (snap.O[i]! & 0xff)) return false;
    if ((soa.A[i]! | 0) !== (snap.A[i]! | 0)) return false;
    if ((soa.B[i]! | 0) !== (snap.B[i]! | 0)) return false;
    if ((soa.C[i]! | 0) !== (snap.C[i]! | 0)) return false;
  }
  return true;
}
