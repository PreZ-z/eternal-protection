/**
 * Phase 68 — arithmetic bit core (not a bit32 alias)
 *
 * band/bor/bxor/bnot/lshift/rshift/lrotate/rrotate implemented with
 * %, // (or math.floor), * and + only. Three per-build shapes:
 *   0  32-step residue loop
 *   1  4-bit nibble LUT (salted, odd-mul sealed)
 *   2  8-bit byte split + inner 8-step loop
 *
 * Inverse of XOR is not the implementation. There is no bit32 table,
 * no _G["bit32"], no local alias of bit32.bxor.
 */

export type BitOpName =
  | "band"
  | "bor"
  | "bxor"
  | "bnot"
  | "lshift"
  | "rshift"
  | "lrotate"
  | "rrotate";

export type BitKernelStyle = 0 | 1 | 2;
export type ArithRng = () => number;

const U = "4294967296";
const UM1 = "4294967295";

function oddByte(rng: ArithRng): number {
  let x = 1 + (Math.floor(rng() * 127) | 0) * 2;
  if ((x & 1) === 0) x = 3;
  return x & 0xff;
}

function invOdd256(a: number): number {
  a &= 0xff;
  for (let b = 1; b < 256; b += 2) {
    if (((a * b) & 0xff) === 1) return b;
  }
  return 1;
}

function nibbleTab(kind: "and" | "or" | "xor"): number[] {
  const t: number[] = [];
  for (let a = 0; a < 16; a++) {
    for (let b = 0; b < 16; b++) {
      t.push(kind === "and" ? a & b : kind === "or" ? a | b : a ^ b);
    }
  }
  return t;
}

function sealNibbles(raw: number[], mul: number, salt: number): number[] {
  return raw.map((v, i) => ((v * mul + salt + (i + 1)) & 0xff) >>> 0);
}

/** Floor-div of non-negative ints. Per-build math.floor vs // vs (x-x%y)/y. */
function emitDiv(rng: ArithRng, a: string, b: string): string {
  const k = Math.floor(rng() * 3);
  if (k === 0) return `math.floor((${a})/(${b}))`;
  if (k === 1) return `((${a})//(${b}))`;
  return `((${a}-(${a})%(${b}))/(${b}))`;
}

function emitU32Fn(name: string, rng: ArithRng): string {
  const k = Math.floor(rng() * 3);
  if (k === 0) {
    return (
      `local function ${name}(x)` +
      `x=x%${U};if x<0 then x=x+${U} end;return x end;`
    );
  }
  if (k === 1) {
    return (
      `local function ${name}(x)` +
      `if x<0 then x=x%${U};if x<0 then x=x+${U} end else x=x%${U} end;return x end;`
    );
  }
  const d = emitDiv(rng, "x", U);
  return (
    `local function ${name}(x)` +
    `x=x-${d}*${U};if x<0 then x=x+${U} end;return x end;`
  );
}

function emitPow2(name: string): string {
  return (
    `local ${name}={1,2,4,8,16,32,64,128,256,512,1024,2048,4096,8192,16384,32768,` +
    `65536,131072,262144,524288,1048576,2097152,4194304,8388608,16777216,` +
    `33554432,67108864,134217728,268435456,536870912,1073741824,2147483648};`
  );
}

function emitDisp(name: string, u32: string): string {
  return `local function ${name}(d) d=${u32}(d)%32;return d end;`;
}

type KernelIds = {
  u32: string;
  p2: string;
  disp: string;
  band2: string;
  bor2: string;
  bxor2: string;
  peel?: string;
  tAnd?: string;
  tOr?: string;
  tXor?: string;
};

function emitBand2Loop(id: KernelIds, rng: ArithRng): string {
  const div2 = emitDiv(rng, "a", "2");
  const div2b = emitDiv(rng, "b", "2");
  return (
    `local function ${id.band2}(a,b)` +
    `a=${id.u32}(a);b=${id.u32}(b);local r,p=0,1;` +
    `for _i=1,32 do local xa=a%2;local yb=b%2;` +
    `if xa*yb==1 then r=r+p end;` +
    `a=${div2};b=${div2b};p=p*2 end;return r end;`
  );
}

function emitBor2Loop(id: KernelIds, rng: ArithRng): string {
  const div2 = emitDiv(rng, "a", "2");
  const div2b = emitDiv(rng, "b", "2");
  return (
    `local function ${id.bor2}(a,b)` +
    `a=${id.u32}(a);b=${id.u32}(b);local r,p=0,1;` +
    `for _i=1,32 do local xa=a%2;local yb=b%2;` +
    `if xa+yb>=1 then r=r+p end;` +
    `a=${div2};b=${div2b};p=p*2 end;return r end;`
  );
}

function emitBxor2Loop(id: KernelIds, rng: ArithRng): string {
  const div2 = emitDiv(rng, "a", "2");
  const div2b = emitDiv(rng, "b", "2");
  return (
    `local function ${id.bxor2}(a,b)` +
    `a=${id.u32}(a);b=${id.u32}(b);local r,p=0,1;` +
    `for _i=1,32 do local xa=a%2;local yb=b%2;` +
    `if xa+yb==1 then r=r+p end;` +
    `a=${div2};b=${div2b};p=p*2 end;return r end;`
  );
}

function emitPeel(id: KernelIds, mul: number, salt: number): string {
  const inv = invOdd256(mul);
  return (
    `local function ${id.peel}(t,a,b)` +
    `local i=(a%16)*16+(b%16)+1;local v=t[i];` +
    `v=(v-${salt}-i)%256;if v<0 then v=v+256 end;` +
    `v=(v*${inv})%256;return v%16 end;`
  );
}

function emitTabLit(nums: number[]): string {
  return `{${nums.join(",")}}`;
}

function emitNibblePair(
  id: KernelIds,
  fn: string,
  tab: string,
  rng: ArithRng
): string {
  const div16a = emitDiv(rng, "a", "16");
  const div16b = emitDiv(rng, "b", "16");
  return (
    `local function ${fn}(a,b)` +
    `a=${id.u32}(a);b=${id.u32}(b);local r,p=0,1;` +
    `for _k=1,8 do local na=a%16;local nb=b%16;` +
    `a=${div16a};b=${div16b};` +
    `r=r+${id.peel}(${tab},na,nb)*p;p=p*16 end;return r end;`
  );
}

function emitBytePair(
  id: KernelIds,
  fn: string,
  combine: "and" | "or" | "xor",
  rng: ArithRng
): string {
  const div2a = emitDiv(rng, "x", "2");
  const div2b = emitDiv(rng, "y", "2");
  const div256a = emitDiv(rng, "a", "256");
  const div256b = emitDiv(rng, "b", "256");
  const cond =
    combine === "and"
      ? `if (x%2)*(y%2)==1 then br=br+bp end`
      : combine === "or"
        ? `if (x%2)+(y%2)>=1 then br=br+bp end`
        : `if (x%2)+(y%2)==1 then br=br+bp end`;
  return (
    `local function ${fn}(a,b)` +
    `a=${id.u32}(a);b=${id.u32}(b);local r,p=0,1;` +
    `for _k=1,4 do local xa=a%256;local yb=b%256;a=${div256a};b=${div256b};` +
    `local br,bp,x,y=0,1,xa,yb;` +
    `for _i=1,8 do ${cond};x=${div2a};y=${div2b};bp=bp*2 end;` +
    `r=r+br*p;p=p*256 end;return r end;`
  );
}

function emitShiftFns(
  names: Record<BitOpName, string>,
  id: KernelIds,
  rng: ArithRng
): string {
  const divL = emitDiv(rng, "x", `${id.p2}[33-n]`);
  const divR = emitDiv(rng, "x", `${id.p2}[n+1]`);
  const divRr = emitDiv(rng, "x", `${id.p2}[n+1]`);
  return (
    `local function ${names.lshift}(a,n)` +
    `local x=${id.u32}(a);n=${id.disp}(n);if n==0 then return x end;` +
    `return (x%${id.p2}[33-n])*${id.p2}[n+1] end;` +
    `local function ${names.rshift}(a,n)` +
    `local x=${id.u32}(a);n=${id.disp}(n);if n==0 then return x end;` +
    `return ${divR} end;` +
    `local function ${names.lrotate}(a,n)` +
    `local x=${id.u32}(a);n=${id.disp}(n);if n==0 then return x end;` +
    `return (x%${id.p2}[33-n])*${id.p2}[n+1]+${divL} end;` +
    `local function ${names.rrotate}(a,n)` +
    `local x=${id.u32}(a);n=${id.disp}(n);if n==0 then return x end;` +
    `return (x%${id.p2}[n+1])*${id.p2}[33-n]+${divRr} end;`
  );
}

function emitVararg(
  name: string,
  inner: string,
  empty: string,
  u32: string
): string {
  return (
    `local function ${name}(...)` +
    `local n=select("#",...);if n==0 then return ${empty} end;` +
    `local r=${u32}(select(1,...));` +
    `for i=2,n do r=${inner}(r,select(i,...)) end;return r end;`
  );
}

export type ArithEmitResult = {
  lua: string;
  style: BitKernelStyle;
  tableLocal: string;
};

/**
 * Full preamble: helpers + 8 ops as `names[op]`. Never spells bit32.
 */
export function emitArithBitPreamble(
  rng: ArithRng,
  names: Record<BitOpName, string>,
  ids: {
    tableLocal: string;
    u32: string;
    p2: string;
    disp: string;
    band2: string;
    bor2: string;
    bxor2: string;
    peel: string;
    tAnd: string;
    tOr: string;
    tXor: string;
  },
  opts?: { mbaBxor?: boolean; mbaBor?: boolean; style?: BitKernelStyle; vmFast?: boolean }
): ArithEmitResult {
  if (opts?.vmFast) {
    // vmFast kernels. __q0..__q7 are the raw primitive kernels the fold
    // wrappers below reference; they must be *defined* here (a prior edit
    // left them dangling, so every bit op resolved to nil at runtime).
    const id: KernelIds = {
      u32: ids.u32,
      p2: ids.p2,
      disp: ids.disp,
      band2: ids.band2,
      bor2: ids.bor2,
      bxor2: ids.bxor2,
      peel: ids.peel,
      tAnd: ids.tAnd,
      tOr: ids.tOr,
      tXor: ids.tXor,
    };
    const mul = oddByte(rng);
    const salt = 1 + Math.floor(rng() * 254);
    let kern = "";
    kern += emitU32Fn(id.u32, rng);
    kern += emitPow2(id.p2);
    kern += emitDisp(id.disp, id.u32);
    kern += `local ${id.tAnd}=${emitTabLit(sealNibbles(nibbleTab("and"), mul, salt))};`;
    kern += `local ${id.tOr}=${emitTabLit(sealNibbles(nibbleTab("or"), mul, salt))};`;
    kern += `local ${id.tXor}=${emitTabLit(sealNibbles(nibbleTab("xor"), mul, salt))};`;
    kern += emitPeel(id, mul, salt);
    kern += emitNibblePair(id, "__q0", id.tAnd!, rng);
    kern += emitNibblePair(id, "__q1", id.tOr!, rng);
    kern += emitNibblePair(id, "__q2", id.tXor!, rng);
    kern += `local function __q3(a) return ${UM1}-${id.u32}(a) end;`;
    const qShiftNames: Record<BitOpName, string> = {
      band: "__q0",
      bor: "__q1",
      bxor: "__q2",
      bnot: "__q3",
      lshift: "__q4",
      rshift: "__q5",
      lrotate: "__q6",
      rrotate: "__q7",
    };
    kern += emitShiftFns(qShiftNames, id, rng);
    const fold = (name: string, q: string, empty: string, neutral: string) =>
      `local function ${name}(...)` +
      `local _n=select("#",...);` +
      `if _n==0 then return ${empty} end;` +
      `local _r=${q}(select(1,...),${neutral});` +
      `for _i=2,_n do _r=${q}(_r,select(_i,...)) end;` +
      `return _r end;`;
    const lua =
      kern +
      fold(ids.band2, "__q0", "4294967295", "4294967295") +
      fold(ids.bor2, "__q1", "0", "0") +
      fold(ids.bxor2, "__q2", "0", "0") +
      fold(names.band, "__q0", "4294967295", "4294967295") +
      fold(names.bor, "__q1", "0", "0") +
      fold(names.bxor, "__q2", "0", "0") +
      `local function ${names.bnot}(a) return __q3(a) end;` +
      `local function ${names.lshift}(a,n) return __q4(a,n) end;` +
      `local function ${names.rshift}(a,n) return __q5(a,n) end;` +
      `local function ${names.lrotate}(a,n) return __q6(a,n) end;` +
      `local function ${names.rrotate}(a,n) return __q7(a,n) end;` +
      `local ${ids.tableLocal}={};`;
    return { lua, style: 1, tableLocal: ids.tableLocal };
  }
  const roll = rng();
  const style: BitKernelStyle =
    opts?.style ?? (roll < 0.18 ? 0 : roll < 0.62 ? 1 : 2);
  const mbaBxor = opts?.mbaBxor === true;
  const mbaBor = opts?.mbaBor === true;
  const id: KernelIds = {
    u32: ids.u32,
    p2: ids.p2,
    disp: ids.disp,
    band2: ids.band2,
    bor2: ids.bor2,
    bxor2: ids.bxor2,
    peel: ids.peel,
    tAnd: ids.tAnd,
    tOr: ids.tOr,
    tXor: ids.tXor,
  };

  let lua = "";
  lua += emitU32Fn(id.u32, rng);
  lua += emitPow2(id.p2);
  lua += emitDisp(id.disp, id.u32);
  lua += `local ${ids.tableLocal}=${id.p2};`;

  if (style === 1) {
    const mul = oddByte(rng);
    const salt = 1 + Math.floor(rng() * 254);
    lua += `local ${id.tAnd}=${emitTabLit(sealNibbles(nibbleTab("and"), mul, salt))};`;
    lua += `local ${id.tOr}=${emitTabLit(sealNibbles(nibbleTab("or"), mul, salt))};`;
    lua += `local ${id.tXor}=${emitTabLit(sealNibbles(nibbleTab("xor"), mul, salt))};`;
    lua += emitPeel(id, mul, salt);
    lua += emitNibblePair(id, id.band2, id.tAnd!, rng);
    if (!mbaBor) lua += emitNibblePair(id, id.bor2, id.tOr!, rng);
    if (!mbaBxor) lua += emitNibblePair(id, id.bxor2, id.tXor!, rng);
  } else if (style === 2) {
    lua += emitBytePair(id, id.band2, "and", rng);
    if (!mbaBor) lua += emitBytePair(id, id.bor2, "or", rng);
    if (!mbaBxor) lua += emitBytePair(id, id.bxor2, "xor", rng);
  } else {
    lua += emitBand2Loop(id, rng);
    if (!mbaBor) lua += emitBor2Loop(id, rng);
    if (!mbaBxor) lua += emitBxor2Loop(id, rng);
  }

  lua += emitVararg(names.band, id.band2, UM1, id.u32);

  lua += `local function ${names.bnot}(a) return ${UM1}-${id.u32}(a) end;`;

  if (mbaBxor) {
    lua +=
      `local function ${id.bxor2}(a,b)` +
      `a=${id.u32}(a);b=${id.u32}(b);` +
      `local s=a+b;local t=2*${id.band2}(a,b);` +
      `local r=s-t;return ${id.u32}(r) end;`;
  }
  lua += emitVararg(names.bxor, id.bxor2, "0", id.u32);

  if (mbaBor) {
    lua +=
      `local function ${id.bor2}(a,b)` +
      `a=${id.u32}(a);b=${id.u32}(b);` +
      `return ${id.u32}(a+b-${id.band2}(a,b)) end;`;
  }
  lua += emitVararg(names.bor, id.bor2, "0", id.u32);

  lua += emitShiftFns(names, id, rng);
  return { lua, style, tableLocal: ids.tableLocal };
}

/**
 * Self-contained function expr for luraph-surface decoy fields.
 * Compact 32-step loop — never fetches bit32.
 */
export function emitCompactBitOp(op: BitOpName | "table", rng: ArithRng): string {
  if (op === "table") {
    return "{}";
  }
  const div2 = emitDiv(rng, "a", "2");
  const div2b = emitDiv(rng, "b", "2");
  const u =
    `local U=${U};local function u(x)x=x%U;if x<0 then x=x+U end;return x end;`;
  if (op === "bnot") {
    return `(function(a)${u}return ${UM1}-u(a) end)`;
  }
  if (op === "lshift" || op === "rshift" || op === "lrotate" || op === "rrotate") {
    const p2 = `local P={1};for i=1,31 do P[i+1]=P[i]*2 end;`;
    const body =
      op === "lshift"
        ? `if n==0 then return x end;return (x%P[33-n])*P[n+1]`
        : op === "rshift"
          ? `if n==0 then return x end;return math.floor(x/P[n+1])`
          : op === "lrotate"
            ? `if n==0 then return x end;return (x%P[33-n])*P[n+1]+math.floor(x/P[33-n])`
            : `if n==0 then return x end;return (x%P[n+1])*P[33-n]+math.floor(x/P[n+1])`;
    return `(function(a,d)${u}${p2}local x=u(a);local n=u(d)%32;${body} end)`;
  }
  const empty = op === "band" ? UM1 : "0";
  const cond =
    op === "band"
      ? `if xa*yb==1 then r=r+p end`
      : op === "bor"
        ? `if xa+yb>=1 then r=r+p end`
        : `if xa+yb==1 then r=r+p end`;
  return (
    `(function(...)` +
    u +
    `local n=select("#",...);if n==0 then return ${empty} end;` +
    `local acc=u(select(1,...));` +
    `for i=2,n do local b=u(select(i,...));local a,r,p=acc,0,1;` +
    `for _i=1,32 do local xa=a%2;local yb=b%2;${cond};` +
    `a=${div2};b=${div2b};p=p*2 end;acc=r end;return acc end)`
  );
}

/** True if a Lua chunk spells the letters bit32. */
export function luaHasBit32Token(src: string): boolean {
  return /bit32/.test(src);
}
