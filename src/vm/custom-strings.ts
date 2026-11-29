import {
  mapOutsideLuaStrings,
  emitResilientLibResolverDecl,
  emitResilientLibFetchVia,
} from "./custom-bitops.js";
import { emitGlyphCharFn, emitMiniGlyphLut } from "./eternal-glyph.js";
/**
 * Phase 26/27 — Custom string materialize façade
 *
 * Per-build mangled decoder: bind string library methods **once** via opaque `_G`
 * decimal-escape keys (never spells `string.char` / `string.byte` / … in cleartext),
 * then all emitters use mangled refs / pool `_M(i)`.
 *
 * Phase 27: also bind `byte` / `sub` / `gsub` / `rep` + `table.concat` and rewrite
 * those tokens in Hostile envelope bootstrap cleartext.
 *
 * Phase 75: `char` is a glyph-LUT function, never `string.char` / `("A").char`.
 *
 * Preferred call sites: `_M(17)` into an encrypted byte-table pool, or `_c(n,…)`
 * with opaque arithmetic bytes — never bare `string.char(` at Hostile cleartext.
 */

export type StringsRng = () => number;

const LUA_KW = new Set([
  "and",
  "break",
  "do",
  "else",
  "elseif",
  "end",
  "false",
  "for",
  "function",
  "goto",
  "if",
  "in",
  "local",
  "nil",
  "not",
  "or",
  "repeat",
  "return",
  "then",
  "true",
  "until",
  "while",
  "bit32",
  "type",
  "pcall",
  "error",
  "string",
  "table",
  "char",
  "byte",
  "sub",
  "gsub",
  "rep",
  "concat",
]);

function mangleId(rng: StringsRng, used: Set<string>, n = 2): string {
  const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
  for (let attempt = 0; attempt < 96; attempt++) {
    let s = "_";
    const len = n + (attempt > 24 ? 1 : 0);
    for (let i = 0; i < len; i++) s += alpha[Math.floor(rng() * alpha.length)]!;
    if (LUA_KW.has(s.toLowerCase()) || LUA_KW.has(s.slice(1).toLowerCase())) continue;
    if (s === "_G" || s === "_ENV") continue;
    if (!used.has(s)) {
      used.add(s);
      return s;
    }
  }
  const fb = "_" + Math.floor(rng() * 1e9).toString(36);
  used.add(fb);
  return fb;
}

/** Packed-u32 name reconstituter — no `\ddd` as an identifier, no `.char`. */
export function opaqueCharExpr(s: string): string {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ (s.charCodeAt(i) & 255), 16777619) >>> 0;
  const k = 1 + (h % 220);
  const x = h & 255;
  const bytes: number[] = [s.length & 255];
  const need = new Set<number>();
  for (let i = 0; i < s.length; i++) {
    const b = s.charCodeAt(i) & 255;
    need.add(b);
    bytes.push((b + k + (i * 17 + x)) & 255);
  }
  while (bytes.length % 4 !== 0) bytes.push(0);
  const packed: number[] = [];
  for (let i = 0; i < bytes.length; i += 4) {
    packed.push(
      (bytes[i]! + bytes[i + 1]! * 256 + bytes[i + 2]! * 65536 + bytes[i + 3]! * 16777216) >>> 0
    );
  }
  return (
    `(function()local _d={${packed.join(",")}};local _u={};` +
    `for _i=1,#_d do local _n=_d[_i];for _j=1,4 do local _b=_n%256;_n=(_n-_b)/256;_u[#_u+1]=_b end end;` +
    emitMiniGlyphLut("_g", need) +
    `local _s,_k,_x="",${k},${x};local _len=_u[1];` +
    `for _i=1,_len do local _b=(_u[_i+1]-_k-(_i-1)*17-_x+1024)%256;_s=_s.._g[_b] end;return _s end)()`
  );
}

type InternFn = (s: string) => string;
let internFn: InternFn | null = null;
let envBindName: string | null = null;

/**
 * One captured env local. lockHostileSurface injects env bind with getfenv/_G fallback
 * once and rewrites every other `_ENV` / `_G` / `(_ENV or _G)` onto it.
 * Never emit the greppable pair; Roblox stdlib is on `_ENV`.
 */
export function setEnvBindName(name: string | null): void {
  envBindName = name && /^_[A-Za-z][A-Za-z0-9]*$/.test(name) ? name : null;
}

export function getEnvBindName(): string | null {
  return envBindName;
}

/** Prefer env with stdlib (print). CLI Luau often has empty readonly `_G`. */
export function emitEnvBindExpr(): string {
  return '(function()local function _ok(_t)return type(_t)=="table"and type(_t.print)=="function"end;if type(getfenv)=="function"then local _e=getfenv(0);if _ok(_e)then return _e end end;if _ok(_ENV)then return _ENV end;if _ok(_G)then return _G end;return(type(_ENV)=="table"and _ENV)or(type(_G)=="table"and _G)or{}end)()';
}

export function emitEnvBindDecl(name = envBindName || "_eN"): string {
  return `local ${name}=${emitEnvBindExpr()}`;
}

/**
 * AT API names must never become intern(N) slots. Radium L3 walked `_zbj(1..N)`
 * and recovered Players / GetService / debug / PlaceId as a checklist.
 * These still bury via opaqueCharExpr when a leftover identifier appears.
 */
const AT_INTERN_DENY = new Set([
  "debug",
  "sethook",
  "gethook",
  "getinfo",
  "linedefined",
  "traceback",
  "getupvalue",
  "setupvalue",
  "dump",
  "getfenv",
  "setfenv",
  "Heartbeat",
  "GetService",
  "HttpService",
  "Players",
  "RunService",
  "Instance",
  "PlaceId",
  "JobId",
  "restorefunction",
  "getgenv",
  "game",
  "loadstring",
  "load",
  "getgc",
  "islclosure",
  "checkcaller",
  "getrawmetatable",
  "hookfunction",
  "replaceclosure",
  "newcclosure",
  "cloneref",
  "identifyexecutor",
  "info",
  "what",
]);

export function setDecimalEscIntern(fn: InternFn | null): void {
  internFn = fn;
}

/** Name as `_epn(i)` (chaos pool) or opaque char expr — never `\103\101…`. */
export function decimalEscLiteral(s: string): string {
  if (AT_INTERN_DENY.has(s)) return opaqueCharExpr(s);
  if (internFn) return internFn(s);
  return opaqueCharExpr(s);
}

/** `obj["\\100\\101\\98\\117\\103"]` — never spells the field name. */
export function decimalIndex(obj: string, name: string): string {
  return `${obj}[${decimalEscLiteral(name)}]`;
}

/** Env table local (or `_ENV` before lock injects the bind). Never `(_ENV or _G)`. */
export function decimalGlobal(name: string, g = getEnvBindName() || "_ENV"): string {
  return decimalIndex(g, name);
}

/**
 * Rewrite readable AT identifiers in already-emitted Lua (outer Invoke).
 * String-aware: never touches long/quoted strings (Hostile envelope blob).
 */
export function buryAtIdents(lua: string): string {
  return mapOutsideLuaStrings(lua, (s) => buryAtIdentsCode(s, false));
}

/**
 * Final Hostile/Invoke lock: stdlib idents + metamethod keys + type-name
 * string literals. Skips 2-letter names (os) and Roblox globals so luraph
 * decoy keys and the encrypted blob stay intact.
 */
export function lockHostileSurface(lua: string): string {
  const locked = mapOutsideLuaStrings(lua, (s) => buryAtIdentsCode(s, true));
  return bindAndHideEnv(rewriteTypeNameLits(locked));
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function rewriteEnvIdents(code: string, bind: string): string {
  const keep = new RegExp(`local\\s+${escapeRe(bind)}\\s*=\\s*$`);
  return code
    .replace(/\(_ENV\s+or\s+_G\)/g, bind)
    .replace(/_ENV\s+or\s+_G/g, bind)
    .replace(/\b_ENV\b/g, (m, offset, whole) => {
      const before = whole.slice(Math.max(0, offset - bind.length - 24), offset);
      if (keep.test(before)) return m;
      return bind;
    })
    .replace(/\b_G\b/g, bind);
}

/**
 * Capture `_ENV` once into a mangled local, then every stdlib lookup goes
 * through that local. IronBrew/Luraph do the same — they do not leave
 * `(_ENV or _G)` cloned onto every locked ident.
 */
function bindAndHideEnv(src: string): string {
  const bind = envBindName || "_eN";
  const rewritten = mapOutsideLuaStrings(src, (s) => rewriteEnvIdents(s, bind));
  const m = rewritten.match(/^return\(function\(([^)]*)\)/);
  if (m) {
    const idx = m[0].length;
    const rest = rewritten.slice(idx);
    if (rest.startsWith(`local ${bind}=`)) return rewritten;
    return rewritten.slice(0, idx) + `local ${bind}=${emitEnvBindExpr()};` + rest;
  }
  let body = rewritten.trim();
  const isRet = /^return\b/.test(body);
  if (isRet) body = body.replace(/^return\b/, "").trim();
  return `return(function(...)local ${bind}=${emitEnvBindExpr()};${body}end)(...)`;
}

const TYPE_NAME_LITS = new Set([
  "table",
  "function",
  "userdata",
  "string",
  "number",
  "boolean",
  "nil",
  "[C]",
  "=[C]",
  "__metatable",
  "__tostring",
]);

/** Replace "table" / "function" / getinfo option literals; skip long-bracket blobs. */
function rewriteTypeNameLits(src: string): string {
  return mapOutsideLuaStringsKeepQuotes(src, (quoted) => {
    if (quoted.length < 5) return quoted;
    const q = quoted[0]!;
    if (q !== '"' && q !== "'") return quoted;
    const inner = quoted.slice(1, -1);
    if (inner.includes("\\")) return quoted;
    if (!TYPE_NAME_LITS.has(inner)) return quoted;
    return decimalEscLiteral(inner);
  });
}

function mapOutsideLuaStringsKeepQuotes(
  src: string,
  onQuoted: (quoted: string) => string
): string {
  const parts: string[] = [];
  let i = 0;
  const n = src.length;
  let run = 0;
  const flush = (end: number) => {
    if (end > run) parts.push(src.slice(run, end));
  };
  while (i < n) {
    if (src[i] === "[" && (src[i + 1] === "[" || src[i + 1] === "=")) {
      let eq = 0;
      let k = i + 1;
      while (src[k] === "=") {
        eq++;
        k++;
      }
      if (src[k] === "[") {
        const close = "]" + "=".repeat(eq) + "]";
        const end = src.indexOf(close, k + 1);
        if (end !== -1) {
          const to = end + close.length;
          flush(i);
          parts.push(src.slice(i, to));
          run = to;
          i = to;
          continue;
        }
      }
    }
    if (src[i] === '"' || src[i] === "'") {
      const q = src[i]!;
      let j = i + 1;
      while (j < n) {
        const d = src[j]!;
        if (d === "\\" && j + 1 < n) {
          j += 2;
          continue;
        }
        j++;
        if (d === q) break;
      }
      flush(i);
      parts.push(onQuoted(src.slice(i, j)));
      run = j;
      i = j;
      continue;
    }
    i++;
  }
  flush(n);
  return parts.join("");
}

function buryAtIdentsCode(s: string, surface: boolean): string {
  const meta = ["__newindex", "__metatable", "__tostring", "__index", "__call"];
  const fields = [
    "UnixTimestampMillis",
    "FindFirstChild",
    "RequestAsync",
    "getupvalue",
    "linedefined",
    "traceback",
    "Heartbeat",
    "getinfo",
    "sethook",
    "gethook",
    "getenv",
    "create",
    "format",
    "spawn",
    "clock",
    "floor",
    "gsub",
    "wait",
    "find",
    "info",
    "what",
    "len",
    "now",
    "new",
    "debug",
    "getfenv",
    "setfenv",
    ...meta,
  ];
  fields.sort((a, b) => b.length - a.length);
  for (const name of fields) {
    s = s.replaceAll(`.${name}`, `[${decimalEscLiteral(name)}]`);
  }
  for (const m of meta) {
    const lit = `[${decimalEscLiteral(m)}]`;
    s = s.replace(new RegExp(`([,{;\\s])${m}(\\s*=)`, "g"), `$1${lit}$2`);
  }
  s = s.replace(
    /((?:[A-Za-z_][A-Za-z0-9_]*|\[[^\]]+\])+):([A-Za-z_][A-Za-z0-9_]*)\(/g,
    (m, obj, meth, offset, whole) => {
      const next = whole[offset + m.length] ?? "";
      const comma = next === ")" ? "" : ",";
      return `(${obj})[${decimalEscLiteral(meth)}](${obj}${comma}`;
    }
  );
  const idents = [
    "getmetatable",
    "setmetatable",
    "loadstring",
    "newproxy",
    "getfenv",
    "getgenv",
    "getgc",
    "typeof",
    "rawequal",
    "rawget",
    "rawset",
    "tostring",
    "tonumber",
    "Vector3",
    "CFrame",
    "Color3",
    "DateTime",
    "Instance",
    "debug",
    "print",
    "warn",
    "error",
    "pcall",
    "xpcall",
    "select",
    "unpack",
    "assert",
    "pairs",
    "ipairs",
    "type",
    "utf8",
    "buffer",
    "string",
    "table",
    "math",
    "load",
  ];
  if (!surface) {
    idents.push("next", "task", "game", "workspace", "os");
  }
  idents.sort((a, b) => b.length - a.length);
  for (const n of idents) {
    s = s.replace(new RegExp(`\\b${n}\\b`, "g"), (match, offset, whole) => {
      const before = whole.slice(Math.max(0, offset - 32), offset);
      if (/\blocal\s+$/.test(before)) return match;
      if (/\bfunction\s+$/.test(before)) return match;
      if (/[.:]$/.test(before)) return match;
      return decimalGlobal(n);
    });
  }
  for (const q of ["HttpService", "Part", "Folder", "RunService", "Players", "ReplicatedStorage"]) {
    const lit = `"${q}"`;
    if (s.includes(lit)) s = s.split(lit).join(decimalEscLiteral(q));
  }
  return s;
}

function charBytes(s: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < s.length; i++) out.push(s.charCodeAt(i) & 0xff);
  return out;
}

/** Opaque arithmetic reconstituting a byte (no bare ASCII). */
function opaqueByte(b: number, rng: StringsRng): string {
  b &= 0xff;
  const style = Math.floor(rng() * 4);
  const a = 1 + Math.floor(rng() * 180);
  const c = 1 + Math.floor(rng() * 70);
  if (style === 0) return `(${b + a}-${a})`;
  if (style === 1) return `(${b + a + c}-${a}-${c})`;
  if (style === 2) return `(${a}+${b + c}-${a}-${c})`;
  return `((${b + a + c})-${a}-${c})`;
}

export type HotStrMethod = "char" | "byte" | "sub" | "gsub" | "rep";

/**
 * Opaque bind of string lib + hot methods + table.concat.
 * Phase 75: `char` is a glyph-LUT function — never `string.char`.
 */
export function emitOpaqueStringLibBind(
  rng: StringsRng,
  used?: Set<string>
): {
  decls: string;
  charRef: string;
  byteRef: string;
  subRef: string;
  gsubRef: string;
  repRef: string;
  concatRef: string;
  stringLibRef: string;
} {
  const u = used ?? new Set<string>();
  const charRef = mangleId(rng, u, 2);
  const glyName = mangleId(rng, u, 2);
  const byteRef = mangleId(rng, u, 2);
  const subRef = mangleId(rng, u, 2);
  const gsubRef = mangleId(rng, u, 2);
  const repRef = mangleId(rng, u, 2);
  const concatRef = mangleId(rng, u, 2);
  const strTab = mangleId(rng, u, 2);
  const tblTab = mangleId(rng, u, 2);
  const strKey = decimalEscLiteral("string");
  const tblKey = decimalEscLiteral("table");
  const mode = Math.floor(rng() * 3);

  const methodKey = (name: string) => decimalEscLiteral(name);
  const resolveFn = mangleId(rng, u, 3);
  const resolveDecl = emitResilientLibResolverDecl(resolveFn, rng);
  const strFetch = emitResilientLibFetchVia(resolveFn, strKey);
  const tblFetch = emitResilientLibFetchVia(resolveFn, tblKey);
  const charFn = emitGlyphCharFn(charRef, glyName, rng);
  // Never `nil["byte"]`. Only a nil receiver is replaced; a stubbed `type`
  // must not be asked to approve the library.
  const hold = (tab: string) => `if ${tab}==nil then ${tab}={} end;`;

  let decls: string;
  if (mode === 0) {
    decls =
      resolveDecl +
      charFn +
      `local ${strTab}=${strFetch};` +
      hold(strTab) +
      `local ${byteRef}=${strTab}[${methodKey("byte")}];` +
      `local ${subRef}=${strTab}[${methodKey("sub")}];` +
      `local ${gsubRef}=${strTab}[${methodKey("gsub")}];` +
      `local ${repRef}=${strTab}[${methodKey("rep")}];` +
      `local ${tblTab}=${tblFetch};` +
      hold(tblTab) +
      `local ${concatRef}=${tblTab}[${methodKey("concat")}];`;
  } else if (mode === 1) {
    decls =
      resolveDecl +
      charFn +
      `local ${strTab}=${strFetch};` +
      hold(strTab) +
      `local ${tblTab}=${tblFetch};` +
      hold(tblTab) +
      `local ${byteRef}=${strTab}[${methodKey("byte")}];` +
      `local ${subRef}=${strTab}[${methodKey("sub")}];` +
      `local ${gsubRef}=${strTab}[${methodKey("gsub")}];` +
      `local ${repRef}=${strTab}[${methodKey("rep")}];` +
      `local ${concatRef}=${tblTab}[${methodKey("concat")}];`;
  } else {
    const a = mangleId(rng, u, 1);
    const b = mangleId(rng, u, 1);
    const fetch = mangleId(rng, u, 2);
    decls =
      resolveDecl +
      charFn +
      `local ${strTab}=${strFetch};` +
      hold(strTab) +
      `local ${tblTab}=${tblFetch};` +
      hold(tblTab) +
      `local ${fetch}=(function(${a},${b})if ${a}==nil then return nil end;return ${a}[${b}]end);` +
      `local ${byteRef}=${fetch}(${strTab},${methodKey("byte")});` +
      `local ${subRef}=${fetch}(${strTab},${methodKey("sub")});` +
      `local ${gsubRef}=${fetch}(${strTab},${methodKey("gsub")});` +
      `local ${repRef}=${fetch}(${strTab},${methodKey("rep")});` +
      `local ${concatRef}=${fetch}(${tblTab},${methodKey("concat")});`;
  }

  return {
    decls,
    charRef,
    byteRef,
    subRef,
    gsubRef,
    repRef,
    concatRef,
    stringLibRef: strTab,
  };
}

/** @deprecated Phase 26 API — prefer emitOpaqueStringLibBind. */
export function emitOpaqueCharBind(
  rng: StringsRng,
  used?: Set<string>
): { decls: string; charRef: string } {
  const full = emitOpaqueStringLibBind(rng, used);
  return { decls: full.decls, charRef: full.charRef };
}

export type CustomStrings = {
  charRef: string;
  byteRef: string;
  subRef: string;
  gsubRef: string;
  repRef: string;
  concatRef: string;
  stringLibRef: string;
  poolRef: string;
  emitPreamble: () => string;
  emitStr: (plain: string) => string;
  emitStrPool: (strings: string[]) => {
    preamble: string;
    get: (index1: number) => string;
  };
  rewrite: (lua: string) => string;
  rewriteStringChar: (lua: string) => string;
};

function rol3(x: number): number {
  x &= 0xff;
  return ((x << 3) | (x >>> 5)) & 0xff;
}

export function createCustomStrings(
  rng: StringsRng,
  used?: Set<string>
): CustomStrings {
  const u = used ?? new Set<string>();
  const bind = emitOpaqueStringLibBind(rng, u);
  const charRef = bind.charRef;
  const byteRef = bind.byteRef;
  const subRef = bind.subRef;
  const gsubRef = bind.gsubRef;
  const repRef = bind.repRef;
  const concatRef = bind.concatRef;
  const stringLibRef = bind.stringLibRef;
  const poolRef = mangleId(rng, u, 2);
  const poolTable = mangleId(rng, u, 2);
  const poolSalt = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const poolMul = (1 + Math.floor(rng() * 254) * 2) >>> 0;
  const salt8 = poolSalt & 0xff;
  const bxRef = mangleId(rng, u, 2);
  const emitBx8Fn = (): string =>
    `local function ${bxRef}(a,b) local r,p=0,1;a=a%256;b=b%256;for _=1,8 do local x,y=a%2,b%2;if x~=y then r=r+p end;a=(a-x)/2;b=(b-y)/2;p=p*2 end;return r end;`;
  let poolBuilt = false;
  const pooled = new Map<string, number>();

  const emitPreamble = (): string => bind.decls + emitBx8Fn();

  const encByte = (b: number, j: number): number => {
    const k = (poolSalt + Math.imul(j + 1, poolMul)) & 0xff;
    let x = b & 0xff;
    x = (x + k) & 0xff;
    x = rol3(x);
    x = (x ^ ((k + salt8) & 0xff)) & 0xff;
    return x;
  };

  const emitDecodeByte = (eExpr: string, jExpr: string): string =>
    `(function()local _e=${eExpr};local _k=((${poolSalt}+(${jExpr})*${poolMul})%256);` +
    `_e=${bxRef}(_e,(_k+${salt8})%256);` +
    `local _lo=_e%8;_e=(math.floor(_e/8)+_lo*32)%256;` +
    `return (_e-_k+256)%256 end)()`;

  const emitStr = (plain: string): string => {
    if (poolBuilt && pooled.has(plain)) {
      return `${poolRef}(${pooled.get(plain)!})`;
    }
    const bytes = charBytes(plain);
    if (bytes.length === 0) return `""`;
    if (bytes.length <= 14) {
      const parts = bytes.map((b) => opaqueByte(b, rng));
      return `${charRef}(${parts.join(",")})`;
    }
    const enc = bytes.map((b, i) => encByte(b, i));
    const t = mangleId(rng, u, 2);
    const o = mangleId(rng, u, 1);
    const j = mangleId(rng, u, 1);
    return (
      `(function()local ${t}={${enc.join(",")}};local ${o}={};` +
      `for ${j}=1,#${t} do ${o}[${j}]=${charRef}(${emitDecodeByte(`${t}[${j}]`, j)}) end;` +
      `return ${concatRef}(${o}) end)()`
    );
  };

  const emitStrPool = (
    strings: string[]
  ): { preamble: string; get: (index1: number) => string } => {
    pooled.clear();
    const tables: string[] = [];
    for (let i = 0; i < strings.length; i++) {
      const s = strings[i]!;
      pooled.set(s, i + 1);
      const enc = charBytes(s).map((b, j) => encByte(b, j));
      tables.push(`{${enc.join(",")}}`);
    }
    poolBuilt = true;
    const preamble =
      `local ${poolTable}={${tables.join(",")}};` +
      `local function ${poolRef}(_i)local _t=${poolTable}[_i];if not _t then return "" end;` +
      `local _o={};for _j=1,#_t do local _e=_t[_j];local _k=((${poolSalt}+_j*${poolMul})%256);` +
      `_e=${bxRef}(_e,(_k+${salt8})%256);` +
      `local _lo=_e%8;_e=(math.floor(_e/8)+_lo*32)%256;` +
      `_o[_j]=${charRef}((_e-_k+256)%256) end;return ${concatRef}(_o) end;`;
    return {
      preamble,
      get: (index1: number) => `${poolRef}(${index1})`,
    };
  };

  const rewrite = (lua: string): string =>
    mapOutsideLuaStrings(lua, (chunk) =>
      chunk
        .replace(/\bstring\.char\b/g, charRef)
        .replace(/\bstring\.byte\b/g, byteRef)
        .replace(/\bstring\.sub\b/g, subRef)
        .replace(/\bstring\.gsub\b/g, gsubRef)
        .replace(/\bstring\.rep\b/g, repRef)
        .replace(/\btable\.concat\b/g, concatRef)
    );

  return {
    charRef,
    byteRef,
    subRef,
    gsubRef,
    repRef,
    concatRef,
    stringLibRef,
    poolRef,
    emitPreamble,
    emitStr,
    emitStrPool,
    rewrite,
    rewriteStringChar: rewrite,
  };
}

export function emitStr(plain: string, rng: StringsRng): string {
  const fac = createCustomStrings(rng);
  return fac.emitPreamble() + fac.emitStr(plain);
}

export function emitStrPool(
  strings: string[],
  rng: StringsRng
): {
  preamble: string;
  charPreamble: string;
  get: (index1: number) => string;
  charRef: string;
  rewrite: (lua: string) => string;
} {
  const fac = createCustomStrings(rng);
  const pool = fac.emitStrPool(strings);
  return {
    preamble: pool.preamble,
    charPreamble: fac.emitPreamble(),
    get: pool.get,
    charRef: fac.charRef,
    rewrite: fac.rewrite,
  };
}

export function rewriteStringChar(lua: string, facade: CustomStrings): string {
  return facade.rewrite(lua);
}
