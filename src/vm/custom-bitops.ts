/**
 * Phase 24/68 — Custom bitop façade
 *
 * Phase 68: the façade is a real arithmetic kernel (arith-bitops.ts), not a
 * renamed bit32 table. rewrite() still maps `bit32.<op>` tokens onto mangled
 * locals so existing VIP/envelope emitters keep writing bit32.* in TypeScript
 * and the ship form never contains the letters bit32.
 *
 * Phase 26: `emitStringCharKey` still emits `string.char` tokens; Hostile
 * envelope/surface rewrite them through custom-strings to a mangled `_c`.
 */

import {
  emitArithBitPreamble,
  emitCompactBitOp,
  type BitKernelStyle,
  type BitOpName as ArithBitOpName,
} from "./arith-bitops.js";
import { emitMiniGlyphLut } from "./eternal-glyph.js";

export type BitOpName = ArithBitOpName;
export type { BitKernelStyle };

export type BitopsRng = () => number;

const ALL_OPS: BitOpName[] = [
  "band",
  "bor",
  "bxor",
  "bnot",
  "lshift",
  "rshift",
  "lrotate",
  "rrotate",
];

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
]);

function mangleId(rng: BitopsRng, used: Set<string>, n = 2): string {
  const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
  for (let attempt = 0; attempt < 96; attempt++) {
    let s = "_";
    const len = n + (attempt > 24 ? 1 : 0);
    for (let i = 0; i < len; i++) s += alpha[Math.floor(rng() * alpha.length)]!;
    if (LUA_KW.has(s.toLowerCase())) continue;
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

function charBytes(s: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < s.length; i++) out.push(s.charCodeAt(i) & 0xff);
  return out;
}

/** Build char-key expr for a short ASCII name (string / table / …).
 *  Phase 26: optional `charRef` avoids bare `string.char` when façade is known. */
export function emitStringCharKey(name: string, charRef = "string.char"): string {
  return `${charRef}(${charBytes(name).join(",")})`;
}

/** Decimal-escape a short ASCII name — no plaintext letters, no `.char`. */
function decimalEscName(s: string): string {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ (s.charCodeAt(i) & 255), 16777619) >>> 0;
  const k = 1 + (h % 220);
  const parts: string[] = [];
  const need = new Set<number>();
  for (let i = 0; i < s.length; i++) {
    const b = s.charCodeAt(i) & 255;
    need.add(b);
    const mix = (k + ((i * 13 + (h >>> 8)) & 255)) & 255;
    const w = (b + mix) & 255;
    parts.push(`_g[(${w}-${mix}+256)%256]`);
  }
  return `(function()${emitMiniGlyphLut("_g", need)}return ${parts.join("..")} end)()`;
}

/**
 * Resolve stdlib when the captured env[key] is nil.
 * NEVER load()/loadstring() — ChatGPT 17-chunk leak.
 * NEVER error() — hull must stay silent.
 * NEVER spell `(_ENV or _G)` — lock injects one `_ENV` bind.
 */
function emitResilientLibFetchBody(_rng?: BitopsRng): string {
  void _rng;
  // No `type()` — a logger stub that never returns "table" made this return
  // nil, and the next line indexed that nil with "byte".
  // No bare getmetatable/rawget/pcall — lockHostileSurface rewrites those
  // onto the env bind, which is nil until Aether installs them.
  const kRaw = decimalEscName("rawget");
  const kPcall = decimalEscName("pcall");
  const kGetmt = decimalEscName("getmetatable");
  const kIndex = decimalEscName("__index");
  const kByte = decimalEscName("byte");
  return (
    `do local _e=_ENV;if _e~=nil then local _t=_e[_k];local _r=_e[${kRaw}];local _p=_e[${kPcall}];` +
    `if _t~=nil and _r~=nil and _p~=nil then local _ok,_mb=_p(_r,_t,${kByte});if _ok and _mb~=nil then return _t end end;` +
    `if _t~=nil and _r==nil then return _t end;` +
    `local _g=_e[${kGetmt}];` +
    `if _g~=nil and _r~=nil and _p~=nil and _k~=nil then local _ok,_mt=_p(_g,"");` +
    `if _ok and _mt~=nil then local _ok2,_ix=_p(_r,_mt,${kIndex});` +
    `if _ok2 and _ix~=nil then local _ok3,_b=_p(_r,_ix,${kByte});` +
    `if _ok3 and _b~=nil and _b(_k,1)==115 and _b(_k,2)==116 and _b(_k,3)==114 and _b(_k,4)==105 and _b(_k,5)==110 and _b(_k,6)==103 and #_k==6 then return _ix end end end end;` +
    `if _t~=nil then return _t end end end;` +
    `return nil;`
  );
}

export function emitResilientLibFetch(keyExpr: string, rng?: BitopsRng): string {
  return `(function(_k)${emitResilientLibFetchBody(rng)}end)(${keyExpr})`;
}

export function emitResilientLibResolverDecl(fnName: string, rng?: BitopsRng): string {
  return `local function ${fnName}(_k)${emitResilientLibFetchBody(rng)}end;`;
}

export function emitResilientLibFetchVia(fnName: string, keyExpr: string): string {
  return `${fnName}(${keyExpr})`;
}

export function emitOpaqueBit32Table(_rng: BitopsRng, _used?: Set<string>): { decls: string; expr: string } {
  return { decls: "", expr: "{}" };
}

export type CustomBitops = {
  names: Record<BitOpName, string>;
  tableLocal: string;
  emitPreamble: () => string;
  call: (op: BitOpName, ...args: string[]) => string;
  ref: (op: BitOpName) => string;
  rewrite: (lua: string) => string;
  mbaBxor: boolean;
  kernelStyle: BitKernelStyle;
};

export function createCustomBitops(rng: BitopsRng, used?: Set<string>, opts?: { vmFast?: boolean }): CustomBitops {
  const u = used ?? new Set<string>();
  const names = {} as Record<BitOpName, string>;
  for (const op of ALL_OPS) names[op] = mangleId(rng, u, 3 + (rng() < 0.5 ? 1 : 0));

  const tableLocal = mangleId(rng, u, 2);
  const mbaBxor = rng() < 0.4;
  const mbaBor = !mbaBxor && rng() < 0.15;
  const ids = {
    tableLocal,
    u32: mangleId(rng, u, 2),
    p2: mangleId(rng, u, 2),
    disp: mangleId(rng, u, 2),
    band2: mangleId(rng, u, 2),
    bor2: mangleId(rng, u, 2),
    bxor2: mangleId(rng, u, 2),
    peel: mangleId(rng, u, 2),
    tAnd: mangleId(rng, u, 2),
    tOr: mangleId(rng, u, 2),
    tXor: mangleId(rng, u, 2),
  };

  const emitted = emitArithBitPreamble(rng, names, ids, { mbaBxor, mbaBor, vmFast: opts?.vmFast === true });

  const emitPreamble = (): string => emitted.lua;

  const call = (op: BitOpName, ...args: string[]) => `${names[op]}(${args.join(",")})`;

  const ref = (op: BitOpName) => names[op];

  const rewrite = (lua: string): string => {
    const ordered = [...ALL_OPS].sort((a, b) => b.length - a.length);
    return mapOutsideLuaStrings(lua, (chunk) => {
      let out = chunk;
      for (const op of ordered) {
        out = out.replace(new RegExp(`\\bbit32\\.${op}\\b`, "g"), names[op]);
      }
      out = out.replace(/\bbit32\b/g, tableLocal);
      return out;
    });
  };

  return {
    names,
    tableLocal,
    emitPreamble,
    call,
    ref,
    rewrite,
    mbaBxor,
    kernelStyle: emitted.style,
  };
}

export function emitOpaqueBit32MethodBind(rng: BitopsRng, op: BitOpName | "table"): string {
  return emitCompactBitOp(op, rng);
}

function isWord(c: string): boolean {
  return (c >= "A" && c <= "Z") || (c >= "a" && c <= "z") || (c >= "0" && c <= "9") || c === "_";
}

function isOpChar(c: string): boolean {
  return "=.+-*/%^#<>~.,;:(){}[]".includes(c);
}

/** End index of a Lua long string starting at i, or -1. */
function luaLongStringEnd(src: string, i: number): number {
  if (src[i] !== "[") return -1;
  if (src[i + 1] !== "[" && src[i + 1] !== "=") return -1;
  let eq = 0;
  let k = i + 1;
  while (src[k] === "=") {
    eq++;
    k++;
  }
  if (src[k] !== "[") return -1;
  const close = "]" + "=".repeat(eq) + "]";
  const end = src.indexOf(close, k + 1);
  return end === -1 ? -1 : end + close.length;
}

/** End index after a quoted Lua string starting at i. */
function luaQuotedStringEnd(src: string, i: number): number {
  const q = src[i]!;
  const n = src.length;
  let j = i + 1;
  while (j < n) {
    const d = src[j]!;
    if (d === "\\" && j + 1 < n) {
      j += 2;
      continue;
    }
    j++;
    if (d === q) return j;
  }
  return n;
}

/**
 * Apply a transform only to Lua code outside short/long string literals.
 * Keeps base85 / long-string blobs intact under rewrite and safety nets.
 */
export function mapOutsideLuaStrings(
  src: string,
  transform: (code: string) => string
): string {
  const parts: string[] = [];
  const n = src.length;
  let i = 0;
  let codeStart = 0;
  const flushCode = (end: number) => {
    if (end > codeStart) parts.push(transform(src.slice(codeStart, end)));
  };
  while (i < n) {
    const longEnd = luaLongStringEnd(src, i);
    if (longEnd > i) {
      flushCode(i);
      parts.push(src.slice(i, longEnd));
      codeStart = longEnd;
      i = longEnd;
      continue;
    }
    const c = src[i]!;
    if (c === '"' || c === "'") {
      const qEnd = luaQuotedStringEnd(src, i);
      flushCode(i);
      parts.push(src.slice(i, qEnd));
      codeStart = qEnd;
      i = qEnd;
      continue;
    }
    i++;
  }
  flushCode(n);
  return parts.join("");
}

export function densifyLuaOneLine(src: string): string {
  const parts: string[] = [];
  let last = "";
  let i = 0;
  const n = src.length;
  const push = (s: string) => {
    if (!s) return;
    parts.push(s);
    last = s.charAt(s.length - 1);
  };

  while (i < n) {
    const longEnd = luaLongStringEnd(src, i);
    if (longEnd > i) {
      push(src.slice(i, longEnd));
      i = longEnd;
      continue;
    }

    const c = src[i]!;
    if (c === '"' || c === "'") {
      const qEnd = luaQuotedStringEnd(src, i);
      push(src.slice(i, qEnd));
      i = qEnd;
      continue;
    }

    if (c === " " || c === "\t") {
      let j = i + 1;
      while (j < n && (src[j] === " " || src[j] === "\t")) j++;
      const next = j < n ? src[j]! : "";
      const prev = last;
      if (/[0-9A-Fa-f]/.test(prev) && next === ".") {
        push(" ");
        i = j;
        continue;
      }
      if (isOpChar(prev) || isOpChar(next)) {
        i = j;
        continue;
      }
      if (isWord(prev) && isWord(next)) {
        push(" ");
        i = j;
        continue;
      }
      i = j;
      continue;
    }

    const start = i;
    i++;
    while (i < n) {
      const d = src[i]!;
      if (d === " " || d === "\t" || d === '"' || d === "'") break;
      if (d === "[" && (src[i + 1] === "[" || src[i + 1] === "=")) break;
      i++;
    }
    push(src.slice(start, i));
  }

  let out = parts.join("");
  out = densifyApplyStmtSepsOutsideStrings(out);
  out = densifyRepairNumberConcat(out);
  out = densifyRepairLuauNumbers(out);
  out = stripLuauEmptySemi(out);
  return out;
}

function densifyRepairNumberConcat(src: string): string {
  const parts: string[] = [];
  let i = 0;
  const n = src.length;
  let run = 0;
  const flush = (end: number) => {
    if (end > run) parts.push(src.slice(run, end));
  };
  while (i < n) {
    const longEnd = luaLongStringEnd(src, i);
    if (longEnd > i) {
      flush(i);
      parts.push(src.slice(i, longEnd));
      run = longEnd;
      i = longEnd;
      continue;
    }
    const c = src[i]!;
    if (c === '"' || c === "'") {
      const qEnd = luaQuotedStringEnd(src, i);
      flush(i);
      parts.push(src.slice(i, qEnd));
      run = qEnd;
      i = qEnd;
      continue;
    }
    if (/[0-9A-Fa-f]/.test(c) && src[i + 1] === "." && src[i + 2] === ".") {
      flush(i);
      parts.push(c + " ..");
      i += 3;
      run = i;
      continue;
    }
    i++;
  }
  flush(n);
  return parts.join("");
}

function densifyRepairLuauNumbers(src: string): string {
  const KW = [
    "elseif",
    "function",
    "repeat",
    "return",
    "until",
    "while",
    "local",
    "break",
    "false",
    "true",
    "then",
    "else",
    "end",
    "and",
    "for",
    "not",
    "nil",
    "goto",
    "do",
    "if",
    "in",
    "or",
  ];
  const parts: string[] = [];
  let last = "";
  let i = 0;
  const n = src.length;
  const push = (s: string) => {
    if (!s) return;
    parts.push(s);
    last = s.charAt(s.length - 1);
  };
  const isIdent = (c: string) => isWord(c);
  const isDigit = (c: string) => c >= "0" && c <= "9";
  const isHex = (c: string) => /[0-9A-Fa-f]/.test(c);

  while (i < n) {
    const longEnd = luaLongStringEnd(src, i);
    if (longEnd > i) {
      push(src.slice(i, longEnd));
      i = longEnd;
      continue;
    }
    const c = src[i]!;
    if (c === '"' || c === "'") {
      const qEnd = luaQuotedStringEnd(src, i);
      push(src.slice(i, qEnd));
      i = qEnd;
      continue;
    }
    const prev = last;
    const startNum =
      ((c >= "0" && c <= "9") || (c === "." && isDigit(src[i + 1] || ""))) &&
      !isIdent(prev);
    if (!startNum) {
      const start = i;
      i++;
      while (i < n) {
        const d = src[i]!;
        if (d === '"' || d === "'") break;
        if (d === "[" && (src[i + 1] === "[" || src[i + 1] === "=")) break;
        const dPrev = src[i - 1]!;
        const maybeNum =
          ((d >= "0" && d <= "9") || (d === "." && isDigit(src[i + 1] || ""))) &&
          !isIdent(dPrev);
        if (maybeNum) break;
        i++;
      }
      push(src.slice(start, i));
      continue;
    }
    const numStart = i;
    if (c === "0" && (src[i + 1] === "x" || src[i + 1] === "X")) {
      const prefix = src.slice(i, i + 2);
      i += 2;
      const hexStart = i;
      while (i < n && isHex(src[i]!)) i++;
      const hex = src.slice(hexStart, i);
      let j = i;
      while (j < n && /[A-Za-z_]/.test(src[j]!)) j++;
      const ident = src.slice(i, j);
      if (hex.length === 0) {
        push("(0)");
        continue;
      }
      if (ident.length > 0) {
        const combined = hex + ident;
        let split = -1;
        for (const kw of KW) {
          if (combined.length > kw.length && combined.endsWith(kw)) {
            const before = combined.slice(0, combined.length - kw.length);
            if (/^[0-9A-Fa-f]+$/.test(before) && before.length > 0) {
              split = before.length;
              break;
            }
          }
        }
        if (split > 0) {
          push(prefix + combined.slice(0, split) + " " + combined.slice(split));
          i = j;
          continue;
        }
        push(prefix + hex + " ");
        continue;
      }
      push(prefix + hex);
      continue;
    }
    if (c === ".") i++;
    while (i < n && isDigit(src[i]!)) i++;
    if (src[i] === "." && src[i + 1] !== "." && isDigit(src[i + 1] || "")) {
      i++;
      while (i < n && isDigit(src[i]!)) i++;
    }
    if (
      (src[i] === "e" || src[i] === "E") &&
      (isDigit(src[i + 1] || "") ||
        ((src[i + 1] === "+" || src[i + 1] === "-") && isDigit(src[i + 2] || "")))
    ) {
      i++;
      if (src[i] === "+" || src[i] === "-") i++;
      while (i < n && isDigit(src[i]!)) i++;
    }
    let tok = src.slice(numStart, i);
    if (/^0[0-9]+$/.test(tok)) {
      tok = String(parseInt(tok, 10));
    }
    push(tok);
    if (src[i] === "." && src[i + 1] === ".") {
      push(" ");
      continue;
    }
    if (/[A-Za-z_]/.test(src[i] || "")) {
      push(" ");
    }
  }
  return parts.join("");
}

function kwStartsAt(src: string, at: number, kw: string): boolean {
  if (!src.startsWith(kw, at)) return false;
  const after = src[at + kw.length];
  return !after || !isWord(after);
}

function isExprContAt(src: string, at: number): boolean {
  return (
    kwStartsAt(src, at, "elseif") ||
    kwStartsAt(src, at, "else") ||
    kwStartsAt(src, at, "then") ||
    kwStartsAt(src, at, "until") ||
    kwStartsAt(src, at, "and") ||
    kwStartsAt(src, at, "not") ||
    kwStartsAt(src, at, "end") ||
    kwStartsAt(src, at, "or") ||
    kwStartsAt(src, at, "do")
  );
}

function densifyApplyStmtSepsOutsideStrings(src: string): string {
  const parts: string[] = [];
  let i = 0;
  const n = src.length;
  let run = 0;
  const flush = (end: number) => {
    if (end > run) parts.push(src.slice(run, end));
  };
  const emit = (s: string) => {
    parts.push(s);
  };

  const glueKw = (kw: string): boolean => {
    if (i + kw.length >= n) return false;
    if (!src.startsWith(kw, i)) return false;
    if (i > 0 && isWord(src[i - 1]!)) return false;
    const restAt = i + kw.length;
    return (
      kwStartsAt(src, restAt, "local") ||
      kwStartsAt(src, restAt, "if") ||
      kwStartsAt(src, restAt, "for") ||
      kwStartsAt(src, restAt, "while") ||
      kwStartsAt(src, restAt, "repeat") ||
      kwStartsAt(src, restAt, "return") ||
      kwStartsAt(src, restAt, "function") ||
      kwStartsAt(src, restAt, "do") ||
      kwStartsAt(src, restAt, "end") ||
      kwStartsAt(src, restAt, "break")
    );
  };

  while (i < n) {
    const longEnd = luaLongStringEnd(src, i);
    if (longEnd > i) {
      flush(i);
      emit(src.slice(i, longEnd));
      run = longEnd;
      i = longEnd;
      continue;
    }

    const c = src[i]!;
    if (c === '"' || c === "'") {
      const qEnd = luaQuotedStringEnd(src, i);
      flush(i);
      emit(src.slice(i, qEnd));
      run = qEnd;
      i = qEnd;
      continue;
    }

    if (
      i + 3 < n &&
      src[i] === "e" &&
      src[i + 1] === "n" &&
      src[i + 2] === "d" &&
      /[A-Za-z_]/.test(src[i + 3]!) &&
      (i === 0 || !isWord(src[i - 1]!))
    ) {
      flush(i);
      emit("end;");
      i += 3;
      run = i;
      continue;
    }

    if (glueKw("do")) {
      flush(i);
      emit("do ");
      i += 2;
      run = i;
      continue;
    }
    if (glueKw("then")) {
      flush(i);
      emit("then ");
      i += 4;
      run = i;
      continue;
    }
    if (glueKw("else") && !src.startsWith("elseif", i)) {
      flush(i);
      emit("else ");
      i += 4;
      run = i;
      continue;
    }
    if (glueKw("repeat")) {
      flush(i);
      emit("repeat ");
      i += 6;
      run = i;
      continue;
    }

    if ((c === "}" || c === "]") && i + 1 < n) {
      let j = i + 1;
      while (j < n && (src[j] === " " || src[j] === "\t")) j++;
      if (j < n && /[A-Za-z_]/.test(src[j]!) && !isExprContAt(src, j)) {
        flush(i);
        emit(c + ";");
        i = j;
        run = i;
        continue;
      }
    }

    if (c === ")" && i + 1 < n) {
      let j = i + 1;
      while (j < n && (src[j] === " " || src[j] === "\t")) j++;
      if (j < n && /[A-Za-z_]/.test(src[j]!)) {
        if (isExprContAt(src, j)) {
          i++;
          continue;
        }
        const lo = Math.max(0, i - 96);
        const before = src.slice(lo, i + 1);
        if (/\bfunction\b[\w.\s]*\([^)]*\)$/.test(before)) {
          flush(i);
          emit(")");
          if (j > i + 1) emit(" ");
          i = j;
          run = i;
          continue;
        }
        flush(i);
        emit(");");
        i = j;
        run = i;
        continue;
      }
    }

    i++;
  }
  flush(n);
  return parts.join("");
}

/** Luau forbids empty statements (`do;`, `then;`, `function();`). Lua 5.3 does not. */
function stripLuauEmptySemi(src: string): string {
  return mapOutsideLuaStrings(src, (chunk) => {
    let s = chunk.replace(/\bdo;/g, "do ");
    s = s.replace(/\bthen;/g, "then ");
    s = s.replace(/\belse;/g, "else ");
    s = s.replace(/\brepeat;/g, "repeat ");
    s = s.replace(/\bfunction(\s+[A-Za-z_][\w.]*)?\s*\(([^)]*)\);/g, "function$1($2) ");
    return s;
  });
}

/** Join statement fragments without inserting `;` after block openers. */
export function joinLuaStmts(parts: string[]): string {
  if (parts.length === 0) return "";
  let out = parts[0]!;
  for (let i = 1; i < parts.length; i++) {
    const prev = out.trimEnd();
    const next = parts[i]!;
    if (
      /\b(?:do|then|else|repeat)$/.test(prev) ||
      /\bfunction\b[\w.:\s]*\([^)]*\)$/.test(prev)
    ) {
      out = prev + " " + next;
    } else {
      out = prev + ";" + next;
    }
  }
  return out;
}

