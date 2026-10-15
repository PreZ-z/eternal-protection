/**
 * Aether — outermost load()-free stack VM.
 *
 * The inner VIP is *compiled* to stack bytecode, ARX-encrypted, ASCII85'd.
 * The ship is a Luau-only interpreter + a long-string blob. No halo, no
 * plaintext image, no load(), no handler table, no (_ENV or _G) pair,
 * no type aliases, no `::`, no error(), no bit32 on this layer.
 * Opcode maps are sealed with the image key. Immediates are
 * position-biased. Constants thaw once. The hot loop inlines the
 * stack and yields via task.wait or wait so an executor cannot
 * time out a long boot (ascii85, lz, camo, and the hot loop).
 * `_ENV` is nil on Roblox — never index it. Client and executor
 * globals are copied in by name when the host actually has them.
 */
import { densifyLuaOneLine } from "./custom-bitops.js";
import { base85Encode } from "./eternal-envelope.js";
import { depthWord } from "./eternal-depth.js";
import { lex } from "../lexer/Lexer.js";
import { parseWithErrors } from "../parser/Parser.js";
import { compile, setAetherBitPerm } from "./aether-compile.js";
import { emitUnpackFn } from "./aether-numpack.js";
import { Op, type BytecodeChunk } from "./bytecode.js";
import {
  createAetherKey,
  createAetherShuffle,
  buildAetherImage,
  aetherRoundtrip,
  OP_ARGS,
  type AetherKey,
  type AetherRng,
  type AetherShuffle,
} from "./aether-image.js";

export type { AetherRng, AetherKey };
export { createAetherKey, aetherRoundtrip };
export { aetherEncBytes, aetherDecBytes } from "./aether-image.js";

/** Names the fallback env must mention so Studio (no getfenv) still sees them. */
const ROBLOX_EXTRA = [
  "UDim2", "UDim", "Vector2", "Vector3", "CFrame", "Color3",
  "ColorSequence", "ColorSequenceKeypoint", "NumberSequence", "NumberSequenceKeypoint",
  "NumberRange", "Rect", "BrickColor", "TweenInfo", "Ray", "Region3", "Random", "DateTime",
  "PhysicalProperties", "OverlapParams", "RaycastParams", "Font", "Faces", "Axes",
  "buffer", "vector", "debug", "loadstring", "load", "setfenv", "newproxy",
  "delay", "spawn", "elapsedTime", "stats", "UserSettings", "plugin", "settings", "version",
  "getgenv", "getrenv", "getsenv", "gethui", "gethiddengui", "getrawmetatable", "setrawmetatable",
  "setreadonly", "isreadonly", "hookfunction", "hookmetamethod", "newcclosure", "checkcaller",
  "cloneref", "clonefunction", "islclosure", "iscclosure", "identifyexecutor", "getexecutorname",
  "setclipboard", "toclipboard", "set_clipboard", "clipboard_set",
  "isfile", "readfile", "writefile", "appendfile", "listfiles", "makefolder", "isfolder", "delfile", "delfolder",
  "firesignal", "getconnections", "fireclickdetector", "firetouchinterest", "fireproximityprompt",
  "request", "http_request", "Drawing", "syn", "fluxus", "WebSocket", "getgc", "getreg", "getscripts",
  "getloadedmodules", "getcallingscript", "getscriptclosure", "getthreadidentity", "setthreadidentity",
  "printidentity", "getinstances", "getnilinstances",
];

function ident(rng: AetherRng, used: Set<string>, n = 2): string {
  const a = "abcdefghjkmnpqrstuvwxyz";
  for (let t = 0; t < 80; t++) {
    let s = "_";
    const len = n + (t > 50 ? 1 : 0);
    for (let i = 0; i < len; i++) s += a[Math.floor(rng() * a.length)]!;
    if (!used.has(s) && s !== "_end" && s !== "_if") {
      used.add(s);
      return s;
    }
  }
  const fb = "_" + Math.floor(rng() * 1e9).toString(36);
  used.add(fb);
  return fb;
}

function longBracket(s: string): string {
  let eq = 0;
  for (;;) {
    const bar = "=".repeat(eq);
    const close = "]" + bar + "]";
    // A trailing ']' merges with the closer (`...]]]`) and ends the literal early.
    if (!s.includes(close) && !s.endsWith("]" + bar)) break;
    eq++;
    if (eq > 8) break;
  }
  const bar = "=".repeat(eq);
  return `[${bar}[${s}]${bar}]`;
}

function a85Alphabet(): string {
  let s = "";
  for (let i = 33; i <= 117; i++) s += String.fromCharCode(i);
  return s;
}

function hideByte(b: number, rng: AetherRng): string {
  const x = 1 + Math.floor(rng() * 200);
  const y = (b - (x % 256) + 256) % 256;
  return `(${x}+${y})%256`;
}

/** Nibble AND/OR table, each entry xored with `seal` (0..15). Unsealed once at boot. */
function nibbleLit(kind: "and" | "or", seal: number): string {
  const s = seal & 15;
  const t: number[] = [];
  for (let a = 0; a < 16; a++) {
    for (let b = 0; b < 16; b++) {
      const v = kind === "and" ? a & b : a | b;
      t.push(v ^ s);
    }
  }
  return t.join(",");
}

function shuffleBytes(rng: AetherRng): { perm: number[]; inv: number[] } {
  const perm = Array.from({ length: 256 }, (_, i) => i);
  for (let i = 255; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const t = perm[i]!;
    perm[i] = perm[j]!;
    perm[j] = t;
  }
  const inv = new Array<number>(256);
  for (let i = 0; i < 256; i++) inv[perm[i]!] = i;
  return { perm, inv };
}

function tryCompile(inner: string): { chunk: BytecodeChunk; err?: string } {
  const src = inner.trim().replace(/;+$/, "");
  try {
    const { tokens, errors } = lex(src);
    if (errors.length) return { chunk: { K: [], code: [] }, err: "lex: " + errors[0]!.message };
    const pr = parseWithErrors(tokens);
    if (pr.errors.length) {
      const e = pr.errors[0]!;
      return {
        chunk: { K: [], code: [] },
        err: `parse: ${e.message} @${e.loc.start.column}`,
      };
    }
    return { chunk: compile(pr.ast) };
  } catch (e) {
    return { chunk: { K: [], code: [] }, err: e instanceof Error ? e.message : String(e) };
  }
}

function wiresOf(sh: AetherShuffle, op: number): number[] {
  return sh.alias.get(op) ?? [sh.perm[op]!];
}

function emitDispatch(I: Record<string, string>, sh: AetherShuffle, rng: AetherRng, bitImm: number[], immK: number, immM: number): string {
  const {
    op, pc, st, sp, code, K, P, E, pack, unpack, ts,
    marks, msp, boxes, run, uv, L, va,
  } = I;
  const ba = bitImm[0] ?? 0;
  const bo = bitImm[1] ?? 1;
  const bx2 = bitImm[2] ?? 2;
  const bn = bitImm[3] ?? 3;
  const bs = bitImm[4] ?? 4;
  const brs = bitImm[5] ?? 5;
  const bl = bitImm[6] ?? 6;
  const bR = bitImm[7] ?? 7;

  const nxt = (dst: string) =>
    `local ${dst}=(${code}[${pc}] or 0)-((${pc}*${immK}+${I.xorKey})%${immM});${pc}+=1;`;
  const pop = (dst: string) =>
    `local ${dst}=${st}[${sp}];${st}[${sp}]=nil;${sp}-=1;`;
  const push = (expr: string) => `${sp}+=1;${st}[${sp}]=${expr};`;
  const drop = () => `${st}[${sp}]=nil;${sp}-=1;`;

  const peel = `local _w=${code}[${pc}] or 0;${pc}+=1;${op}=${I.inv}[(_w%256)+1] or 255;if ${op}>63 then return end;`;
  const jmp = `${pc}=(${code}[${pc}] or 0)-((${pc}*${immK}+${I.xorKey})%${immM});continue`;
  const pairOp = (tab: string) => {
    let s =
      `local _x=_a%4294967296;if _x<0 then _x=_x+4294967296 end;` +
      `local _y=_b%4294967296;if _y<0 then _y=_y+4294967296 end;` +
      `local _r=0;local _p=1;`;
    for (let bi = 0; bi < 4; bi++) {
      s +=
        `do local _xa=_x%256;local _xb=_y%256;` +
        `_r=_r+(${tab}[((_xa//16)%16)*16+((_xb//16)%16)+1]*16+${tab}[(_xa%16)*16+(_xb%16)+1])*_p;end;`;
      if (bi < 3) s += `_x=_x//256;_y=_y//256;_p=_p*256;`;
    }
    return s;
  };

  type H = [number, string];
  const HND: H[] = [
    [Op.NOP, `continue`],
    [Op.PUSH_NIL, `${push("nil")}continue`],
    [Op.PUSH_TRUE, `${push("true")}continue`],
    [Op.PUSH_FALSE, `${push("false")}continue`],
    [Op.PUSH_K, `${nxt("_g")}${push(`${K}[_g]`)}continue`],
    [Op.LOAD_L, `${nxt("_g")}local _bx=${boxes}[_g];${push(`(if _bx then _bx[1] else ${L}[_g])`)}continue`],
    [Op.STORE_L, `${nxt("_g")}${pop("_v")}local _bx=${boxes}[_g];if _bx then _bx[1]=_v else ${L}[_g]=_v end;continue`],
    [Op.LOAD_G, `${nxt("_g")}local _nm=${K}[_g];if ${I.selfn}(_nm) then ${push(E)} elseif (_tyOK and type(${E})=="table") or (not _tyOK and _istbl(${E})) then ${push(`${E}[_nm]`)} else ${push("nil")} end;continue`],
    [Op.STORE_G, `${nxt("_g")}local _nm=${K}[_g];${pop("_v")}if ((_tyOK and type(${E})=="table") or (not _tyOK and _istbl(${E}))) and not ${I.selfn}(_nm) then ${E}[_nm]=_v end;continue`],
    [Op.ADD, `${pop("_b")}${pop("_a")}${push("_a+_b")}continue`],
    [Op.SUB, `${pop("_b")}${pop("_a")}${push("_a-_b")}continue`],
    [Op.MUL, `${pop("_b")}${pop("_a")}${push("_a*_b")}continue`],
    [Op.DIV, `${pop("_b")}${pop("_a")}${push("_a/_b")}continue`],
    [Op.MOD, `${pop("_b")}${pop("_a")}${push("_a%_b")}continue`],
    [Op.POW, `${pop("_b")}${pop("_a")}${push("_a^_b")}continue`],
    [Op.CONCAT, `${pop("_b")}${pop("_a")}${push(`${ts}(_a)..${ts}(_b)`)}continue`],
    [Op.EQ, `${pop("_b")}${pop("_a")}${push("_a==_b")}continue`],
    [Op.NE, `${pop("_b")}${pop("_a")}${push("_a~=_b")}continue`],
    [Op.LT, `${pop("_b")}${pop("_a")}${push("_a<_b")}continue`],
    [Op.LE, `${pop("_b")}${pop("_a")}${push("_a<=_b")}continue`],
    [Op.GT, `${pop("_b")}${pop("_a")}${push("_a>_b")}continue`],
    [Op.GE, `${pop("_b")}${pop("_a")}${push("_a>=_b")}continue`],
    [Op.AND, `${pop("_b")}${pop("_a")}${push("(if _a then _b else _a)")}continue`],
    [Op.OR, `${pop("_b")}${pop("_a")}${push("(if _a then _a else _b)")}continue`],
    [Op.NOT, `${pop("_a")}${push("not _a")}continue`],
    [Op.UNM, `${pop("_a")}${push("-_a")}continue`],
    [Op.LEN, `${pop("_a")}${push("#_a")}continue`],
    [Op.IDIV, `${pop("_b")}${pop("_a")}${push("_a//_b")}continue`],
    [Op.NEW_TABLE, `${push("{}")}continue`],
    [Op.GET_TABLE, `${pop("_k")}${pop("_t")}${push("_t[_k]")}continue`],
    [Op.SET_TABLE, `${pop("_v")}${pop("_k")}${pop("_t")}_t[_k]=_v;continue`],
    [Op.DUP, `${sp}+=1;${st}[${sp}]=${st}[${sp}-1];continue`],
    [Op.SWAP, `${pop("_b")}${pop("_a")}${push("_b")}${push("_a")}continue`],
    [Op.POP, `${nxt("_g")}while _g>0 do ${drop()}_g-=1 end;continue`],
    [Op.PUSH_NILS, `${nxt("_g")}while _g>0 do ${push("nil")}_g-=1 end;continue`],
    [Op.JMP, jmp],
    [Op.JMP_F, `${nxt("_g")}${pop("_v")}if not _v then ${pc}=_g end;continue`],
    [Op.CALL, `${nxt("_n")}` +
      `if _n==0 then ${pop("_f")}${push("_f()")}continue end;` +
      `if _n==1 then ${pop("_a")}${pop("_f")}${push("_f(_a)")}continue end;` +
      `if _n==2 then ${pop("_b")}${pop("_a")}${pop("_f")}${push("_f(_a,_b)")}continue end;` +
      `if _n==3 then ${pop("_c")}${pop("_b")}${pop("_a")}${pop("_f")}${push("_f(_a,_b,_c)")}continue end;` +
      `local _ar={};local _j=_n;while _j>0 do _ar[_j]=${st}[${sp}];${drop()}_j-=1 end;${pop("_f")}${push(`_f(${unpack}(_ar,1,_n))`)}continue`],
    [Op.TAILCALL, `${nxt("_n")}local _ar={};local _j=_n;while _j>0 do _ar[_j]=${st}[${sp}];${drop()}_j-=1 end;${pop("_f")}return _f(${unpack}(_ar,1,_n))`],
    [Op.RETURN, `${nxt("_g")}if _g==0 then return end;if _g<0 then return ${unpack}(${st},1,${sp}) end;local _rr={};local _k=_g;while _k>0 do _rr[_k]=${st}[${sp}];${drop()}_k-=1 end;return ${unpack}(_rr,1,_g)`],
    [Op.LOAD_UPVAL, `${nxt("_g")}local _bx=${uv}[_g];${push("(if _bx then _bx[1] else nil)")}continue`],
    [Op.STORE_UPVAL, `${nxt("_g")}${pop("_v")}local _bx=${uv}[_g];if _bx then _bx[1]=_v end;continue`],
    [Op.LOAD_VARARG, `${nxt("_g")}if _g<0 then local _i=1;while _i<=(${va}.n or 0) do ${push(`${va}[_i]`)}_i+=1 end;else local _i=1;while _i<=_g do ${push(`${va}[_i]`)}_i+=1 end end;continue`],
    [Op.CONCAT_MULTI, `${nxt("_g")}local _p={};while _g>0 do _p[_g]=${ts}(${st}[${sp}]);${drop()}_g-=1 end;${push(`${I.T}.concat(_p)`)}continue`],
    [Op.MARK, `${msp}+=1;${marks}[${msp}]=${sp};continue`],
    [Op.CLOSE_UPVAL, `${nxt("_g")}${boxes}[_g]=nil;continue`],
    [Op.FORPREP, jmp],
    [Op.FORLOOP, jmp],
    [Op.ITER_PREP, `${pc}+=3;continue`],
    [Op.NAMECALL, `${nxt("_g")}${pop("_obj")}local _nm=${K}[_g];${push("_obj")}${push("_obj[_nm]")}continue`],
    [Op.BIT, `${nxt("_k")}${pop("_b")}` +
      `if _k==${bn} then local _x=_b%4294967296;if _x<0 then _x=_x+4294967296 end;${push("4294967295-_x")}continue end;` +
      `${pop("_a")}` +
      `if _k==${ba} then ${pairOp("_na")}${push("_r")}continue end;` +
      `if _k==${bo} then ${pairOp("_no")}${push("_r")}continue end;` +
      `if _k==${bx2} then ${pairOp("_xt")}${push("_r")}continue end;` +
      `if _k==${bs} then local _x=_a%4294967296;if _x<0 then _x=_x+4294967296 end;local _n=_b%4294967296;if _n<0 then _n=_n+4294967296 end;_n=_n%32;if _n==0 then ${push("_x")} else ${push("(_x%_p2[33-_n])*_p2[_n+1]")} end;continue end;` +
      `if _k==${brs} then local _x=_a%4294967296;if _x<0 then _x=_x+4294967296 end;local _n=_b%4294967296;if _n<0 then _n=_n+4294967296 end;_n=_n%32;if _n==0 then ${push("_x")} else ${push("_x//_p2[_n+1]")} end;continue end;` +
      `if _k==${bl} then local _x=_a%4294967296;if _x<0 then _x=_x+4294967296 end;local _n=_b%4294967296;if _n<0 then _n=_n+4294967296 end;_n=_n%32;if _n==0 then ${push("_x")} else ${push("(_x%_p2[33-_n])*_p2[_n+1]+_x//_p2[33-_n]")} end;continue end;` +
      `if _k==${bR} then local _x=_a%4294967296;if _x<0 then _x=_x+4294967296 end;local _n=_b%4294967296;if _n<0 then _n=_n+4294967296 end;_n=_n%32;if _n==0 then ${push("_x")} else ${push("(_x%_p2[_n+1])*_p2[33-_n]+_x//_p2[_n+1]")} end;continue end;` +
      `${push("_a")}continue`],
  ];

  const callMulti =
    `${nxt("_n")}${nxt("_nr")}if _n<0 then _n=0 end;` +
    `local _ar={};local _j=_n;while _j>0 do _ar[_j]=${st}[${sp}];${drop()}_j-=1 end;${pop("_f")}` +
    `local _r=${pack}(_f(${unpack}(_ar,1,_n)));` +
    `if _nr<0 then local _i=1;while _i<=_r.n do ${push("_r[_i]")}_i+=1 end;` +
    `else local _i=1;while _i<=_nr do ${push("_r[_i]")}_i+=1 end end;continue`;

  const callDyn =
    `${nxt("_nr")}local _base=0;if ${msp}>0 then _base=${marks}[${msp}];${msp}-=1 end;` +
    `local _tot=${sp}-_base-1;if _tot<0 then _tot=0 end;` +
    `local _ar={};local _j=_tot;while _j>0 do _ar[_j]=${st}[${sp}];${drop()}_j-=1 end;${pop("_f")}` +
    `local _r=${pack}(_f(${unpack}(_ar,1,_tot)));` +
    `if _nr<0 then local _i=1;while _i<=_r.n do ${push("_r[_i]")}_i+=1 end;` +
    `else local _i=1;while _i<=_nr do ${push("_r[_i]")}_i+=1 end end;continue`;

  const setList =
    `${nxt("_si")}local _base=0;if ${msp}>0 then _base=${marks}[${msp}];${msp}-=1 end;` +
    `local _tb=${st}[_base];local _nv=${sp}-_base;local _i=0;` +
    `while _i<_nv do _tb[_si+_i]=${st}[_base+1+_i];_i+=1 end;${sp}=_base;continue`;

  const closure =
    `${nxt("_g")}local _sub=${P}[_g-1];local _cuv={};local _uvs=_sub[6];local _ui=0;` +
    `while _uvs[_ui] do local _e=_uvs[_ui];` +
    `if _e[1]==1 then if not ${boxes}[_e[2]] then ${boxes}[_e[2]]={${L}[_e[2]]} end;_cuv[_ui]=${boxes}[_e[2]] else _cuv[_ui]=${uv}[_e[2]] or {nil} end;` +
    `_ui+=1 end;` +
    `local _np=_sub[4];` +
    `${push(`function(...) local _A=${pack}(...);local _nL={};local _i=0;while _i<_np do _nL[_i]=_A[_i+1];_i+=1 end;local _nva={};local _k=1;local _j=_np+1;while _j<=_A.n do _nva[_k]=_A[_j];_k+=1;_j+=1 end;return ${run}(_sub,_nL,_cuv,_nva) end`)}continue`;

  HND.push([Op.CALL_MULTI, callMulti]);
  HND.push([Op.CALL_DYNAMIC, callDyn]);
  HND.push([Op.SETLIST, setList]);
  HND.push([Op.CLOSURE, closure]);
  HND.push([Op.PCALL, `${nxt("_g")}continue`]);
  HND.push([Op.XPCALL, `${nxt("_g")}continue`]);
  HND.push([Op.TFOR, `${nxt("_a")}${nxt("_b")}continue`]);
  HND.push([Op.UNPACK_NUM, `${nxt("_g")}${push(`${I.up}(${K}[_g])`)}continue`]);

  for (let i = HND.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const t = HND[i]!;
    HND[i] = HND[j]!;
    HND[j] = t;
  }

  const leaves: { wire: number; body: string }[] = [];
  for (const [opc, body] of HND) {
    for (const w of wiresOf(sh, opc)) leaves.push({ wire: w, body });
  }
  const fakeBody = [
    `continue`,
    `do continue end`,
    `if false then continue end;continue`,
    `do local _zq=0;continue end`,
  ];
  for (const w of sh.decoy) {
    leaves.push({ wire: w, body: fakeBody[Math.floor(rng() * fakeBody.length)]! });
  }
  leaves.sort((a, b) => a.wire - b.wire);

  const tree = (arr: { wire: number; body: string }[]): string => {
    if (arr.length === 0) return `continue`;
    if (arr.length === 1) {
      const L = arr[0]!;
      return `if ${op}==${L.wire} then ${L.body} end;continue`;
    }
    const mid = Math.floor(arr.length / 2);
    const pivot = arr[mid]!.wire;
    const left = arr.filter((x) => x.wire < pivot);
    const right = arr.filter((x) => x.wire >= pivot);
    if (left.length === 0 || right.length === 0) {
      let s = "";
      for (const L of arr) s += `if ${op}==${L.wire} then ${L.body} end;`;
      return s + `continue`;
    }
    return `if ${op}<${pivot} then ${tree(left)} else ${tree(right)} end;`;
  };

  const resolves = (arr: { wire: number; body: string }[], w: number): string | null => {
    if (arr.length === 0) return null;
    if (arr.length === 1) return arr[0]!.wire === w ? arr[0]!.body : null;
    const mid = Math.floor(arr.length / 2);
    const pivot = arr[mid]!.wire;
    const left = arr.filter((x) => x.wire < pivot);
    const right = arr.filter((x) => x.wire >= pivot);
    if (left.length === 0 || right.length === 0) return arr.find((x) => x.wire === w)?.body ?? null;
    return w < pivot ? resolves(left, w) : resolves(right, w);
  };
  for (const L of leaves) {
    if (resolves(leaves, L.wire) !== L.body) throw new Error("aether dispatch miss " + L.wire);
  }

  return peel + tree(leaves);
}

export function wrapAetherStack(inner: string, rng: AetherRng): string {
  const used = new Set<string>([
    "end", "and", "or", "not", "do", "if", "function", "return", "local",
    "then", "else", "elseif", "while", "for", "in", "repeat", "until",
    "break", "continue", "type", "export", "true", "false", "nil",
    "number", "string", "boolean", "any", "never", "unknown", "table",
    "tostring", "tonumber", "unpack", "pack", "select",
    "_a", "_b", "_r", "_p", "_k", "_x", "_y", "_z", "_c", "_d", "_e",
    "_t", "_q", "_s", "_rot", "_cs", "_j", "_f", "_n", "_m", "_u", "_w",
    "_g", "_v", "_nL", "_nva", "_A", "_sub", "_cuv", "_uvs", "_ui", "_np",
    "_ar", "_rr", "_tot", "_base", "_nr", "_tb", "_nv", "_si", "_nm",
    "_obj", "_nrets",
    "_u8", "_u32", "_i32", "_var", "_str", "_rd", "_nK", "_KK", "_ii",
    "_tag", "_nC", "_cc", "_nP", "_PP", "_np", "_hv", "_nu", "_uv",
    "_is", "_ix", "_nn", "_jj", "_bb", "_lo", "_hi", "_sc",
    "_fl", "_off", "_len", "_st", "_src",
    "_wipe", "_nm", "_gf", "_ok", "_r0", "_bad", "_try", "_s4", "_xt",
    "_na", "_no", "_pair", "_u32", "_p2", "_sc", "_rv", "_rn", "_nL", "_yc",
    "_rg", "_rs", "_gmt", "_pcf", "_istbl", "_rich", "_fixE", "_env4", "_tyOK",
    "_strOK", "_gunp", "_ct", "_hasb",
    "_a", "_ac", "_ar", "_at", "_b", "_bad", "_base", "_bb", "_bx", "_bytes", "_c", "_c0", "_c1", "_c2", "_c3", "_cc", "_cs", "_ct", "_cuv", "_d", "_e", "_emit", "_env4", "_f", "_fl", "_g", "_gf", "_gmt", "_gunp", "_h", "_hasb", "_hi", "_hv", "_i", "_i32", "_ii", "_is", "_istbl", "_ix", "_j", "_jj", "_k", "_k0", "_k1", "_k2", "_k3", "_ks", "_kv", "_len", "_lit", "_lo", "_lzc", "_m", "_mt", "_n", "_na", "_need", "_nm", "_nn", "_no", "_np", "_nr", "_nrets", "_nu", "_nv", "_nva", "_o", "_o1", "_o2", "_o3", "_obj", "_off", "_ok", "_op", "_p", "_p2", "_pair", "_pcf", "_q", "_r", "_r0", "_r1", "_r2", "_r3", "_rd", "_read", "_rg", "_rich", "_rn", "_rot", "_rr", "_rs", "_rv", "_s", "_s1", "_s2", "_s3", "_s4", "_sc", "_si", "_src", "_st", "_steps", "_str", "_sub", "_t", "_tag", "_tb", "_tl", "_tot", "_tr", "_try", "_tw", "_u", "_u32", "_u8", "_ui", "_unstr", "_uv", "_uvs", "_v", "_var", "_w", "_wipe", "_x", "_xa", "_xb", "_xt", "_y", "_yb", "_ybc", "_yc", "_yd", "_z", "_zq",
  ]);

  const bitPerm = [0, 1, 2, 3, 4, 5, 6, 7];
  for (let bi = bitPerm.length - 1; bi > 0; bi--) {
    const bj = Math.floor(rng() * (bi + 1));
    const bt = bitPerm[bi]!;
    bitPerm[bi] = bitPerm[bj]!;
    bitPerm[bj] = bt;
  }
  setAetherBitPerm(bitPerm);
  const compiled = tryCompile(inner);
  if (compiled.err) {
    console.error(`[Aether] compile failed: ${compiled.err}`);
  }
  const chunk = compiled.err
    ? compileFallback(inner)
    : compiled.chunk;

  const key = createAetherKey(rng);
  const sh = createAetherShuffle(rng);
  const built = buildAetherImage(chunk, sh, rng, key);
  const enc = built.enc;
  const mac = built.mac;
  const imageKey = built.xorKey;
  const b85 = base85Encode(Uint8Array.from(enc));

  const I: Record<string, string> = {
    E: ident(rng, used, 2),
    st: ident(rng, used, 2),
    pc: ident(rng, used, 2),
    sp: ident(rng, used, 2),
    op: ident(rng, used, 2),
    bx: ident(rng, used, 2),
    rl: ident(rng, used, 2),
    rr: ident(rng, used, 2),
    mem: ident(rng, used, 2),
    blob: ident(rng, used, 2),
    ks: ident(rng, used, 2),
    prev: ident(rng, used, 2),
    i: ident(rng, used, 2),
    a85t: ident(rng, used, 2),
    raw: ident(rng, used, 2),
    n: ident(rng, used, 2),
    v: ident(rng, used, 2),
    j: ident(rng, used, 2),
    ch: ident(rng, used, 2),
    cs: ident(rng, used, 2),
    cmap: ident(rng, used, 2),
    run: ident(rng, used, 2),
    code: ident(rng, used, 2),
    K: ident(rng, used, 2),
    P: ident(rng, used, 2),
    pack: ident(rng, used, 2),
    unpack: ident(rng, used, 2),
    ts: ident(rng, used, 2),
    tn: ident(rng, used, 2),
    gl: ident(rng, used, 2),
    sl: ident(rng, used, 2),
    box: ident(rng, used, 2),
    push: ident(rng, used, 2),
    pop: ident(rng, used, 2),
    marks: ident(rng, used, 2),
    msp: ident(rng, used, 2),
    boxes: ident(rng, used, 2),
    uv: ident(rng, used, 2),
    L: ident(rng, used, 2),
    va: ident(rng, used, 2),
    xorKey: ident(rng, used, 2),
    off: ident(rng, used, 2),
    proto: ident(rng, used, 2),
    word: ident(rng, used, 2),
    nxt: ident(rng, used, 2),
    konst: ident(rng, used, 2),
    selfn: ident(rng, used, 2),
    mk: ident(rng, used, 2),
    decoy: ident(rng, used, 2),
    str: ident(rng, used, 2),
    macv: ident(rng, used, 2),
    wipe: ident(rng, used, 2),
    T: ident(rng, used, 2),
    nC: ident(rng, used, 2),
    u8: ident(rng, used, 2),
    u32: ident(rng, used, 2),
    i32: ident(rng, used, 2),
    rvar: ident(rng, used, 2),
    rstr: ident(rng, used, 2),
    rd: ident(rng, used, 2),
    lz: ident(rng, used, 2),
    k0: ident(rng, used, 2),
    k1: ident(rng, used, 2),
    k2: ident(rng, used, 2),
    k3: ident(rng, used, 2),
    p0: ident(rng, used, 2),
    p1: ident(rng, used, 2),
    p2: ident(rng, used, 2),
    camo: ident(rng, used, 2),
    inv: ident(rng, used, 2),
    yc: ident(rng, used, 2),
    tw: ident(rng, used, 2),
    up: ident(rng, used, 2),
  };

  const canary = [
    (depthWord(44) ^ key.s0) & 255,
    (depthWord(45) ^ key.s1) & 255,
    (depthWord(46) ^ key.s2) & 255,
    (depthWord(47) ^ key.s3) & 255,
  ];

  const alpha = a85Alphabet();
  const alphaLit = alpha.replace(/\\/g, "\\\\").replace(/"/g, '\\"');

  let decoy = "";
  for (let di = 0; di < 72; di++) decoy += alpha[Math.floor(rng() * alpha.length)]!;

  const cut1 = Math.floor(b85.length / 3);
  const cut2 = Math.floor((b85.length * 2) / 3);
  const slices = [b85.slice(0, cut1), b85.slice(cut1, cut2), b85.slice(cut2)];
  const partIds = [I.p0!, I.p1!, I.p2!];
  const emitOrder = [0, 1, 2];
  for (let si = 2; si > 0; si--) {
    const sj = Math.floor(rng() * (si + 1));
    const tmp = emitOrder[si]!;
    emitOrder[si] = emitOrder[sj]!;
    emitOrder[sj] = tmp;
  }
  let sliceDecls = "";
  for (const idx of emitOrder) {
    sliceDecls += `local ${partIds[idx]}=${longBracket(slices[idx]!)};`;
  }
  sliceDecls += `local ${I.decoy}=${longBracket(decoy)};${I.decoy}=nil;`;
  sliceDecls += `local ${I.blob}=${partIds[0]}..${partIds[1]}..${partIds[2]};`;
  sliceDecls += `${partIds[0]}=nil;${partIds[1]}=nil;${partIds[2]}=nil;`;

  const hk0 = hideByte(key.s0, rng);
  const hk1 = hideByte(key.s1, rng);
  const hk2 = hideByte(key.s2, rng);
  const hk3 = hideByte(key.s3, rng);
  const macHi = Math.floor(mac / 65536);
  const macLo = mac % 65536;

  const immK = 3 + Math.floor(rng() * 29);
  const immM = 257 + Math.floor(rng() * 3000);
  const immLie = ident(rng, used, 2);
  const immK2 = 5 + Math.floor(rng() * 50);
  const immM2 = 300 + Math.floor(rng() * 5000);
  const immLieMod = 65521 + Math.floor(rng() * 1000);
  const yieldEvery = 12288 + Math.floor(rng() * 16384);
  const camoMix = 1 + Math.floor(rng() * 47);
  const invMix = 1 + Math.floor(rng() * 47);
  const dispatch = emitDispatch(I, sh, rng, bitPerm, immK, immM);
  const argcMask = 1 + Math.floor(rng() * 254);
  const argcByWire = new Array<number>(64).fill(0);
  for (let opi = 0; opi < OP_ARGS.length; opi++) {
    for (const w of wiresOf(sh, opi)) argcByWire[w] = OP_ARGS[opi] ?? 0;
  }
  const argcLit = argcByWire.map((n) => (n ^ argcMask) & 255).join(",");
  const camo = shuffleBytes(rng);
  const camoLit = camo.perm.map((b, i) => (b ^ imageKey ^ ((i * camoMix) & 255)) & 255).join(",");
  const invLit = camo.inv.map((b, i) => (b ^ imageKey ^ ((i * invMix) & 255)) & 255).join(",");
  const nSeal = 1 + Math.floor(rng() * 15);

  const src =
    `return(function(...)` +
    sliceDecls +
    `local ${I.str}=string;local ${I.T}=table;local ${I.ts}=tostring;local ${I.tn}=tonumber;` +
    `local _rg=rawget;local _rs=rawset;local _gmt=getmetatable;local _pcf=pcall;local _gunp=unpack;` +
    `local function _istbl(_v) if _v==nil then return false end;local _ok=_pcf(_rg,_v,1);return _ok end;` +
    `if not _istbl(${I.str}) or _rg(${I.str},"byte")==nil or _rg(${I.str},"char")==nil then ` +
    `if _gmt~=nil then local _ok,_mt=_pcf(_gmt,"");` +
    `if _ok and _istbl(_mt) then local _ix=_rg(_mt,"__index");` +
    `if _istbl(_ix) and _rg(_ix,"byte")~=nil and _rg(_ix,"char")~=nil then ${I.str}=_ix end end end end;` +
    `local _strOK=_istbl(${I.str}) and _rg(${I.str},"byte")~=nil and _rg(${I.str},"char")~=nil;` +
    `local ${I.pack};local ${I.unpack};` +
    `if _istbl(${I.T}) and _rg(${I.T},"pack")~=nil then ${I.pack}=_rg(${I.T},"pack") else ${I.pack}=function(...)local _t={...};_t.n=select("#",...);return _t end end;` +
    `if _istbl(${I.T}) and _rg(${I.T},"unpack")~=nil then ${I.unpack}=_rg(${I.T},"unpack") elseif _gunp~=nil then ${I.unpack}=_gunp else ${I.unpack}=function(_t,_i)return _t[_i or 1] end end;` +
    `if not _istbl(${I.T}) or _rg(${I.T},"concat")==nil then local _ct={};` +
    `function _ct.concat(_t) local _s="";local _i=1;local _v=_t[_i];while _v~=nil do _s=_s.._v;_i+=1;_v=_t[_i] end;return _s end;` +
    `if not _istbl(${I.T}) then ${I.T}=_ct else _rs(${I.T},"concat",_ct.concat) end end;` +
    `local ${I.k0}=${hk0};local ${I.k1}=${hk1};local ${I.k2}=${hk2};local ${I.k3}=${hk3};` +
    `local _tyOK=false;do local _o1,_r1=_pcf(type,"");local _o2,_r2=_pcf(type,0);local _o3,_r3=_pcf(type,{});` +
    `if _o1 and _o2 and _o3 and _r1=="string" and _r2=="number" and _r3=="table" then _tyOK=true end end;` +
    (process.env.EP_AETHER_TRACE === "1"
      ? `local function _tr(_m) print("[AETHER]",_m) end;`
      : `local function _tr(_m) end;`) +
    `_tr("boot");` +
    `local _ybc=0;local function _yb() _ybc=_ybc+1;if _ybc<2048 then return end;_ybc=0;local _yd=false;` +
    `if _tyOK then if type(task)=="table" then local _tw=task.wait;if type(_tw)=="function" then _tw(0);_yd=true end end;` +
    `if not _yd and type(wait)=="function" then wait(0) end else if task~=nil then local _tw=task.wait;` +
    `if _tw~=nil then _tw(0);_yd=true end end;if not _yd and wait~=nil then wait(0) end end end;` +
    `local ${I.E}=nil;local _gf=getfenv;` +
    `local function _rich(_e) if not _istbl(_e) then return false end;` +
    `if _rg(_e,"string")~=nil or _rg(_e,"print")~=nil or _rg(_e,"game")~=nil or _rg(_e,"table")~=nil then return true end;return false end;` +
    `if _gf~=nil then local _ok,_r0=_pcf(_gf);if _ok and _rich(_r0) then ${I.E}=_r0 end;` +
    `if not _istbl(${I.E}) then _ok,_r0=_pcf(_gf,0);if _ok and _rich(_r0) then ${I.E}=_r0 end end end;` +
    `if not _istbl(${I.E}) then local _try=_ENV;if _rich(_try) then ${I.E}=_try end end;` +
    `if not _istbl(${I.E}) then ${I.E}={` +
    `string=${I.str},table=${I.T},tostring=${I.ts},tonumber=${I.tn},` +
    `math=math,bit32=bit32,coroutine=coroutine,utf8=utf8,os=os,` +
    `print=print,warn=warn,assert=assert,type=type,typeof=typeof,pcall=_pcf,xpcall=xpcall,` +
    `select=select,next=next,pairs=pairs,ipairs=ipairs,unpack=_gunp,` +
    `rawget=_rg,rawset=_rs,rawequal=rawequal,` +
    `setmetatable=setmetatable,getmetatable=_gmt,require=require,` +
    `collectgarbage=collectgarbage,error=error,` +
    `game=game,workspace=workspace,script=script,shared=shared,` +
    `Enum=Enum,task=task,tick=tick,time=time,wait=wait,Instance=Instance,getfenv=_gf,` +
    ROBLOX_EXTRA.map((n) => `${n}=${n}`).join(",") +
    `} end;` +
    `local function _fixE() if not _istbl(${I.E}) then return end;` +
    `local _s=_rg(${I.E},"string");` +
    `if not (_istbl(_s) and _rg(_s,"byte")~=nil and _rg(_s,"char")~=nil) and _strOK then _rs(${I.E},"string",${I.str}) end;` +
    `local _tl=_rg(${I.E},"table");` +
    `if (not _istbl(_tl) or _rg(_tl,"concat")==nil) and _istbl(${I.T}) and _rg(${I.T},"concat")~=nil then _rs(${I.E},"table",${I.T}) end;` +
    `local function _need(_k,_v) if _v==nil then return end;if _rg(${I.E},_k)==nil then _rs(${I.E},_k,_v) end end;` +
    `_need("type",type);_need("typeof",typeof);_need("pcall",_pcf);_need("xpcall",xpcall);` +
    `_need("rawget",_rg);_need("rawset",_rs);_need("rawequal",rawequal);` +
    `_need("getmetatable",_gmt);_need("setmetatable",setmetatable);_need("getfenv",_gf);` +
    `_need("tostring",${I.ts});_need("tonumber",${I.tn});_need("select",select);` +
    `_need("next",next);_need("pairs",pairs);_need("ipairs",ipairs);` +
    `_need("assert",assert);_need("error",error);_need("unpack",_gunp);` +
    `_need("print",print);_need("warn",warn);` +
    ROBLOX_EXTRA.map((n) => `_need("${n}",${n});`).join("") +
    `end;` +
    `_pcf(_fixE);` +
    `local function _env4(_s,_b) return #_s==4 and _b(_s,1)==95 and _b(_s,2)==69 and _b(_s,3)==78 and _b(_s,4)==86 end;` +
    `local function ${I.selfn}(_s) if _s==nil or not _strOK then return false end;local _b=_rg(${I.str},"byte");if _b==nil then return false end;` +
    `if _tyOK then if type(_s)~="string" then return false end;return _env4(_s,_b) end;` +
    `local _ok,_r=_pcf(_env4,_s,_b);return _ok and _r==true end;` +
    `local _xt={${Array.from({ length: 256 }, (_, i) => ((i >> 4) ^ (i & 15))).join(",")}};` +
    `local function ${I.bx}(_a,_b) _a=_a%256;_b=_b%256;` +
    `local _lo=_xt[(_a%16)*16+(_b%16)+1];local _hi=_xt[(_a//16)*16+(_b//16)+1];return _hi*16+_lo end;` +
    `local _na={${nibbleLit("and", nSeal)}};local _no={${nibbleLit("or", nSeal)}};` +
    `do local _i=1;while _i<=256 do _na[_i]=_xt[_na[_i]*16+${nSeal}+1];_no[_i]=_xt[_no[_i]*16+${nSeal}+1];_i+=1 end end;` +
    `local function _u32(x) x=x%4294967296;if x<0 then x=x+4294967296 end;return x end;` +
    `local _p2={1,2,4,8,16,32,64,128,256,512,1024,2048,4096,8192,16384,32768,65536,131072,262144,524288,1048576,2097152,4194304,8388608,16777216,33554432,67108864,134217728,268435456,536870912,1073741824,2147483648};` +
    `local function _pair(_a,_b,_t) _a=_u32(_a);_b=_u32(_b);local _r,_p=0,1;local _k=1;` +
    `while _k<=4 do local _xa,_xb=_a%256,_b%256;` +
    `local _lo=_t[(_xa%16)*16+(_xb%16)+1];local _hi=_t[((_xa//16)%16)*16+((_xb//16)%16)+1];` +
    `_r=_r+(_hi*16+_lo)*_p;_a=_a//256;_b=_b//256;_p=_p*256;_k+=1 end;return _r end;` +
    `local function _sc(_n) _n=_u32(_n);return (_n//1)%32 end;` +
    `local ${I.camo}={${camoLit}};local ${I.inv}={${invLit}};` +
    `local ${immLie}=(${immK2}*${immM}+${immM2})%${immLieMod};` +
    `local function ${I.rl}(_b,_r) _r=_r%8;if _r==0 then return _b end;` +
    `local _p=1;local _k=0;while _k<_r do _p+=_p;_k+=1 end;` +
    `local _q=1;_k=0;local _s=8-_r;while _k<_s do _q+=_q;_k+=1 end;` +
    `return (_b*_p)%256+_b//_q end;` +
    `local function ${I.rr}(_b,_r) _r=_r%8;if _r==0 then return _b end;return ${I.rl}(_b,8-_r) end;` +
    `local function ${I.wipe}(_t) if type(_t)~="table" then return end;local _i=1;local _n=#_t;while _i<=_n do _t[_i]=nil;_i+=1 end end;` +
    `local ${I.a85t}={};do local ${I.cs}="${alphaLit}";local _j=1;while _j<=#${I.cs} do ${I.a85t}[${I.cs}:sub(_j,_j)]=_j-1;_j+=1 end end;` +
    `local ${I.cmap}={};do local _i=0;local _sc=nil;if _strOK then _sc=_rg(${I.str},"char") end;if _sc~=nil then while _i<256 do ${I.cmap}[_i]=_sc(_i);_i+=1 end end end;` +
    `_tr("a85_start #"..#${I.blob});` +
    `local ${I.raw}={};do local ${I.i}=1;local ${I.n}=#${I.blob};` +
    `while ${I.i}<=${I.n} do _yb();` +
    `local ${I.ch}=${I.blob}:sub(${I.i},${I.i});` +
    `if ${I.ch}=="z" then ` +
    `local _z=0;while _z<4 do ${I.raw}[#${I.raw}+1]=0;_z+=1 end;${I.i}+=1;continue end;` +
    `if ${I.i}+4>${I.n} then break end;` +
    `local ${I.v}=0;local ${I.j}=0;while ${I.j}<5 do ` +
    `local _c=${I.blob}:sub(${I.i}+${I.j},${I.i}+${I.j});local _d=${I.a85t}[_c];` +
    `if _d==nil then _d=0 end;${I.v}=${I.v}*85+_d;${I.j}+=1 end;` +
    `${I.raw}[#${I.raw}+1]=${I.v}//16777216%256;${I.raw}[#${I.raw}+1]=${I.v}//65536%256;` +
    `${I.raw}[#${I.raw}+1]=${I.v}//256%256;${I.raw}[#${I.raw}+1]=${I.v}%256;` +
    `${I.i}+=5 end end;while #${I.raw}>${enc.length} do ${I.raw}[#${I.raw}]=nil end;${I.blob}=nil;` +
    `_tr("a85_done raw="..#${I.raw});` +
    `local ${I.macv}=2166136261;` +
    `local function ${I.lz}(_read) local _o={};local _h={};local _lzc=0;` +
    `local function _emit(_b) local _i=#_o+1;_h[_i]=_b%256;` +
    `${I.macv}=(${I.macv}+(_b%256)*131+(${I.macv}%251)*17)%4294967296;` +
    `local _ks=(${I.k0}+_i*${I.k1}+${I.k2})%256;_o[_i]=${I.bx}(_b%256,_ks) end;` +
    `while true do _yb();_lzc+=1;if _lzc>8000000 then error("LZSS_SPIN ".._lzc.." o="..#_o) end;local _fl=_read();if _fl==nil then break end;local _n=0;` +
    `while _n<8 do if _fl%2==1 then local _lit=_read();if _lit==nil then break end;_emit(_lit) else ` +
    `local _lo=_read();if _lo==nil then break end;local _hi=_read();if _hi==nil then break end;` +
    `local _off=_lo+(_hi%16)*256;local _len=(_hi//16)+3;local _st=#_o-_off;local _k=1;` +
    `while _k<=_len do _emit(_h[_st+_k] or 0);_k+=1 end end;` +
    `_fl//=2;_n+=1 end end;` +
    `local _i=1;local _n=#_h;while _i<=_n do _h[_i]=nil;_i+=1 end;return _o end;` +
    `local function ${I.mk}(_read,_k0,_k1,_k2,_k3) local _i=0;local _p=_k0%256;` +
    `return function() local _e=_read();if _e==nil then return nil end;_i+=1;` +
    `local _ks=(_k0+_i*_k1+_k2)%256;local _rot=_ks%7+1;local _b=${I.bx}(_e,_k3);` +
    `_b=(_b-_ks-_p+512)%256;_b=${I.rr}(_b,_rot);_p=_e;return _b end end;` +
    `local ${I.i}=1;local ${I.n}=#${I.raw};` +
    `local function _r0() if ${I.i}>${I.n} then return nil end;local _e=${I.raw}[${I.i}] or 0;${I.i}+=1;return _e end;` +
    `local _s4=${I.mk}(_r0,${I.k3},${I.k0},${I.k1},${I.k2});` +
    `local _s1=${I.mk}(_s4,${I.k2},${I.k3},${I.k0},${I.k1});` +
    `local _s2=${I.mk}(_s1,${I.k1},${I.k2},${I.k3},${I.k0});` +
    `local _s3=${I.mk}(_s2,${I.k0},${I.k1},${I.k2},${I.k3});` +
    `local ${I.mem}=${I.lz}(_s3);${I.wipe}(${I.raw});` +
    `_tr("lz_done mem="..#${I.mem}.." mac="..${I.macv});` +
    `if ${I.macv}~=(${macHi}*65536+${macLo}) then _tr("MAC_FAIL want=${macHi}*65536+${macLo}");${I.wipe}(${I.mem});return end;` +
    `local ${I.off}=1;` +
    `local function ${I.u8}() local _i=${I.off};${I.off}+=1;local _e=${I.mem}[_i] or 0;local _ks=(${I.k0}+_i*${I.k1}+${I.k2})%256;return ${I.bx}(_e,_ks) end;` +
    `local function ${I.u32}() local _a=${I.u8}();local _b=${I.u8}();local _c=${I.u8}();local _d=${I.u8}();return _a+_b*256+_c*65536+_d*16777216 end;` +
    `local function ${I.i32}() local _u=${I.u32}();if _u>=2147483648 then return _u-4294967296 end;return _u end;` +
    `local function ${I.rvar}() local _t=${I.u8}();if _t==254 then return -1 end;if _t==252 then local _lo=${I.u8}();local _hi=${I.u8}();local _u=_lo+_hi*256;if _u>=32768 then return _u-65536 end;return _u end;if _t==253 then return ${I.i32}() end;return _t end;` +
    `local _c0=${I.u8}();local _c1=${I.u8}();local _c2=${I.u8}();local _c3=${I.u8}();` +
    `if _c0~=${canary[0]} or _c1~=${canary[1]} or _c2~=${canary[2]} or _c3~=${canary[3]} then _tr("CANARY_FAIL");${I.wipe}(${I.mem});return end;` +
    `_tr("canary_ok");` +
    `local ${I.xorKey}=${I.u8}();` +
    `do local _i=1;while _i<=256 do _yb();${I.camo}[_i]=${I.bx}(${I.bx}(${I.camo}[_i],${I.xorKey}),((_i-1)*${camoMix})%256);${I.inv}[_i]=${I.bx}(${I.bx}(${I.inv}[_i],${I.xorKey}),((_i-1)*${invMix})%256);_i+=1 end end;` +
    `local function ${I.rstr}() local _nn=${I.u32}();local _o={};local _jj=1;while _jj<=_nn do local _bb=${I.u8}();_o[_jj]=${I.bx}(_bb,(${I.k1}+_jj*${I.k2}+_nn+${I.k3})%256);_jj+=1 end;return _o end;` +
    `local function _unstr(_bytes) local _nn=#_bytes;local _o={};local _jj=1;while _jj<=_nn do local _bb=${I.bx}(_bytes[_jj],(${I.k1}+_jj*${I.k2}+_nn+${I.k3})%256);_o[_jj]=${I.cmap}[_bb];_jj+=1 end;return ${I.T}.concat(_o) end;` +
    `local function ${I.rd}() ` +
    `local _nK=${I.u32}();local _KK={};local _ii=0;while _ii<_nK do _yb();local _tag=${I.u8}();` +
    `if _tag==0 then _KK[_ii]=nil elseif _tag==1 then _KK[_ii]=false elseif _tag==2 then _KK[_ii]=true ` +
    `elseif _tag==3 then _KK[_ii]=${I.i32}() elseif _tag==4 then _KK[_ii]=${I.tn}(_unstr(${I.rstr}())) or 0 else _KK[_ii]=${I.rstr}() end;_ii+=1 end;` +
    `_ii=0;while _ii<_nK do local _kv=_KK[_ii];if (_tyOK and type(_kv)=="table") or (not _tyOK and _istbl(_kv)) then _KK[_ii]=_unstr(_kv) end;_ii+=1 end;` +
    `local _nC=${I.u32}();local _cc={};_ii=0;while _ii<_nC do _yb();_cc[_ii]=${I.rvar}();_ii+=1 end;` +
    `do local _i=0;local _AC={${argcLit}};while _i<_nC do local _n=_cc[_i] or 0;if _n<0 then _n=_n+4294967296 end;local _op=${I.bx}(_n%256,(${I.xorKey}+_i*13)%256);local _u=(_n-(_n%256))+${I.camo}[_op+1];if _u>=2147483648 then _u=_u-4294967296 end;_cc[_i]=_u;local _ac=${I.bx}(_AC[_op+1] or 0,${argcMask});local _j=1;while _j<=_ac do local _at=_i+_j;_cc[_at]=(_cc[_at] or 0)+((_at*${immK}+${I.xorKey})%${immM});_j+=1 end;_i+=1+_ac end end;` +
    `local _nP=${I.u32}();local _PP={};_ii=0;while _ii<_nP do _PP[_ii]=${I.rd}();_ii+=1 end;` +
    `local _np=${I.u8}();local _hv=${I.u8}();local _nu=${I.u8}();local _uv={};_ii=0;` +
    `while _ii<_nu do local _is=${I.u8}();local _ix=${I.u32}();_uv[_ii]={_is,_ix};_ii+=1 end;` +
    `return {_KK,_cc,_PP,_np,_hv,_uv,_nC} end;` +
    `local ${I.proto}=${I.rd}();${I.wipe}(${I.mem});${I.camo}=nil;` +
    `_tr("proto_nC="..tostring(${I.proto}[7]));` +
    emitUnpackFn(I.up!) +
    `local _yc=0;local _steps=0;` +
    `local function ${I.run}(${I.proto},${I.L},${I.uv},${I.va})` +
    `local ${I.K}=${I.proto}[1];local ${I.code}=${I.proto}[2];local ${I.P}=${I.proto}[3];local ${I.nC}=${I.proto}[7];` +
    `local ${I.st}={};local ${I.sp}=0;local ${I.pc}=0;local ${I.marks}={};local ${I.msp}=0;local ${I.boxes}={};` +
    `_tr("run_enter nC="..${I.nC});` +
    `while ${I.pc}<${I.nC} do _yc+=1;_steps+=1;if _yc>=${yieldEvery} then _yc=0;local _yd=false;if _tyOK then if type(task)=="table" then local ${I.tw}=task.wait;if type(${I.tw})=="function" then ${I.tw}(0);_yd=true end end;if not _yd and type(wait)=="function" then wait(0) end else if _istbl(task) then local ${I.tw}=_rg(task,"wait");if ${I.tw}~=nil then ${I.tw}(0);_yd=true end end;if not _yd and wait~=nil then wait(0) end end end;local ${I.op};${dispatch} end;` +
    `_tr("run_exit steps=".._steps.." pc="..${I.pc});end;` +
    `_pcf(_fixE);` +
    `_tr("calling_run");` +
    `return ${I.run}(${I.proto},{},{},${I.pack}(...))` +
    `end)(...)`;

  const out = densifyLuaOneLine(src);
  const stat = countBits(chunk);
  let numK = 0;
  let strK = 0;
  let strBytes = 0;
  let unpacks = 0;
  let newTables = 0;
  let setTables = 0;
  const hist = (c: BytecodeChunk) => {
    for (const k of c.K ?? []) {
      if (typeof k === "number") numK++;
      else if (typeof k === "string") {
        strK++;
        strBytes += k.length;
      }
    }
    const code = c.code ?? [];
    let i = 0;
    while (i < code.length) {
      const op = code[i]!;
      if (op === Op.UNPACK_NUM) unpacks++;
      if (op === Op.NEW_TABLE) newTables++;
      if (op === Op.SET_TABLE) setTables++;
      i += 1 + (OP_ARGS[op] ?? 0);
    }
    for (const p of c.protos ?? []) hist(p);
  };
  hist(chunk);
  console.error(`[Aether] compiled=${compiled.err ? 0 : 1} blob=${b85.length} ship=${out.length} code=${chunk.code.length} K=${chunk.K.length} protos=${stat.protos} ops=${stat.ops} bits=${stat.bits} unpacks=${unpacks} newTbl=${newTables} setTbl=${setTables} numK=${numK} strK=${strK} strB=${strBytes} sealed=1 noType=1 split=1 arx4=1 robloxEnv=1 bitFast=1 opCamo=1 immBias=1 opSeal=1 yield=1 strOnce=1 inlineStk=1 byteSafe=1 polyFake=1 numPack=1${compiled.err ? " err=" + compiled.err : ""}`);
  return out;
}

function countBits(ch: BytecodeChunk): { bits: number; ops: number; protos: number } {
  let bits = 0;
  let ops = 0;
  let protos = 0;
  const walk = (c: BytecodeChunk) => {
    protos++;
    const code = c.code ?? [];
    let i = 0;
    while (i < code.length) {
      const op = code[i]!;
      ops++;
      if (op === Op.BIT) bits++;
      const n = OP_ARGS[op] ?? 0;
      i += 1 + n;
    }
    for (const p of c.protos ?? []) walk(p);
  };
  walk(ch);
  return { bits, ops, protos };
}

function compileFallback(inner: string): BytecodeChunk {
  const src = `return (function(...) ${inner} end)(...)`;
  const { tokens, errors } = lex(src);
  if (!errors.length) {
    const pr = parseWithErrors(tokens);
    if (!pr.errors.length) return compile(pr.ast);
  }
  return {
    K: [null],
    code: [Op.PUSH_NIL, Op.RETURN, 1],
  };
}

export function looksLikeAether(src: string): boolean {
  return /\[=*\[/.test(src) && src.includes("//=") && /continue end/.test(src) && src.includes("if _a then") && !/type _[a-z]+=\{/.test(src);
}
