/**
 * Eternal Prism (EP) — Phase 16 fragment mixer (mill style 2)
 *
 * Domain: frags. Mixer algebra lives in eternal-mill.ts. Mini-VM round
 * key stays here (not mill).
 */

import {
  millKeystream,
  emitMillCall,
  millEncryptBytes,
  millDecryptBytes,
  emitMillBytesDecryptLua,
  type MillStyle,
  type MillKey,
} from "./eternal-mill.js";
import { weaveToMill, type WeaveKey } from "./eternal-weave.js";
import { tideToMill, type TideKey } from "./eternal-tide.js";

export type PrismRng = () => number;

export interface PrismKey {
  p0: number;
  q0: number;
  r0: number;
  oddMul: number;
  rP: number;
  rQ: number;
  rR: number;
  salt: number;
  rounds: number;
  style?: MillStyle;
}

export interface MiniVmProgram {
  code: number[];
  a0: number;
  b0: number;
  oddMul: number;
}

function oddU32(rng: PrismRng): number {
  return (1 + Math.floor(rng() * 0x7ffffffe) * 2) >>> 0;
}

export function prismToMill(key: PrismKey): MillKey {
  return {
    style: key.style ?? 2,
    k0: key.p0,
    k1: key.q0,
    k2: key.r0,
    k3: key.rR,
    oddMul: key.oddMul,
    salt: key.salt,
    rA: key.rP,
    rB: key.rQ,
    rounds: key.rounds,
  };
}

export function millToPrism(m: MillKey): PrismKey {
  return {
    p0: m.k0,
    q0: m.k1,
    r0: m.k2,
    oddMul: m.oddMul,
    rP: m.rA,
    rQ: m.rB,
    rR: m.k3,
    salt: m.salt,
    rounds: m.rounds,
    style: m.style,
  };
}

export function createPrismKey(rng: PrismRng, style: MillStyle = 2): PrismKey {
  const rP = 1 + Math.floor(rng() * 31);
  let rQ = 1 + Math.floor(rng() * 31);
  if (rQ === rP) rQ = (rQ % 31) + 1;
  let rR = 1 + Math.floor(rng() * 31);
  if (rR === rP || rR === rQ) rR = (rR % 31) + 1;
  return {
    p0: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    q0: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    r0: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    oddMul: oddU32(rng),
    rP,
    rQ,
    rR,
    salt: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    rounds: 2 + Math.floor(rng() * 3),
    style,
  };
}

export function prismKeystream(
  idx: number,
  key: PrismKey,
  roundKey = 0
): { kx: number; ky: number; kz: number } {
  const mill = prismToMill({ ...key, salt: (key.salt ^ roundKey) >>> 0 });
  const { kx, ky } = millKeystream(idx, mill);
  return { kx, ky, kz: ky };
}

export function prismEncryptBytes(
  data: number[],
  key: PrismKey,
  idxBase = 0x5200,
  roundKey = 0
): number[] {
  const mill = prismToMill({ ...key, salt: (key.salt ^ roundKey) >>> 0 });
  return millEncryptBytes(data, mill, idxBase);
}

export function prismDecryptBytes(
  enc: number[],
  key: PrismKey,
  idxBase = 0x5200,
  roundKey = 0
): number[] {
  const mill = prismToMill({ ...key, salt: (key.salt ^ roundKey) >>> 0 });
  return millDecryptBytes(enc, mill, idxBase);
}

export function prismRoundtripBytes(
  data: number[],
  key: PrismKey,
  idxBase = 0x5200,
  roundKey = 0
): boolean {
  const enc = prismEncryptBytes(data, key, idxBase, roundKey);
  const dec = prismDecryptBytes(enc, key, idxBase, roundKey);
  if (dec.length !== data.length) return false;
  for (let i = 0; i < data.length; i++) {
    if ((dec[i]! & 0xff) !== (data[i]! & 0xff)) return false;
  }
  return true;
}

export function emitPrismBytesDecryptLua(
  encExpr: string,
  outName: string,
  key: PrismKey,
  idxBase: number,
  roundKeyExpr: string
): string {
  const mill = prismToMill(key);
  const saltExpr = `bit32.bxor(${key.salt},${roundKeyExpr})`;
  return emitMillBytesDecryptLua(encExpr, outName, mill, idxBase, saltExpr);
}

export const MiniOp = {
  NOP: 0,
  LOAD: 1,
  ADD: 2,
  XOR: 3,
  ROL: 4,
  MIX: 5,
  RET: 6,
};

export function createMiniVmProgram(rng: PrismRng, seed: number): MiniVmProgram {
  const a0 = (seed ^ (1 + Math.floor(rng() * 0xfffffffe))) >>> 0;
  const b0 = (1 + Math.floor(rng() * 0xfffffffe)) >>> 0;
  const oddMul = oddU32(rng);
  const imm1 = 1 + Math.floor(rng() * 0xffff);
  const imm2 = 1 + Math.floor(rng() * 31);
  const imm3 = 1 + Math.floor(rng() * 0xffff);
  const code = [
    MiniOp.LOAD, imm1,
    MiniOp.XOR, 0,
    MiniOp.ADD, 0,
    MiniOp.ROL, imm2,
    MiniOp.MIX, 0,
    MiniOp.XOR, 0,
    MiniOp.ADD, imm3,
    MiniOp.RET, 0,
  ];
  return { code, a0, b0, oddMul };
}

export function runMiniVm(prog: MiniVmProgram): number {
  let a = prog.a0 >>> 0;
  let b = prog.b0 >>> 0;
  const code = prog.code;
  for (let ip = 0; ip + 1 < code.length; ) {
    const op = code[ip]! & 0xff;
    const imm = code[ip + 1]! >>> 0;
    ip += 2;
    switch (op) {
      case MiniOp.NOP:
        break;
      case MiniOp.LOAD:
        a = imm >>> 0;
        break;
      case MiniOp.ADD:
        a = (a + (imm !== 0 ? imm : b)) >>> 0;
        break;
      case MiniOp.XOR:
        a = (a ^ (imm !== 0 ? imm : b)) >>> 0;
        break;
      case MiniOp.ROL: {
        const r = imm & 31;
        a = r === 0 ? a : ((a << r) | (a >>> (32 - r))) >>> 0;
        break;
      }
      case MiniOp.MIX:
        a = (a + prog.oddMul) >>> 0;
        b = (b ^ a) >>> 0;
        break;
      case MiniOp.RET:
        return a >>> 0;
      default:
        return a >>> 0;
    }
  }
  return a >>> 0;
}

export function emitMiniVmRoundKeyLua(prog: MiniVmProgram, outName: string): string {
  const codeLit = `{${prog.code.join(",")}}`;
  return (
    `do local _code=${codeLit};local _a=${prog.a0 >>> 0};local _b=${prog.b0 >>> 0};` +
    `local _om=${prog.oddMul >>> 0};local _ip=1;` +
    `while _ip+1<=#_code do local _op=_code[_ip];local _imm=_code[_ip+1];_ip=_ip+2;` +
    `if _op==0 then ` +
    `elseif _op==1 then _a=_imm ` +
    `elseif _op==2 then _a=bit32.band(_a+((_imm~=0) and _imm or _b),0xFFFFFFFF) ` +
    `elseif _op==3 then _a=bit32.bxor(_a,((_imm~=0) and _imm or _b)) ` +
    `elseif _op==4 then do local _rr=bit32.band(_imm,31);local _sh=bit32.band(32-_rr,31);` +
    `if _rr==0 then else if _sh==0 then _a=bit32.band(bit32.lshift(_a,_rr),0xFFFFFFFF) ` +
    `else _a=bit32.band(bit32.bor(bit32.lshift(_a,_rr),bit32.rshift(_a,_sh)),0xFFFFFFFF) end end end ` +
    `elseif _op==5 then _a=bit32.band(_a+_om,0xFFFFFFFF);_b=bit32.bxor(_b,_a) ` +
    `elseif _op==6 then ${outName}=_a;break end;end;` +
    `if ${outName}==nil then ${outName}=_a end;end`
  );
}

export function emitFragPrismWeaveRehydrateLua(opts: {
  encTbl: string;
  csTbl: string;
  splitTableName: string;
  failStmt: string;
  prism: PrismKey;
  miniProg: MiniVmProgram;
  weave: Pick<WeaveKey, "w0" | "w1" | "w2" | "w3" | "rA" | "rB" | "oddMul" | "rounds"> & { style?: MillStyle };
  weaveSaltExpr: string;
  tide?: {
    s0: number;
    s1: number;
    s2: number;
    oddMul: number;
    rDn: number;
    rUp: number;
    amp: number;
    saltExpr: string;
    idxBase: number;
  };
}): string {
  const { encTbl, csTbl, splitTableName, failStmt, prism, miniProg, weave, weaveSaltExpr } = opts;
  const miniVmLua = emitMiniVmRoundKeyLua(miniProg, "_hRk");
  const tide = opts.tide;
  const weaveMill = weaveToMill({
    w0: weave.w0,
    w1: weave.w1,
    w2: weave.w2,
    w3: weave.w3,
    rA: weave.rA,
    rB: weave.rB,
    oddMul: weave.oddMul,
    salt: 0,
    rounds: weave.rounds,
    style: weave.style ?? 0,
  });
  const tideUnwrap = tide
    ? (
        `local _rawT=_penc;local _prevT=bit32.band(${tide.saltExpr},0xFF);local _penc2={};` +
        `for _j=1,#_rawT do local _kx,_ky=${emitMillCall(
          `${tide.idxBase}+_i*64+_j`,
          tideToMill({
            s0: tide.s0,
            s1: tide.s1,
            s2: tide.s2,
            oddMul: tide.oddMul,
            rUp: tide.rUp,
            rDn: tide.rDn,
            salt: 0,
            amp: tide.amp,
            style: 1,
          } as TideKey),
          tide.saltExpr
        )};` +
        `local _rot=bit32.band(_kx,7);if _rot==0 then _rot=1 end;` +
        `local _e=_rawT[_j];local _b=bit32.band(bit32.bxor(_e,bit32.band(_ky,0xFF)),0xFF);` +
        `_b=bit32.band(_b-bit32.band(_kx,0xFF)-_prevT+512,0xFF);` +
        `_b=bit32.band(bit32.bor(bit32.rshift(_b,_rot),bit32.lshift(_b,bit32.band(8-_rot,7))),0xFF);` +
        `_penc2[_j]=_b;_prevT=_e;end;_penc=_penc2;`
      )
    : "";
  return (
    `do local _enc=${encTbl};local _cs=${csTbl};local _hRk=0;` +
    miniVmLua +
    `local function _wdb(_e,_base)` +
    `local _prev=bit32.band(${weaveSaltExpr},0xFF);local _o={};` +
    `for _i=1,#_e do ` +
    `local _idx=_base+_i;local _u,_v=${emitMillCall("_idx", weaveMill, weaveSaltExpr)};` +
    `local _ee=_e[_i];local _b=bit32.band(bit32.bxor(_ee,bit32.band(_v,0xFF),_prev),0xFF);` +
    `_b=bit32.band(_b-bit32.band(_u,0xFF)+256,0xFF);_o[_i]=_b;_prev=_ee;end;return _o end;` +
    `local _ld=load or loadstring;` +
    `for _i=1,#_enc do local _penc=_enc[_i];` +
    tideUnwrap +
    `local _baseP=${0x5200}+_i*64;` +
    emitMillBytesDecryptLua("_penc", "_wenc", prismToMill(prism), "_baseP", `bit32.bxor(${prism.salt},_hRk)`) +
    `local _raw=_wdb(_wenc,${0x4000}+_i*64);` +
    `local _h=${miniProg.a0 >>> 0};for _j=1,#_raw do local _bb=_raw[_j];` +
    `_h=bit32.band(_h+_bb+bit32.bor(bit32.lshift(_h,5),bit32.rshift(_h,27)),0xFFFFFFFF);` +
    `do local x=bit32.bxor(_h,bit32.rshift(_h,11));local a,c=bit32.band(x,0xFFFF),bit32.rshift(x,16);` +
    `local lo=a*0x0193;local mid=a*0x0100+c*0x0193;_h=bit32.band(lo+bit32.lshift(bit32.band(mid,0xFFFF),16),0xFFFFFFFF) end;end;` +
    `_h=bit32.bxor(_h,bit32.rshift(_h,16));if _h==0 then _h=1 end;` +
    `if _h~=_cs[_i] then ${failStmt} end;` +
    `local _chars={};for _j=1,#_raw do _chars[_j]=string.char(_raw[_j]);_raw[_j]=0 end;` +
    `local _src=table.concat(_chars);for _j=1,#_chars do _chars[_j]=nil end;_chars=nil;` +
    `local _fn=_ld(_src);` +
    `do local _L=#(_src or "");if _L>0 then _src=string.char(0):rep(((_L)<512 and (_L) or 512)) end;_src=nil;end;` +
    `if type(_fn)~="function" then ${failStmt} end;` +
    `${splitTableName}[_i]=_fn();_fn=nil;` +
    `if type(${splitTableName}[_i])~="function" then ${failStmt} end;end;` +
    `_enc=nil;_cs=nil;_ld=nil;end`
  );
}
