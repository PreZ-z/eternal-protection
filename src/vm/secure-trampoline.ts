/**
 * Secure-call trampoline.
 *
 * Simple semantics are not emitted as one Lua function per opcode. A shared
 * stepper decrypts a single primitive id (or a SUPER payload) for the call,
 * runs it, then re-encrypts that slot with a rotated key and drops the
 * plaintext buffer. A dump between instructions sees ciphertext in the seal
 * tables. A dump mid-instruction sees one open id, not the whole set.
 *
 * The stepper source itself remains in the image — Lua cannot re-encrypt
 * bytecode without load(), and Hostile does not use load() for handlers.
 * Poly-emit picks one shape per primitive so the open stepper is not the
 * textbook LOADK/JMP spelling. This is a cost control, not an absolute.
 */

import { RegOp, RK_OFFSET } from "./bytecode.js";
import type { Micro } from "./superop-compiler.js";
import { emitAddFamily } from "./handler-families.js";

export const SIMPLE_SECURE = new Set<number>([
  RegOp.NOP, RegOp.EXTRAARG, RegOp.LOADK, RegOp.LOADNIL, RegOp.LOADBOOL, RegOp.MOVE,
  RegOp.GETGLOBAL, RegOp.SETGLOBAL, RegOp.GETTABLE, RegOp.SETTABLE, RegOp.NEWTABLE,
  RegOp.ADD, RegOp.SUB, RegOp.MUL, RegOp.DIV, RegOp.MOD, RegOp.POW, RegOp.IDIV,
  RegOp.UNM, RegOp.NOT, RegOp.LEN, RegOp.CONCAT, RegOp.JMP,
  RegOp.EQ, RegOp.LT, RegOp.LE, RegOp.TEST, RegOp.TESTSET,
  RegOp.SELF, RegOp.SETLIST, RegOp.SUPER,
]);

export interface SecureNames {
  R: string;
  env: string;
  RK: string;
  vip: string;
  top: string;
}

function u8(n: number): number {
  return n & 0xff;
}

export function sealWord(plain: number, key: number, index: number): number {
  return (plain ^ u8(key + index * 17)) >>> 0;
}

export function openWord(enc: number, key: number, index: number): number {
  return (enc ^ u8(key + index * 17)) >>> 0;
}

function sealList(nums: number[], key: number): number[] {
  return nums.map((n, i) => sealWord(n >>> 0, key, i + 1));
}

function polyLoadk(n: SecureNames, shape: number): string {
  const off = RK_OFFSET;
  if (shape === 1) {
    return `do local _t=${n.RK}(b+${off});${n.R}[a+1]=_t;_t=nil;_adv(1) end`;
  }
  if (shape === 2) {
    return `do local _i=b+${off};_rset(a,${n.RK}(_i));_adv(1) end`;
  }
  return `${n.R}[a+1]=${n.RK}(b+${off});_adv(1)`;
}

function polyMove(n: SecureNames, shape: number): string {
  if (shape === 1) return `do local _m=${n.R}[b+1];_rset(a,_m);_adv(1) end`;
  if (shape === 2) return `do local _r=${n.R};_r[a+1]=_r[b+1];_adv(1) end`;
  return `${n.R}[a+1]=${n.R}[b+1];_adv(1)`;
}

function polyJmp(cf: string | undefined, shape: number): string {
  const expr = cf ? `(b-${cf})` : `b`;
  if (shape === 1) return `do local _t=${expr};_jmp(_t) end`;
  return `_jmp(${expr})`;
}

function arith(n: SecureNames, op: string): string {
  return `${n.R}[a+1]=(${n.RK}(b) or 0)${op}(${n.RK}(c) or 0);_adv(1)`;
}

function stepBody(op: number, n: SecureNames, shape: number, addFamily: number, cf?: string): string {
  switch (op) {
    case RegOp.NOP:
    case RegOp.EXTRAARG:
      return `_adv(1)`;
    case RegOp.LOADK:
      return polyLoadk(n, shape);
    case RegOp.LOADNIL:
      return `${n.R}[a+1]=nil;_adv(1)`;
    case RegOp.LOADBOOL:
      return `${n.R}[a+1]=(b~=0);if c~=0 then _adv(2) else _adv(1) end`;
    case RegOp.MOVE:
      return polyMove(n, shape);
    case RegOp.GETGLOBAL:
      return `do local _k=${n.RK}(b+${RK_OFFSET});${n.R}[a+1]=${n.env}[_k];_k=nil;_adv(1) end`;
    case RegOp.SETGLOBAL:
      return `do local _k=${n.RK}(b+${RK_OFFSET});${n.env}[_k]=${n.R}[a+1];_k=nil;_adv(1) end`;
    case RegOp.GETTABLE:
      return `${n.R}[a+1]=${n.R}[b+1][${n.RK}(c)];_adv(1)`;
    case RegOp.SETTABLE:
      return `${n.R}[a+1][${n.RK}(b)]=${n.RK}(c);_adv(1)`;
    case RegOp.NEWTABLE:
      return `${n.R}[a+1]={};_adv(1)`;
    case RegOp.ADD:
      return emitAddFamily(addFamily, n).replace(`${n.vip}=${n.vip}+1`, `_adv(1)`);
    case RegOp.SUB:
      return arith(n, "-");
    case RegOp.MUL:
      return arith(n, "*");
    case RegOp.DIV:
      return arith(n, "/");
    case RegOp.MOD:
      return arith(n, "%");
    case RegOp.POW:
      return arith(n, "^");
    case RegOp.IDIV:
      return `${n.R}[a+1]=math.floor((${n.RK}(b) or 0)/(${n.RK}(c) or 1));_adv(1)`;
    case RegOp.UNM:
      return `${n.R}[a+1]=-(${n.R}[b+1] or 0);_adv(1)`;
    case RegOp.NOT:
      return `${n.R}[a+1]=not ${n.R}[b+1];_adv(1)`;
    case RegOp.LEN:
      return `${n.R}[a+1]=#(${n.R}[b+1]);_adv(1)`;
    case RegOp.CONCAT:
      return (
        `do local _t={};for _i=b,c do _t[#_t+1]=tostring(${n.R}[_i+1]) end;` +
        `${n.R}[a+1]=table.concat(_t);_adv(1) end`
      );
    case RegOp.JMP:
      return polyJmp(cf, shape);
    case RegOp.EQ:
      return `if (${n.RK}(b)==${n.RK}(c))~=(a==0) then _adv(1) else _adv(2) end`;
    case RegOp.LT:
      return `if ((${n.RK}(b) or 0)<(${n.RK}(c) or 0))~=(a==0) then _adv(1) else _adv(2) end`;
    case RegOp.LE:
      return `if ((${n.RK}(b) or 0)<=(${n.RK}(c) or 0))~=(a==0) then _adv(1) else _adv(2) end`;
    case RegOp.TEST:
      return `if (not ${n.R}[a+1])~=(c~=0) then _adv(1) else _adv(2) end`;
    case RegOp.TESTSET:
      return `if (not ${n.R}[b+1])~=(c~=0) then _adv(1) else ${n.R}[a+1]=${n.R}[b+1];_adv(2) end`;
    case RegOp.SELF:
      return `do local _o=${n.R}[b+1];${n.R}[a+2]=_o;${n.R}[a+1]=_o[${n.RK}(c)];_adv(1) end`;
    case RegOp.SETLIST:
      return (
        `do local _t=${n.R}[a+1];local _n=(b==0) and (#${n.R}-a) or b;` +
        `for _i=1,_n do _t[((c-1)*50)+_i]=${n.R}[a+_i] end;_adv(1) end`
      );
    default:
      return `_adv(1)`;
  }
}

function flattenPayload(steps: Micro[]): number[] {
  const out: number[] = [];
  for (const s of steps) out.push(s.op >>> 0, s.a >>> 0, s.b >>> 0, s.c >>> 0);
  return out;
}

export function emitSecurePrelude(
  names: SecureNames,
  payloads: Micro[][],
  seed: number,
  addFamily: number,
  cfKeyName?: string,
  used?: Set<number>
): string {
  const key0 = (seed ^ 0x5ec0de) >>> 0;
  const shape = key0 % 3;
  const payloadOps = new Set<number>();
  for (const steps of payloads) for (const s of steps) payloadOps.add(s.op);
  const prims = [...SIMPLE_SECURE].filter((op) => {
    if (op === RegOp.SUPER) return false;
    if (!used) return true;
    return used.has(op) || payloadOps.has(op);
  });
  const primKey = (op: number) => {
    const k = u8(key0 + (op + 1) * 17);
    return k === 0 ? 1 : k;
  };
  const sealEntries: string[] = [];
  const keyEntries: string[] = [];
  for (const op of prims) {
    sealEntries.push(`[${op + 1}]=${(op ^ primKey(op)) >>> 0}`);
    keyEntries.push(`[${op + 1}]=${primKey(op)}`);
  }
  const supLits = payloads.map((steps) => {
    const flat = flattenPayload(steps);
    const enc = sealList(flat, key0);
    return `{${enc.join(",")}}`;
  });
  const straight = prims.filter(
    (op) =>
      op !== RegOp.JMP &&
      op !== RegOp.EQ &&
      op !== RegOp.LT &&
      op !== RegOp.LE &&
      op !== RegOp.TEST &&
      op !== RegOp.TESTSET &&
      op !== RegOp.LOADBOOL
  );
  const cases = prims
    .map((op) => `if _prim==${op} then ${stepBody(op, names, shape, addFamily, cfKeyName)} end`)
    .join(";");
  const microCases = straight
    .map((op) => {
      const raw = stepBody(op, names, (shape + 1) % 3, addFamily, cfKeyName)
        .replace(/_adv\(\d+\)/g, "");
      return `if _o==${op} then local a,b,c=_a,_b,_c;${raw} end`;
    })
    .join(";");
  return (
    `local _pk={${keyEntries.join(",")}};` +
    `local _pSeal={${sealEntries.join(",")}};` +
    `local _supSeal={${supLits.join(",")}};` +
    `local _suk={};for _i=1,#_supSeal do _suk[_i]=${key0 >>> 0} end;` +
    `local _hot=nil;` +
    `local function _arm(_id) return bit32.bxor(_pSeal[_id+1] or 0,_pk[_id+1] or 1) end;` +
    `local function _disarm(_id,_prim) local _k=bit32.bxor(_pk[_id+1] or 1,90);if _k==0 then _k=1 end;_pk[_id+1]=_k;_pSeal[_id+1]=bit32.bxor(_prim,_k) end;` +
    `local function _sec(_id,a,b,c) local _prim=_arm(_id);${cases};_disarm(_id,_prim) end;` +
    `local function _supOpen(_idx) ` +
    `if _hot then local _pi=_hot[1];local _pl=_hot[2];local _k=bit32.bxor(_suk[_pi+1] or ${key0 >>> 0},90);if _k==0 then _k=1 end;` +
    `local _enc={};for _i=1,#_pl do _enc[_i]=bit32.bxor(_pl[_i],bit32.band(_k+_i*17,255)) end;` +
    `_supSeal[_pi+1]=_enc;_suk[_pi+1]=_k;_hot=nil end;` +
    `local _enc=_supSeal[_idx+1];if not _enc then return nil end;` +
    `local _k=_suk[_idx+1] or ${key0 >>> 0};local _pl={};` +
    `for _i=1,#_enc do _pl[_i]=bit32.bxor(_enc[_i],bit32.band(_k+_i*17,255)) end;` +
    `_hot={_idx,_pl};return _pl end;` +
    `local function _supClose(_idx) if not _hot or _hot[1]~=_idx then return end;` +
    `local _pl=_hot[2];local _k=bit32.bxor(_suk[_idx+1] or ${key0 >>> 0},90);if _k==0 then _k=1 end;` +
    `local _enc={};for _i=1,#_pl do _enc[_i]=bit32.bxor(_pl[_i],bit32.band(_k+_i*17,255)) end;` +
    `_supSeal[_idx+1]=_enc;_suk[_idx+1]=_k;_hot=nil end;` +
    `local function _supRun(_idx) local _pl=_supOpen(_idx);` +
    `if _pl then local _i=1;while _i<=#_pl do local _o,_a,_b,_c=_pl[_i],_pl[_i+1],_pl[_i+2],_pl[_i+3];` +
    `${microCases};_i=_i+4 end end;_supClose(_idx);_adv(1) end`
  );
}

export function emitSecureTrampoline(sem: number, a: string, b: string, c: string): string {
  if (sem === (RegOp.SUPER as number)) return `_supRun(${a})`;
  return `_sec(${sem},${a},${b},${c})`;
}
