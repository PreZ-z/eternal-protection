/**
 * Eternal Pulse (EP) — Phase 28 sealed string-pool (mill domain "pool")
 *
 * Mixer algebra lives in eternal-mill.ts. Anti-dump proxy / wipe stays here.
 */

import {
  millEncryptBytes,
  millDecryptBytes,
  millKeystream,
  emitMillCall,
  type MillStyle,
  type MillKey,
} from "./eternal-mill.js";

export type PulseRng = () => number;

export interface PulseKey {
  p0: number;
  p1: number;
  oddMul: number;
  rDia: number;
  rSys: number;
  beat: number;
  salt: number;
  style?: MillStyle;
}

function oddU32(rng: PulseRng): number {
  return (1 + Math.floor(rng() * 0x7ffffffe) * 2) >>> 0;
}

export function pulseToMill(key: PulseKey): MillKey {
  return {
    style: key.style ?? 0,
    k0: key.p0,
    k1: key.p1,
    k2: key.rDia,
    k3: key.beat,
    oddMul: key.oddMul,
    salt: key.salt,
    rA: key.rDia,
    rB: (key.rSys & 31) || 1,
    rounds: 2,
  };
}

export function millToPulse(m: MillKey): PulseKey {
  return {
    p0: m.k0,
    p1: m.k1,
    oddMul: m.oddMul,
    rDia: m.rA,
    rSys: (m.rB & 7) || 1,
    beat: 3 + (m.k3 % 15),
    salt: m.salt,
    style: m.style,
  };
}

export function createPulseKey(rng: PulseRng, style: MillStyle = 0): PulseKey {
  return {
    p0: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    p1: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    oddMul: oddU32(rng),
    rDia: 1 + Math.floor(rng() * 31),
    rSys: 1 + Math.floor(rng() * 7),
    beat: 3 + Math.floor(rng() * 15),
    salt: (1 + Math.floor(rng() * 0xfffffffe)) >>> 0,
    style,
  };
}

export function pulseKeystreamByte(idx: number, key: PulseKey): number {
  const { kx } = millKeystream(idx, pulseToMill(key));
  return kx & 0xff;
}

export function pulseEncryptBytes(
  data: number[],
  key: PulseKey,
  idxBase = 1
): number[] {
  return millEncryptBytes(data, pulseToMill(key), idxBase);
}

export function pulseDecryptBytes(
  enc: number[],
  key: PulseKey,
  idxBase = 1
): number[] {
  return millDecryptBytes(enc, pulseToMill(key), idxBase);
}

function emitPulseEncDecLua(pulse: PulseKey): { penc: string; pdec: string } {
  const mill = pulseToMill(pulse);
  const penc =
    `local function _penc(_str,_ib)` +
    `local _prev=${pulse.salt & 0xff};local _o={};` +
    `for _j=1,#_str do local _kx,_ky=${emitMillCall("_ib+_j", mill)};` +
    `local _rot=bit32.band(_kx,7);if _rot==0 then _rot=1 end;` +
    `local _b=string.byte(_str,_j);` +
    `_b=bit32.band(bit32.bor(bit32.lshift(_b,_rot),bit32.rshift(_b,bit32.band(8-_rot,7))),0xFF);` +
    `_b=bit32.band(_b+bit32.band(_kx,0xFF)+_prev,0xFF);` +
    `_b=bit32.band(bit32.bxor(_b,bit32.band(_ky,0xFF)),0xFF);` +
    `_o[_j]=_b;_prev=_b;end;return _o end;`;
  const pdec =
    `local function _pdec(_tbl,_ib)` +
    `local _prev=${pulse.salt & 0xff};local _o={};` +
    `for _j=1,#_tbl do local _kx,_ky=${emitMillCall("_ib+_j", mill)};` +
    `local _rot=bit32.band(_kx,7);if _rot==0 then _rot=1 end;` +
    `local _ee=_tbl[_j];local _b=bit32.band(bit32.bxor(_ee,bit32.band(_ky,0xFF)),0xFF);` +
    `_b=bit32.band(_b-bit32.band(_kx,0xFF)-_prev+512,0xFF);` +
    `_b=bit32.band(bit32.bor(bit32.rshift(_b,_rot),bit32.lshift(_b,bit32.band(8-_rot,7))),0xFF);` +
    `_o[_j]=string.char(_b);_prev=_ee;end;return table.concat(_o) end;`;
  return { penc, pdec };
}

const SP_MT =
  `__pairs=function() local _z=nil;_z=nil;return function() return nil end end,` +
  `__ipairs=function() local _z=nil;_z=nil;return function() return nil end end,` +
  `__iter=function() return function() return nil end end,` +
  `__tostring=function() local _z="";_z=nil;return "" end,` +
  `__len=function() return 0 end,` +
  `__gc=function(t) if type(t)=="table" then local _k=next(t);while _k~=nil do local _nk=next(t,_k);rawset(t,_k,nil);_k=_nk;end end end,` +
  `__call=function() return nil end,` +
  `__concat=function() return "" end,` +
  `__eq=function() return false end,` +
  `__metatable=false`;

export function emitPulseStringPoolLua(
  kName: string,
  poolSalt: number,
  pulse: PulseKey,
  protosName?: string
): string {
  const s = poolSalt >>> 0;
  const idxBase = 0xd100;
  const { penc, pdec } = emitPulseEncDecLua(pulse);

  const emitPool = (rawExpr: string, assignProxy: string): string =>
    `do local _raw=${rawExpr};local _SP={};local _salt=${s};` +
    `for _i=1,#_raw do local _v=_raw[_i];` +
    `if type(_v)=="string" then local _h=bit32.bxor(_salt,bit32.band(_i*0x9E3779B9,0xFFFFFFFF));` +
    `for _j=1,#_v do _h=bit32.band(_h+string.byte(_v,_j),0xFFFFFFFF);` +
    `do local _rr=7;local _sh=25;_h=bit32.band(bit32.bor(bit32.lshift(_h,_rr),bit32.rshift(_h,_sh)),0xFFFFFFFF) end;` +
    `_h=bit32.bxor(_h,bit32.rshift(_h,11));end;` +
    `_h=bit32.bxor(_h,#_v);if _h==0 then _h=1 end;` +
    `local _blob=_penc(_v,${idxBase}+_i*64);` +
    `_SP[_h]=_blob;_raw[_i]=_h;end;end;` +
    `for _i=1,#_raw do if type(_raw[_i])=="string" then local _z=_raw[_i];_raw[_i]=1;_z=nil;end end;` +
    `for _hk,_hv in pairs(_SP) do if type(_hv)=="string" then _SP[_hk]=nil;end end;` +
    `_SP=setmetatable(_SP,{${SP_MT},});` +
    `local _proxy=setmetatable({},{` +
    `__index=function(_,i) if type(i)~="number" then return nil end;local k=_raw[i];local b=_SP[k];if type(b)=="table" then return _pdec(b,${idxBase}+i*64) end;return k end,` +
    `__newindex=function() end,` +
    `${SP_MT},` +
    `__len=function() return #_raw end,` +
    `});` +
    `${assignProxy};end`;

  const main = emitPool(kName, `${kName}=_proxy`);
  if (!protosName) return `${penc}${pdec}` + main;
  const nested =
    `do local function _pool(_p) if not _p then return end local _K=_p[1];if not _K then return end;` +
    `local _raw=_K;local _SP={};local _salt=${s};` +
    `for _i=1,#_raw do local _v=_raw[_i];` +
    `if type(_v)=="string" then local _h=bit32.bxor(_salt,bit32.band(_i*0x9E3779B9,0xFFFFFFFF));` +
    `for _j=1,#_v do _h=bit32.band(_h+string.byte(_v,_j),0xFFFFFFFF);` +
    `do local _rr=7;local _sh=25;_h=bit32.band(bit32.bor(bit32.lshift(_h,_rr),bit32.rshift(_h,_sh)),0xFFFFFFFF) end;` +
    `_h=bit32.bxor(_h,bit32.rshift(_h,11));end;` +
    `_h=bit32.bxor(_h,#_v);if _h==0 then _h=1 end;` +
    `_SP[_h]=_penc(_v,${idxBase}+_i*64);_raw[_i]=_h;end;end;` +
    `for _i=1,#_raw do if type(_raw[_i])=="string" then local _z=_raw[_i];_raw[_i]=1;_z=nil;end end;` +
    `for _hk,_hv in pairs(_SP) do if type(_hv)=="string" then _SP[_hk]=nil;end end;` +
    `_SP=setmetatable(_SP,{${SP_MT},});` +
    `_p[1]=setmetatable({},{` +
    `__index=function(_,i) if type(i)~="number" then return nil end;local k=_raw[i];local b=_SP[k];if type(b)=="table" then return _pdec(b,${idxBase}+i*64) end;return k end,` +
    `__newindex=function() end,` +
    `${SP_MT},` +
    `__len=function() return #_raw end,` +
    `});` +
    `local _P=_p[6];if _P then for _j=1,#_P do _pool(_P[_j]) end end end;` +
    `for _j=1,#${protosName} do _pool(${protosName}[_j]) end end`;
  return `${penc}${pdec}` + main + "\n" + nested;
}

export function emitPulseAntiDumpReinforceLua(
  kName: string,
  protosName?: string
): string {
  const scrubBody =
    `if type(_K)=="table" then local _mt=getmetatable(_K);` +
    `if _mt==nil then ` +
    `for _i=1,#_K do if type(_K[_i])=="string" then local _z=_K[_i];` +
    `local _L=#_z;if _L>0 then _K[_i]=string.char(0):rep(math.min(_L,268435456)) end;` +
    `_K[_i]=nil;_z=nil;end end;` +
    `do local _nk,_nv=next(_K);while _nk~=nil do local _nnk,_nnv=next(_K,_nk);` +
    `if type(_nv)=="string" then local _z=_nv;local _L=#_z;if _L>0 then _K[_nk]=string.char(0):rep(math.min(_L,268435456)) end;_K[_nk]=nil;_z=nil;end;` +
    `_nk,_nv=_nnk,_nnv;end end;` +
    `for _i=1,#_K do if type(_K[_i])=="string" then local _z=_K[_i];_K[_i]=nil;_z=nil;end end ` +
    `else for _i=1,math.min(8388608,#_K>0 and #_K or 8388608) do local _ok,_rv=pcall(rawget,_K,_i);` +
    `if _ok and type(_rv)=="string" then local _z=_rv;_z=nil;end end end end`;

  let out = `do local _K=${kName};${scrubBody} end`;
  if (protosName) {
    out +=
      `do local function _wipe(_p) if not _p then return end local _K=_p[1];` +
      `${scrubBody};` +
      `local _P=_p[6];if _P then for _j=1,#_P do _wipe(_P[_j]) end end end;` +
      `for _j=1,#${protosName} do _wipe(${protosName}[_j]) end end`;
  }
  return out;
}

export function pulseRoundtripBytes(
  data: number[],
  key: PulseKey,
  idxBase = 1
): boolean {
  const enc = pulseEncryptBytes(data, key, idxBase);
  const dec = pulseDecryptBytes(enc, key, idxBase);
  if (dec.length !== data.length) return false;
  for (let i = 0; i < data.length; i++) if (dec[i] !== (data[i]! & 0xff)) return false;
  return true;
}
