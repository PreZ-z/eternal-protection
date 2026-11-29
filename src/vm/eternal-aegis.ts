/**
 * Phase 65 — Eternal Aegis
 *
 * Structural layers that a generic "bit32 reverse" dump cannot peel:
 *
 *   1. S-box SPN mill — table lookup + add/mul mod 256. ZERO bit32.
 *      Env-loggers hooking bit32.bxor see nothing. Inverse is not XOR.
 *   2. Encrypt-until-use — K stays ciphertext; LOADK/RK open one slot.
 *      Dump-after-init of the constant table is still sealed.
 *   3. Stage-0 nested VM — table-driven ISA rebuilds the S-box from an
 *      AT-bound seed. Skip the VM or skip AT → wrong substitution table.
 *   4. String-hook AT — string.char/byte/sub and table.concat linedefined
 *      probes. GAY-LOGGER / 6Vms hooks these; residue poisons iat.
 *
 * Lattice has its own Knot S-box (Phase 69) between ARX layers. Aegis is a
 * *different algebraic family* wrapped around Lattice, not another XOR onion.
 */

import { AEGIS_ROUNDS_BASE } from "./eternal-depth.js";

export type AegisRng = () => number;

export type AegisParams = {
  seed: number;
  mul: number;
  add: number;
  roll: number;
  rounds: number;
};

export type AegisKey = AegisParams & {
  sbox: number[];
  inv: number[];
};

const POISON = 0x51edc001;

export function aegisParams(k0: number, k1: number, bind: number): AegisParams {
  const seed = ((k0 & 0xff) + (k1 & 0xff) + (bind & 0xff)) % 256;
  const mul = ((k0 >>> 8) & 0xff) | 1;
  const add = ((k1 >>> 8) & 0xff) | 1;
  const roll = 1 + ((k1 >>> 16) & 0xfd);
  const rounds = AEGIS_ROUNDS_BASE + ((k0 >>> 0) % 3);
  return { seed, mul, add, roll, rounds };
}

export function fisherYatesSbox(seed: number, mul: number, add: number): number[] {
  const S = new Array<number>(256);
  for (let i = 0; i < 256; i++) S[i] = i;
  let s = seed & 0xff;
  for (let i = 255; i >= 1; i--) {
    s = (s * mul + add + i) % 256;
    const j = s % (i + 1);
    const t = S[i]!;
    S[i] = S[j]!;
    S[j] = t;
  }
  return S;
}

export function invertSbox(S: number[]): number[] {
  const inv = new Array<number>(256);
  for (let i = 0; i < 256; i++) inv[S[i]!] = i;
  return inv;
}

export function createAegisKeyFromWords(k0: number, k1: number, bind: number): AegisKey {
  const p = aegisParams(k0, k1, bind);
  const sbox = fisherYatesSbox(p.seed, p.mul, p.add);
  return { ...p, sbox, inv: invertSbox(sbox) };
}

export function aegisEncBytes(raw: number[], key: AegisKey, idx: number): number[] {
  const b = raw.map((x) => x & 0xff);
  const n = b.length;
  const S = key.sbox;
  const mix = (key.mul & 7) + 1;
  const slot = idx & 0xff;
  for (let r = 0; r < key.rounds; r++) {
    for (let i = 0; i < n; i++) b[i] = S[b[i]!]!;
    let prev = (slot * key.roll + key.add + r) % 256;
    for (let i = 0; i < n; i++) {
      b[i] = (b[i]! + prev + ((i * key.mul) % 256)) % 256;
      prev = b[i]!;
    }
    if (n >= 2) {
      for (let i = n - 1; i >= 1; i--) {
        b[i] = (b[i]! + b[i - 1]! * mix) % 256;
      }
    }
  }
  return b;
}

export function aegisDecBytes(enc: number[], key: AegisKey, idx: number): number[] {
  const b = enc.map((x) => x & 0xff);
  const n = b.length;
  const I = key.inv;
  const mix = (key.mul & 7) + 1;
  const slot = idx & 0xff;
  for (let r = key.rounds - 1; r >= 0; r--) {
    if (n >= 2) {
      for (let i = 1; i < n; i++) {
        b[i] = (b[i]! - ((b[i - 1]! * mix) % 256) + 256) % 256;
      }
    }
    let prev = (slot * key.roll + key.add + r) % 256;
    for (let i = 0; i < n; i++) {
      const cur = b[i]!;
      b[i] = (cur - prev - ((i * key.mul) % 256) + 512) % 256;
      prev = cur;
    }
    for (let i = 0; i < n; i++) b[i] = I[b[i]!]!;
  }
  return b;
}

/** Bit32-free Fisher-Yates rebuild of S and INV. bindExpr is a Lua number 0..255. */
export function emitAegisRebuildLua(
  k0: number,
  k1: number,
  bindExpr: string,
  sName: string,
  invName: string
): string {
  const p = aegisParams(k0, k1, 0);
  const k0b = k0 & 0xff;
  const k1b = k1 & 0xff;
  return (
    `local ${sName}={};for _ai=0,255 do ${sName}[_ai+1]=_ai end;` +
    `do local _s=((${k0b})+(${k1b})+((${bindExpr})%256))%256;` +
    `local _m=${p.mul};local _a=${p.add};` +
    `for _ai=255,1,-1 do _s=(_s*_m+_a+_ai)%256;local _j=_s%(_ai+1);` +
    `local _t=${sName}[_ai+1];${sName}[_ai+1]=${sName}[_j+1];${sName}[_j+1]=_t end end;` +
    `local ${invName}={};for _ai=0,255 do ${invName}[${sName}[_ai+1]+1]=_ai end;`
  );
}

/**
 * Stage-0 nested VM: same Fisher-Yates as emitAegisRebuildLua, but the
 * shuffle is a table-driven interpreter (not a clear for-loop). Seed mixes
 * runtime AT residue — skip/patch → wrong S-box → strings stay garbage.
 */
export function emitAegisStage0Lua(
  k0: number,
  k1: number,
  iatName: string,
  sName: string,
  invName: string
): string {
  const p = aegisParams(k0, k1, 0);
  const k0b = k0 & 0xff;
  const k1b = k1 & 0xff;
  return (
    `local ${sName}={};for _ai=0,255 do ${sName}[_ai+1]=_ai end;` +
    `do local _R={((${k0b})+(${k1b})+((${iatName} or 0)%256))%256,${p.mul},${p.add},255,0,0,0,0};` +
    `local _P={{1,0,0},{2,3,-1},{0,0,0},{4,1,2},{5,0,1}};` +
    `local _pc=1;` +
    `while _pc>=1 and _pc<=#_P do ` +
    `local _ins=_P[_pc];local _op=_ins[1];` +
    `if _op==0 then break ` +
    `elseif _op==1 then ` +
    `local _s=_R[1];local _i=_R[4];` +
    `_s=(_s*_R[2]+_R[3]+_i)%256;local _j=_s%(_i+1);` +
    `local _t=${sName}[_i+1];${sName}[_i+1]=${sName}[_j+1];${sName}[_j+1]=_t;` +
    `_R[1]=_s;_R[4]=_i-1;_pc=_pc+1 ` +
    `elseif _op==2 then ` +
    `if _R[_ins[2]+1]~=0 then _pc=_pc+_ins[3] else _pc=_pc+1 end ` +
    `elseif _op==4 then _R[1]=(_R[1]+_R[2])%256;_pc=_pc+1 ` +
    `else _pc=_pc+1 end end end;` +
    `local ${invName}={};for _ai=0,255 do ${invName}[${sName}[_ai+1]+1]=_ai end;`
  );
}

/** Peel one sealed byte table. Uses S/INV locals. ZERO bit32. idx is 1-based Lua. */
export function emitAegisSlotPeelLua(
  key: AegisParams,
  fnName: string,
  sName: string,
  invName: string
): string {
  const mix = (key.mul & 7) + 1;
  return (
    `local function ${fnName}(_v,_i) ` +
    `local n=#_v;local _slot=(_i-1)%256;local _mix=${mix};` +
    `for _r=${key.rounds}-1,0,-1 do ` +
    `if n>=2 then for _j=2,n do _v[_j]=(_v[_j]-(_v[_j-1]*_mix)%256+256)%256 end end;` +
    `local _prev=(_slot*${key.roll}+${key.add}+_r)%256;` +
    `for _j=1,n do local _cur=_v[_j];` +
    `_v[_j]=(_cur-_prev-((_j-1)*${key.mul})%256+512)%256;_prev=_cur end;` +
    `for _j=1,n do _v[_j]=${invName}[_v[_j]+1] or 0 end ` +
    `end end`
  );
}

/**
 * Encrypt-until-use opener. Copies a sealed slot, flattens fragments,
 * peels, materializes the tagged constant, does NOT write plaintext back
 * into KK. Dump of K stays ciphertext.
 */
export function emitAegisOpenKLua(
  openName: string,
  slotPeelName: string,
  bmName: string
): string {
  return (
    `local function ${openName}(KK,i)` +
    `local v=KK[i];if type(v)~="table" then return v end;` +
    `local t={};` +
    `if type(v[1])=="table" then ` +
    `for a=1,#v do local f=v[a];if type(f)=="table" then for b=1,#f do t[#t+1]=f[b] end else t[#t+1]=f end end ` +
    `else for j=1,#v do t[j]=v[j] end end;` +
    `${slotPeelName}(t,i);` +
    `local tag=t[1] or 0;local r;` +
    `if tag==1 then local o={};for j=2,#t do o[j-1]=(${bmName} and ${bmName}[t[j]]) or "" end;r=table.concat(o)` +
    ` elseif tag==2 then local u=(t[2] or 0)+(t[3] or 0)*256+(t[4] or 0)*65536+(t[5] or 0)*16777216;` +
    `if u>=2147483648 then r=u-4294967296 else r=u end` +
    ` elseif tag==3 then r=(t[2] or 0)~=0` +
    ` elseif tag==4 then local o={};for j=2,#t do o[j-1]=(${bmName} and ${bmName}[t[j]]) or "" end;r=tonumber(table.concat(o))` +
    ` elseif tag==5 then local k=t[2] or 0;` +
    `if k==1 then r=(1/0) elseif k==2 then r=(-1/0) elseif k==3 then r=-0 else r=(0/0) end` +
    ` else local o={};for j=1,#t do o[j]=(${bmName} and ${bmName}[t[j]]) or "" end;r=table.concat(o) end;` +
    `for j=1,#t do t[j]=nil end;` +
    `return r end`
  );
}

export type StrhookAtPlan = {
  mix: number[];
  residue: number;
};

export function createStrhookAtPlan(rng: AegisRng): StrhookAtPlan {
  const mix: number[] = [];
  for (let i = 0; i < 4; i++) mix.push((1 + Math.floor(rng() * 0xfffffffe)) >>> 0);
  let residue = 0;
  for (const m of mix) residue = (residue ^ m) >>> 0;
  return { mix, residue: residue === 0 ? 1 : residue };
}

function strhookSite(targetExpr: string, mix: number, iatName: string): string {
  const m = mix >>> 0;
  return (
    `do local _c=${m};` +
    `pcall(function() ` +
    `local _fn=${targetExpr};if type(_fn)~="function" then return end;` +
    `local d=debug;if type(d)~="table" then return end;` +
    `local inf=d.getinfo or d.info;if type(inf)~="function" then return end;` +
    `local ok,r=pcall(inf,_fn,"S");` +
    `if (not ok) or r==nil then ok,r=pcall(inf,_fn,"s") end;` +
    `if ok and type(r)=="table" then ` +
    `if type(r.linedefined)=="number" and r.linedefined>0 then _c=_c+${POISON} end;` +
    `if type(r.what)=="string" and r.what=="Lua" then _c=_c+${POISON} end ` +
    `elseif ok and type(r)=="string" then ` +
    `if r~="[C]" and r~="=[C]" then _c=_c+${POISON} end end end);` +
    `${iatName}=(${iatName}+_c)%4294967296 end`
  );
}

/** Four probes: string.char / byte / sub / table.concat. Missing debug.info is healthy. */
export function emitStrhookAtSites(plan: StrhookAtPlan, iatName: string): string[] {
  return [
    strhookSite("(string and string.char)", plan.mix[0]!, iatName),
    strhookSite("(string and string.byte)", plan.mix[1]!, iatName),
    strhookSite("(string and string.sub)", plan.mix[2]!, iatName),
    strhookSite("(table and table.concat)", plan.mix[3]!, iatName),
  ];
}

export function expectedStrhookContrib(plan: StrhookAtPlan): number {
  let x = 0;
  for (const m of plan.mix) x = (x + (m >>> 0)) >>> 0;
  return x >>> 0;
}
