import { emitFailStmt } from "./fail-emit.js";
/**
 * Dual-VM Stage-0 — outer wrapper + real/fake VM tables + obscured entry
 *
 * Addresses manual-review weaknesses:
 *  - No top-level `return({...}):entry(...)` (entry was obvious)
 *  - Fake VM table with plausible handlers (decoy analysis path)
 *  - Outer IIFE wrapper hides structure
 *  - Entry resolved via opaque index, not a single visible colon-call
 *  - Polymorphic fail (no fixed fail string)
 */
export type DualRng = () => number;

function rn(rng: DualRng, n = 3, used: Set<string>): string {
  const a = "abcdefghjkmnpqrstuvwxyz";
  let s = "";
  do {
    s = a[Math.floor(rng() * a.length)]!;
    for (let i = 1; i < n; i++) s += a[Math.floor(rng() * a.length)]!;
  } while (used.has(s) || s.length < 2);
  used.add(s);
  return s;
}
function hx(rng: DualRng, used: Set<string>): string {
  let h = "";
  do {
    h = "0x" + (0x200 + Math.floor(rng() * 0xdff)).toString(16);
  } while (used.has(h));
  used.add(h);
  return h;
}

/** Split a u32 into XOR parts so the raw key is not a single literal */
export function splitXorU32(n: number, rng: DualRng): string {
  const v = n >>> 0;
  const a = (Math.floor(rng() * 0x100000000) >>> 0);
  const b = (Math.floor(rng() * 0x100000000) >>> 0);
  const c = (v ^ a ^ b) >>> 0;
  return `bit32.bxor(${a},${b},${c})`;
}

export function wrapDualVmStage0(inner: string, rng: DualRng): string {
  const used = new Set<string>([
    "H", "L", "C", "t", "S", "a", "bit32", "type", "pcall", "debug",
    "error", "select", "unpack", "table", "string",
  ]);
  const entry = rn(rng, 3, used);
  const st = rn(rng, 2, used);
  const states = [0, 1, 2, 3, 4, 5].map(() => hx(rng, used));
  const mChk = rn(rng, 2, used);
  const mGate = rn(rng, 2, used);
  const mPrep = rn(rng, 2, used);
  const mRun = rn(rng, 2, used);
  const mPost = rn(rng, 2, used);

  // Fake VM method names (decoy)
  const fEntry = rn(rng, 3, used);
  const fChk = rn(rng, 2, used);
  const fRun = rn(rng, 2, used);
  const fGate = rn(rng, 2, used);

  const F = () => emitFailStmt(rng, { at: true });

  // --- Real VM methods ---
  const realMethods: string[] = [];
  realMethods.push(`H=bit32.lshift`, `L=bit32.bxor`, `C=bit32.rrotate`, `t=type`, `S=pcall`, `a=bit32`);

  const c0 = F(), c1 = F(), c2 = F(), c3 = F(), c4 = F(), c5 = F(), c6 = F();
  // Stealth AT: semantic bit32/env binding only — no plaintext gethook/getinfo/httplog/context_type.
  realMethods.push(
    `${mChk}=function(i,...) ` +
    `local _b=bit32 and bit32.bxor(0xAA,0x55);if _b~=nil and _b~=255 then ${c0} end;` +
    `local _c=bit32 and bit32.band(0xFF,0x0F);if _c~=nil and _c~=15 then ${c1} end;` +
    `local _d=bit32 and bit32.bor(0xF0,0x0F);if _d~=nil and _d~=255 then ${c2} end;` +
    `local _e=bit32 and bit32.lshift(3,4);if _e~=nil and _e~=48 then ${c3} end;` +
    `local _f=bit32 and bit32.rshift(0x80,3);if _f~=nil and _f~=16 then ${c4} end;` +
    `local _oe,_ev=pcall(function() return getfenv and getfenv(0) end);` +
    `if _oe and type(_ev)=="table" then local _mt=getmetatable(_ev);if _mt==false then ${c5} end end;` +
    `if type(type)~="function" or type(pcall)~="function" then ${c6} end;return true end`
  );

  const g0 = F(), g1 = F(), g2 = F();
  realMethods.push(
    `${mGate}=function(i,...) if not i:${mChk}() then ${g0} end;` +
    `if not(bit32.bxor(7,7)==0) then ${g1} end;` +
    `if type(type)~="function" then ${g2} end;return true end`
  );
  const p0 = F();
  realMethods.push(
    `${mPrep}=function(i,...) local _s=0;for _i=1,7 do _s=bit32.band(_s+_i*13,0xFFFF) end;` +
    `if _s~=_s then ${p0} end;return true end`
  );
  realMethods.push(`${mRun}=function(i,...) (function() ${inner} end)();return true end`);
  const po0 = F();
  realMethods.push(
    `${mPost}=function(i,...) if not(bit32.band(0xF0,0x0F)==0) then ${po0} end;return true end`
  );

  const e0 = F(), e1 = F(), e2 = F(), e3 = F();
  realMethods.push(
    `${entry}=function(i,...) local ${st}=${states[0]} while true do ` +
    `if ${st}==${states[0]} then if not i:${mGate}() then ${e0} end;${st}=${states[1]} ` +
    `elseif ${st}==${states[1]} then if not i:${mChk}() then ${e1} end;${st}=${states[2]} ` +
    `elseif ${st}==${states[2]} then if not i:${mPrep}() then ${e2} end;${st}=${states[3]} ` +
    `elseif ${st}==${states[3]} then i:${mRun}(...);${st}=${states[4]} ` +
    `elseif ${st}==${states[4]} then i:${mPost}();${st}=${states[5]} ` +
    `elseif ${st}==${states[5]} then break ` +
    `else ${e3};break end end end`
  );

  // Shuffle real methods (entry stays in table, not at fixed position)
  const entryMethod = realMethods[realMethods.length - 1]!;
  const rest = realMethods.slice(0, -1);
  for (let i = rest.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [rest[i], rest[j]] = [rest[j]!, rest[i]!];
  }
  const realBody = [...rest, entryMethod].join(",");

  // --- Fake VM (looks like real structure, never executes payload) ---
  const fakeStates = [0, 1, 2].map(() => hx(rng, used));
  const fakeBody = [
    `H=bit32.lshift`,
    `L=bit32.bxor`,
    `S=pcall`,
    `${fChk}=function(i,...) return bit32.bxor(1,1)==0 end`,
    `${fGate}=function(i,...) return i:${fChk}() end`,
    `${fRun}=function(i,...) return true end`,
    `${fEntry}=function(i,...) local _s=${fakeStates[0]};` +
    `while true do if _s==${fakeStates[0]} then if not i:${fGate}() then break end;_s=${fakeStates[1]} ` +
    `elseif _s==${fakeStates[1]} then i:${fRun}();_s=${fakeStates[2]} ` +
    `elseif _s==${fakeStates[2]} then break else break end end end`,
  ].join(",");

  // Opaque selector: pick real table index via always-true MBA
  const selA = 2 + Math.floor(rng() * 80);
  const entryKeyParts = entry.split("").map((c) => c.charCodeAt(0));
  // reconstruct entry name at runtime from bytes (not a single string key in source next to call)
  const entryBytes = entryKeyParts.map((c, i) => c ^ ((0x5a + i * 7) & 0xff));
  const entryRecon =
    `local _en={};` +
    entryBytes.map((b, i) => {
      const x = (0x5a + i * 7) & 0xff;
      return `_en[${i + 1}]=string.char(bit32.bxor(${b},${x}))`;
    }).join(";") +
    `;local _ek=table.concat(_en)`;

  // Outer wrapper: IIFE, two VM tables, select real via opaque predicate
  const vReal = rn(rng, 2, used);
  const vFake = rn(rng, 2, used);
  const vBag = rn(rng, 2, used);
  const vFn = rn(rng, 2, used);
  const outerFail = F();

  return (
    `(function(...)` +
    `local ${vFake}={${fakeBody}};` +
    `local ${vReal}={${realBody}};` +
    `local ${vBag}=(bit32.bxor(${selA},${selA})==0) and ${vReal} or ${vFake};` +
    `pcall(function() ${vFake}.${fChk}(${vFake}) end);` +
    `${entryRecon};` +
    `local ${vFn}=${vBag}[_ek];` +
    `if type(${vFn})~="function" then ${outerFail} end;` +
    `return ${vFn}(${vBag},...)` +
    `end)(...)`
  );
}
