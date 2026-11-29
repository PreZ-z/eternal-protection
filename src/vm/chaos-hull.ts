/**
 * Outermost polymorphic chaos hull.
 *
 * Phase 75: env-logger safe. No `("A").char`, no `string.char`, no
 * `setmetatable`, no `error()` anti-tamper on the outer surface. Eternal
 * shield lives inside the register VM only.
 *
 * Roblox: stdlib lives in `_ENV`, not `_G`. Hull does not index stdlib at all.
 * No load/loadstring. Inner payload is already envelope-encrypted.
 *
 * NEVER inline the VIP body inside `if … then`. An inner `end` from the
 * 400KB VIP closes that `then` early (Luau: got '_kag'). Body always lives
 * in a function; styles only trampoline-call it.
 */
import { densifyLuaOneLine } from "./custom-bitops.js";
import { opaqueTrueArith, opaqueTrueIeee, opaqueTrueQuad } from "./opaque-pred.js";

export type ChaosRng = () => number;

function ident(rng: ChaosRng, used: Set<string>, n = 2): string {
  const a = "abcdefghjkmnpqrstuvwxyz";
  for (let t = 0; t < 80; t++) {
    let s = "_";
    const len = n + (t > 40 ? 1 : 0);
    for (let i = 0; i < len; i++) s += a[Math.floor(rng() * a.length)]!;
    if (!used.has(s)) {
      used.add(s);
      return s;
    }
  }
  const fb = "_" + Math.floor(rng() * 1e9).toString(36);
  used.add(fb);
  return fb;
}

function decoyPacked(rng: ChaosRng, n: number): number[] {
  const out: number[] = [];
  for (let i = 0; i < n; i++) out.push((1 + Math.floor(rng() * 0xfffffffe)) >>> 0);
  return out;
}

function emitDecoyMill(rng: ChaosRng, used: Set<string>): string {
  const t = ident(rng, used, 2);
  const s = ident(rng, used, 2);
  const packed = decoyPacked(rng, 4 + Math.floor(rng() * 5));
  const seed = 1 + Math.floor(rng() * 0xffff);
  return (
    `local ${t}={${packed.join(",")}};local ${s}=${seed};` +
    `do local _a=0;for _i=1,#${t} do local _n=${t}[_i];_a=(_a+_n+${s})%4294967296;${s}=${s}+_n%256 end;` +
    `if _a~=_a then ${s}=0 end end;`
  );
}

export function wrapChaosHull(inner: string, rng: ChaosRng, styleHint?: number): string {
  const used = new Set<string>(["end", "and", "or", "not", "do", "if", "function", "return"]);
  const fn = ident(rng, used, 3);
  const acc = ident(rng, used, 2);
  const innerFn = ident(rng, used, 3);

  const raw = inner.trim().replace(/;+$/, "");
  const isExpr = /^return\b/.test(raw);
  let payload = isExpr ? raw.replace(/^return\b/, "").trim() : raw;
  if (payload.length === 0) payload = "nil";
  const body = isExpr ? `return ${payload}` : payload;

  const decoy = emitDecoyMill(rng, used);
  const pred =
    rng() < 0.34 ? opaqueTrueIeee(rng) : rng() < 0.5 ? opaqueTrueQuad(rng) : opaqueTrueArith(rng);
  const gate = `if not(${pred}) then local ${acc}=0;${acc}=${acc}+0 end;`;

  const bodyFn = `local function ${innerFn}(...) ${body} end;`;
  const style = ((styleHint ?? Math.floor(rng() * 8)) >>> 0) % 8;
  let invoke: string;
  let run: string;

  if (style === 1) {
    invoke = bodyFn;
    run = `return ({${innerFn}})[1](...)`;
  } else if (style === 2) {
    invoke = bodyFn;
    run = `return (function(_f,...)return _f(...)end)(${innerFn},...)`;
  } else if (style === 3) {
    invoke =
      bodyFn +
      `local function ${fn}(...) local ${acc}=1;if ${acc}==1 then return ${innerFn}(...) end end;`;
    run = `return ${fn}(...)`;
  } else if (style === 4) {
    const t = ident(rng, used, 2);
    const k = 1 + Math.floor(rng() * 90);
    invoke =
      bodyFn +
      `local ${t}={};${t}[${k}]=${innerFn};local function ${fn}(...) return ${t}[${k}](...) end;`;
    run = `return ${fn}(...)`;
  } else if (style === 5) {
    invoke =
      bodyFn +
      `local function ${fn}(...) local ${acc}=1;if ${acc}==1 then return ${innerFn}(...) end end;`;
    run = `return ${fn}(...)`;
  } else if (style === 6) {
    invoke = bodyFn + `local function ${fn}(...) return ${innerFn}(...) end;`;
    run = `return ${fn}(...)`;
  } else if (style === 7) {
    const t = ident(rng, used, 2);
    invoke =
      bodyFn +
      `local ${t}={[1]=${innerFn}};local function ${fn}(...) return ${t}[1](...) end;`;
    run = `return ${fn}(...)`;
  } else {
    invoke = bodyFn;
    run = `return ${innerFn}(...)`;
  }

  const src = `return(function(...)` + decoy + gate + invoke + run + ` end)(...)`;
  return densifyLuaOneLine(src);
}

export function looksLikeChaosHull(src: string): boolean {
  return /return\(function\(/.test(src);
}
