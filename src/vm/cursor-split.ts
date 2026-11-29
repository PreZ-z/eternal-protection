/**
 * Logical block / physical row / execution-state split.
 *
 * vip-perm already stores next[]/perm[]/inv[]. This pass stops handlers from
 * spelling the advance as `vip = next[vip]` or `vip = vip+1+b`.
 *
 * Three words move together:
 *   _e1  mixed physical (execution state)
 *   _e2  stride residue (execution state)
 *   _lg  logical block via inv[physical]
 *   vip  physical row the SoA loop indexes
 *
 * A VPC-sensitive symbolic pass that pattern-matches a single PC add
 * (the class shown by 2025 IEEE S&P, "Inspecting Virtual Machine
 * Diversification Inside Virtualization Obfuscation") has to inline
 * _bind/_adv/_jmp and the inv[] table. That is a cost increase, not a
 * proof that no CFG can be recovered.
 */

export function rewriteCursorAdvances(
  body: string,
  vip: string,
  nextName: string,
  cfKeyName?: string
): string {
  let s = body;
  const n2 = `${nextName}[${nextName}[${vip}]]`;
  const n1 = `${nextName}[${vip}]`;
  s = s.split(`${vip}=${n2}`).join(`_adv(2)`);
  s = s.split(`${vip}=${n1}`).join(`_adv(1)`);
  s = s.split(`return ${n2}`).join(`return _adv(2)`);
  s = s.split(`return ${n1}`).join(`return _adv(1)`);
  if (cfKeyName && cfKeyName.length > 0) {
    s = s.split(`${vip}=b-${cfKeyName}`).join(`_jmp(b-${cfKeyName})`);
    s = s.split(`return b-${cfKeyName}`).join(`return _jmp(b-${cfKeyName})`);
  }
  s = s.replace(
    new RegExp(vip.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "=b-(-?\\d+)", "g"),
    "_jmp(b-$1)"
  );
  s = s.replace(
    new RegExp(vip.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "=b(?![%\\w])", "g"),
    "_jmp(b)"
  );
  s = s.split(`${vip}=0`).join(`_jmp(0)`);
  return s;
}

export function emitCursorPrelude(
  vip: string,
  nextName: string,
  invLit: string,
  mask: number,
  stride: number
): string {
  const m = mask & 0xffff;
  const st = (stride & 0xff) || 1;
  return (
    `local _e1,_e2,_lg=0,0,0;` +
    `local _inv=${invLit};` +
    `local function _bind(_p) ` +
    `_e1=bit32.bxor(_p or 0,${m});` +
    `_e2=bit32.band(((_p or 0)*${st})+_e1,65535);` +
    `_lg=(_inv and _inv[_p]) or 0;` +
    `${vip}=_p end;` +
    `local function _adv(_n) local _p=${vip};local _i=0;` +
    `while _i<_n do _p=${nextName}[_p] or 0;_i=_i+1 end;_bind(_p);return _p end;` +
    `local function _jmp(_p) _bind(_p);return _p end;`
  );
}
