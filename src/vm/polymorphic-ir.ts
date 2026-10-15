/**
 * Luraph-class Polymorphic IR
 * Static code table holds decoy opcodes; runtime restores real ops before fetch.
 * Must write ROT-encrypted values when rot is enabled (same formula as serializeRegCode).
 */

export type PolyRng = () => number;

export type PolyPatch = {
  index: number; // 1-based Lua index of op word
  trueOp: number;
  decoyOp: number;
};

export function planPolymorphicPatches(
  code: number[],
  rng: PolyRng,
  maxPatches = 12
): PolyPatch[] {
  const opSlots: number[] = [];
  for (let i = 0; i + 3 < code.length; i += 4) opSlots.push(i);
  if (opSlots.length === 0) return [];
  const n = Math.min(maxPatches, Math.max(2, Math.floor(opSlots.length * 0.35)));
  const picked = new Set<number>();
  const patches: PolyPatch[] = [];
  let guard = 0;
  while (patches.length < n && guard++ < 500) {
    const slot = opSlots[Math.floor(rng() * opSlots.length)]!;
    if (picked.has(slot)) continue;
    picked.add(slot);
    const trueOp = code[slot]! & 0xff;
    let decoy = (trueOp + 17 + Math.floor(rng() * 40)) & 0xff;
    if (decoy === trueOp) decoy = (trueOp + 1) & 0xff;
    patches.push({ index: slot + 1, trueOp, decoyOp: decoy });
  }
  return patches;
}

export function applyDecoysToCode(code: number[], patches: PolyPatch[]): void {
  for (const p of patches) {
    const i = p.index - 1;
    if (i >= 0 && i < code.length) code[i] = p.decoyOp;
  }
}

function rotK1(luaIp: number, rotSeed: number, rotStep: number, rotStep2: number): number {
  return (rotSeed ^ ((luaIp * rotStep) & 0xff) ^ ((luaIp * luaIp * rotStep2) & 0xff)) & 0xff;
}

/**
 * Restore true opcodes. When rot active, write encrypted form so fetch XOR yields trueOp.
 */
export function emitPolymorphicRestore(
  codeName: string,
  patches: PolyPatch[],
  rng: PolyRng,
  rot?: { seed: number; step: number; step2: number }
): string {
  if (patches.length === 0) return "";
  const st = "_" + Math.floor(rng() * 1e6).toString(36);
  const states: number[] = [];
  const used = new Set<number>();
  for (let i = 0; i < patches.length; i++) {
    let s = 0x200 + Math.floor(rng() * 0xd00);
    while (used.has(s)) s = 0x200 + Math.floor(rng() * 0xd00);
    used.add(s);
    states.push(s);
  }
  let end = 0x1000 + Math.floor(rng() * 0x500);
  while (used.has(end)) end++;
  used.add(end);

  let body = `local ${st}=${states[0]};while true do `;
  for (let i = 0; i < patches.length; i++) {
    const p = patches[i]!;
    const next = i + 1 < patches.length ? states[i + 1]! : end;
    let val = p.trueOp;
    if (rot && rot.seed > 0) {
      val = (p.trueOp ^ rotK1(p.index, rot.seed, rot.step, rot.step2)) & 0xff;
    }
    body +=
      `if ${st}==${states[i]} then ` +
      `${codeName}[${p.index}]=${val};` +
      `${st}=${next}; `;
    // no Lua `continue` — while-loop re-evaluates after state update
  }
  body += `elseif ${st}==${end} then break else break end end`;
  return body;
}

export function emitOperandIdentityPatches(
  codeName: string,
  codeLen: number,
  rng: PolyRng
): string {
  if (codeLen < 8) return "";
  const n = 2 + Math.floor(rng() * 3);
  const parts: string[] = [];
  for (let i = 0; i < n; i++) {
    let idx = 1 + Math.floor(rng() * (codeLen - 1));
    if (idx % 4 === 0) idx = Math.min(idx + 1, codeLen - 1);
    const luaIdx = idx + 1;
    const k = 1 + Math.floor(rng() * 200);
    parts.push(
      `do local _i=${luaIdx};local _k=${k};` +
        `${codeName}[_i]=bit32.bxor(${codeName}[_i] or 0,_k);` +
        `${codeName}[_i]=bit32.bxor(${codeName}[_i] or 0,_k) end`
    );
  }
  return parts.join(";");
}
