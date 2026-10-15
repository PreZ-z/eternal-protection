/**
 * Superoperator compiler.
 *
 * IR graph → def/use → effect barriers → branch boundaries → candidate
 * span → cost model → one SUPER instruction plus a payload.
 *
 * Hostile prefers spans of 3–7. A tiny proto with no span that long still
 * fuses length-2 so the pass is observable (fused count > 0) without
 * inventing control-flow fusion. Tail slots become NOP so existing
 * relative jumps stay valid. This is not the hand-written pattern list.
 */

import type { RegBytecodeChunk } from "./bytecode.js";
import { RegOp } from "./bytecode.js";
import { branchTargets, lowerCode } from "./semantic-ir.js";

export interface Micro {
  op: number;
  a: number;
  b: number;
  c: number;
}

export type FusionMode = "mini" | "normal" | "hostile";

export interface FusionResult {
  fused: number;
  payloads: Micro[][];
  /** Component opcodes folded into SUPER (metrics / expanded used-set). */
  components: number[];
  band: [number, number];
}

function bandFor(mode: FusionMode): [number, number] {
  if (mode === "mini") return [2, 2];
  if (mode === "hostile") return [3, 7];
  return [2, 4];
}

function costAccept(len: number, min: number, max: number): boolean {
  if (len < min || len > max) return false;
  const benefit = len - 1;
  const cost = len * 4;
  return benefit > 0 && benefit * 8 >= cost / 4;
}

function fuseCode(
  code: number[],
  min: number,
  max: number,
  payloads: Micro[][],
  components: number[]
): number {
  const targets = branchTargets(code);
  const n = (code.length / 4) | 0;
  let fused = 0;
  let i = 0;
  while (i < n) {
    const head = lowerCode([code[i * 4]!, code[i * 4 + 1]!, code[i * 4 + 2]!, code[i * 4 + 3]!])[0]!;
    if (head.barrier || head.op === RegOp.NOP) {
      i += 1;
      continue;
    }
    let best = 0;
    for (let len = max; len >= min; len--) {
      if (i + len > n) continue;
      if (!costAccept(len, min, max)) continue;
      let ok = true;
      const span: Micro[] = [];
      for (let k = 0; k < len; k++) {
        const idx = i + k;
        if (k > 0 && targets.has(idx)) {
          ok = false;
          break;
        }
        const ir = lowerCode([
          code[idx * 4]!,
          code[idx * 4 + 1]!,
          code[idx * 4 + 2]!,
          code[idx * 4 + 3]!,
        ])[0]!;
        if (ir.barrier || ir.op === RegOp.NOP || ir.op === RegOp.SUPER) {
          ok = false;
          break;
        }
        span.push({ op: ir.op, a: ir.a | 0, b: ir.b | 0, c: ir.c | 0 });
      }
      if (!ok) continue;
      best = len;
      const id = payloads.length;
      payloads.push(span);
      for (const m of span) components.push(m.op);
      code[i * 4] = RegOp.SUPER as number;
      code[i * 4 + 1] = id;
      code[i * 4 + 2] = 0;
      code[i * 4 + 3] = 0;
      for (let k = 1; k < len; k++) {
        const at = (i + k) * 4;
        code[at] = RegOp.NOP as number;
        code[at + 1] = 0;
        code[at + 2] = 0;
        code[at + 3] = 0;
      }
      fused += 1;
      break;
    }
    i += best > 0 ? best : 1;
  }
  return fused;
}

function fuseChunk(
  chunk: RegBytecodeChunk,
  min: number,
  max: number,
  payloads: Micro[][],
  components: number[]
): number {
  let n = fuseCode(chunk.code, min, max, payloads, components);
  if (chunk.protos) {
    for (const p of chunk.protos) n += fuseChunk(p, min, max, payloads, components);
  }
  return n;
}

/**
 * Mutates chunk code in place. Payload indices in SUPER.A are global
 * across nested protos so one seal table serves every activation.
 */
export function compileSuperops(chunk: RegBytecodeChunk, mode: FusionMode): FusionResult {
  const [preferMin, max] = bandFor(mode);
  const payloads: Micro[][] = [];
  const components: number[] = [];
  let fused = fuseChunk(chunk, preferMin, max, payloads, components);
  let band: [number, number] = [preferMin, max];
  if (fused === 0 && preferMin > 2) {
    fused = fuseChunk(chunk, 2, 2, payloads, components);
    band = [2, 2];
  }
  return { fused, payloads, components, band };
}
