/**
 * Hostile semantic-reconstruction stack
 *
 * Applied AFTER VIP perm + branch rewrite, BEFORE field-protect / stream /
 * weave / remap / Feistel. Bulk peel at runtime therefore leaves:
 *   execution-chain ciphertext + ONYX-masked + product-xored opcodes + live-at
 *   + result-chain + data-cf-masked JMP B
 * which the VIP loop peels per row. Nested protos share the same keys and
 * use a per-activation jump-target set + dest table.
 *
 * Order (Phase 55 + 67): JT collect + data-cf on plaintext O, then result-chain
 * xor, then live-at xor, then product xor, then ONYX additive mask, then
 * execution-chain. Live-at MUST NOT run before JT/data-cf (JMP decode would
 * see xored opcodes). ONYX MUST run before chain — add and XOR do not commute,
 * so a post-chain mask would make chain decrypt garbage.
 */

import {
  encodeExecutionChain,
  type ChainProfile,
} from "./execution-chain.js";
import {
  applyProductXorToOpcode,
  type ProductProfile,
} from "./product-automaton.js";
import {
  applyDataDrivenCf,
  type DataCfProfile,
} from "./data-driven-cf.js";
import {
  applyLiveAtBind,
  type LiveAtProfile,
} from "./eternal-live-at.js";
import {
  applyResultChain,
  emitDestLit,
  type ResultChainProfile,
} from "./eternal-result-chain.js";
import type { Constant } from "./bytecode.js";
import { applyOnyxMask, type OnyxProfile } from "./vm-family.js";

export type SoaCols = { O: number[]; A: number[]; B: number[]; C: number[] };

export function collectJumpTargets(
  soa: SoaCols,
  decode: (wire: number) => number,
  jmpSems: Set<number>,
  cfKey: number,
  argPerm?: number[][]
): number[] {
  const n = soa.O.length;
  const cols = [soa.A, soa.B, soa.C];
  const out: number[] = [];
  for (let i = 0; i < n; i++) {
    const sem = decode(soa.O[i]! & 0xff);
    if (!jmpSems.has(sem)) continue;
    const p = argPerm?.[sem] ?? [1, 2, 3];
    const bCol = (p[1]! - 1) as 0 | 1 | 2;
    const targetPhys = (cols[bCol]![i]! - cfKey) | 0;
    if (targetPhys >= 1 && targetPhys <= n) out.push(targetPhys);
  }
  return out;
}

export function emitJtLit(targets: number[]): string {
  const u = [...new Set(targets.filter((t) => (t | 0) > 0))];
  if (u.length === 0) return "{}";
  return `{${u.map((t) => `[${t}]=true`).join(",")}}`;
}

export type SemanticApplyResult = {
  jumpTargets: number[];
  destLit: string;
};

export function applyHostileSemanticStack(
  soa: SoaCols,
  opts: {
    decode: (wire: number) => number;
    jmpSems: Set<number>;
    cfKey: number;
    argPerm?: number[][];
    chain: ChainProfile;
    product: ProductProfile;
    dataCf: DataCfProfile;
    next: number[];
    entry: number;
    liveAt?: LiveAtProfile;
    iatExpected?: number;
    resultChain?: ResultChainProfile;
    K?: Constant[];
    /** Phase 67: ONYX additive mask after product, before chain. */
    onyx?: { profile: OnyxProfile; bind: number };
  }
): SemanticApplyResult {
  const jt = collectJumpTargets(
    soa,
    opts.decode,
    opts.jmpSems,
    opts.cfKey,
    opts.argPerm
  );
  jt.push(opts.entry | 0);
  const jumpTargets = [...new Set(jt.filter((t) => t > 0))];
  applyDataDrivenCf(soa, opts.decode, opts.jmpSems, opts.dataCf, opts.argPerm);
  let destLit = "{}";
  if (opts.resultChain) {
    const dest = applyResultChain(soa, {
      decode: opts.decode,
      argPerm: opts.argPerm,
      K: opts.K,
      next: opts.next,
      jumpTargets,
      profile: opts.resultChain,
      entry: opts.entry,
    });
    destLit = emitDestLit(dest);
  }
  if (opts.liveAt && opts.iatExpected != null) {
    applyLiveAtBind(soa.O, opts.iatExpected, opts.liveAt);
  }
  applyProductXorToOpcode(soa.O, soa.A, soa.B, opts.product);
  if (opts.onyx) applyOnyxMask(soa.O, opts.onyx.profile, opts.onyx.bind);
  encodeExecutionChain(
    soa,
    { ...opts.chain, jumpTargets },
    opts.next,
    opts.entry
  );
  return { jumpTargets, destLit };
}
