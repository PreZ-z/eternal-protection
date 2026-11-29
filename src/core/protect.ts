/**
 * Eternal Protection V2 — unified protect() entry
 *
 * Pipeline (ARCHITECTURE_V2.md):
 *   source → lex → parse → obfuscate(renameLocals) → regCompile → permuteK → generateRegVMV2
 *
 * Deliberately NOT on the VM path:
 *   - scrambleControlFlow (AST CFF — weak opaques, size blowup)
 *   - encodeStrings (VM owns K encryption)
 */

import { lex } from "../lexer/Lexer.js";
import { parse } from "../parser/Parser.js";
import { obfuscate } from "../obfuscator/Obfuscator.js";
import { regCompile } from "../vm/RegCompiler.js";
import { generateRegVMV2 } from "../vm/reg-vm-v2.js";
import { permuteConstants } from "../vm/k-perm.js";
import { RegOp, type RegBytecodeChunk } from "../vm/bytecode.js";
import {
  resolveProfile,
  type ProtectionProfile,
  type ProtectionTier,
} from "./ProtectionProfile.js";

/** FNV-1a-ish source mix — stable for a run; stronger than Date.now()-only seeds. */
export function hashSource(source: string): number {
  let h = 0x811c9dc5 >>> 0;
  for (let i = 0; i < source.length; i++) {
    h ^= source.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  h ^= source.length >>> 0;
  h = Math.imul(h, 0x01000193) >>> 0;
  return h >>> 0;
}

/**
 * Mix profile seed with source hash.
 * Same (source, seed) → same effective seed; auto Date.now seeds are not Date.now-only.
 */
export function mixPolymorphicSeed(seed: number, source: string): number {
  const srcHash = hashSource(source);
  return (seed ^ srcHash ^ Math.imul(srcHash ^ (seed >>> 16), 0x9e3779b9)) >>> 0;
}

const BRANCH_OPS = new Set<number>([
  RegOp.JMP as number,
  RegOp.EQ as number,
  RegOp.LT as number,
  RegOp.LE as number,
  RegOp.TEST as number,
  RegOp.TESTSET as number,
  RegOp.FORPREP as number,
  RegOp.FORLOOP as number,
  RegOp.TFORLOOP as number,
  RegOp.FUSED_TEST_JMP as number,
  RegOp.FUSED_EQ_JMP as number,
  RegOp.FUSED_LT_JMP as number,
  RegOp.FUSED_LE_JMP as number,
  RegOp.FUSED_TESTSET_JMP as number,
]);

export type ProtectStats = {
  protos: number;
  insns: number;
  blocks: number;
  nregs: number;
  maxLive: number;
  constants: number;
};

export function chunkStats(chunk: RegBytecodeChunk): ProtectStats {
  let protos = 0;
  let insns = 0;
  let blocks = 0;
  let nregs = 0;
  let constants = 0;
  const walk = (c: RegBytecodeChunk) => {
    protos += 1;
    const n = c.nInstructions || (c.code.length >> 2);
    insns += n;
    let b = 1;
    for (let i = 0; i < c.code.length; i += 4) {
      if (BRANCH_OPS.has(c.code[i]!)) b += 1;
    }
    blocks += b;
    nregs = Math.max(nregs, c.maxRegs | 0);
    constants += c.K.length;
    if (c.protos) for (const p of c.protos) walk(p);
  };
  walk(chunk);
  return { protos, insns, blocks, nregs, maxLive: nregs, constants };
}

export type ProtectResult = {
  output: string;
  stats: ProtectStats;
  seed: number;
  tier: ProtectionTier;
};

function compileChunk(
  source: string,
  profile?: Partial<ProtectionProfile> | ProtectionTier
) {
  const resolved = resolveProfile(profile);
  resolved.seed = mixPolymorphicSeed(resolved.seed, source);

  const { tokens, errors: lexErrors } = lex(source);
  if (lexErrors.length > 0) {
    throw new Error(
      `Lexer errors: ${lexErrors.map((e) => e.message).join("; ")}`
    );
  }

  const ast = parse(tokens);

  const renamed = obfuscate(ast, {
    renameLocals: true,
    preserveGlobals: true,
  });

  const chunk = regCompile(renamed);
  permuteConstants(chunk, resolved.seed);
  return { chunk, resolved };
}

export function protectDetailed(
  source: string,
  profile?: Partial<ProtectionProfile> | ProtectionTier
): ProtectResult {
  const { chunk, resolved } = compileChunk(source, profile);
  const stats = chunkStats(chunk);
  const output = generateRegVMV2(chunk, resolved);
  return { output, stats, seed: resolved.seed, tier: resolved.tier };
}

export function protect(
  source: string,
  profile?: Partial<ProtectionProfile> | ProtectionTier
): string {
  return protectDetailed(source, profile).output;
}
