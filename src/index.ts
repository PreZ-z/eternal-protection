export { lex, Lexer, type LexResult } from "./lexer/Lexer.js";
export { parse, parseWithErrors, Parser, type ParseResult } from "./parser/Parser.js";
export { obfuscate, printChunk, printExpression, type ObfuscatorOptions } from "./obfuscator/index.js";
export type { Token, SourceLocation } from "./tokens.js";
export type { Chunk, Statement, Expression } from "./ast/types.js";
export { validate, type ValidationResult, type ValidationError } from "./compiler/LuauCompiler.js";

/* ── V2 product API (register VM spine) ── */
export { protect, protectDetailed, chunkStats, type ProtectResult, type ProtectStats } from "./core/protect.js";
export {
  resolveProfile,
  type ProtectionProfile,
  type ProtectionTier,
  type ResolvedProfile,
} from "./core/ProtectionProfile.js";
export { generateRegVMV2 } from "./vm/reg-vm-v2.js";
export { regCompile } from "./vm/RegCompiler.js";
export type { RegBytecodeChunk, Constant as RegConstant } from "./vm/bytecode.js";
export { generateRegVM, type RegVMGenOptions, type RegVMLevel } from "./vm/reg-vm-gen.js";

/* ── Legacy stack VM — quarantined under src/legacy/stack-vm/ ── */
/**
 * @deprecated Stack VM removed from product. Use protect() / generateRegVMV2.
 * Strong warning: importing these pulls quarantined code; do not ship.
 */
export { compile } from "./legacy/stack-vm/Compiler.js";
/** @deprecated Stack bytecode types — prefer RegBytecodeChunk */
export type { BytecodeChunk, Constant } from "./vm/bytecode.js";
/**
 * @deprecated Stack VM generator. Use generateRegVM / generateRegVMV2.
 * Quarantined — not reachable from protect().
 */
export { generateVM, type VMGenOptions, type VMGenLevel } from "./legacy/stack-vm/vm-gen.js";
