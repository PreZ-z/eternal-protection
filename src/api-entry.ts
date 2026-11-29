import { lex } from "./lexer/Lexer.js";
import { parse } from "./parser/Parser.js";
import { obfuscate } from "./obfuscator/Obfuscator.js";
import { printChunk, printChunkOneLine } from "./obfuscator/Printer.js";
import { protect } from "./core/protect.js";
import type { ProtectionTier } from "./core/ProtectionProfile.js";

/**
 * API obfuscate entry (V2).
 * Default: protect({ tier: "standard" }) — register spine only.
 * Stack vmType rejected. Prefer opts.tier → protect().
 */
export function obfuscateCode(
  code: string,
  opts: Record<string, unknown> = {}
): string {
  const noRename = opts.noRename === true;
  const noPreserve = opts.noPreserve === true;
  const oneLineOpt = opts.oneLine === true;
  const vmType = opts.vmType as string | undefined;
  const tierOpt = opts.tier as string | undefined;

  if (vmType === "stack") {
    throw new Error(
      'vmType "stack" removed from product; use protect --tier lite|standard|hostile'
    );
  }

  // AST-only escape hatch
  if (vmType === "none") {
    const { tokens, errors: lexErrors } = lex(code);
    if (lexErrors.length > 0) {
      throw new Error(
        "Lexer: " + lexErrors.map((e: { message: string }) => e.message).join("; ")
      );
    }
    const ast = parse(tokens);
    const obfuscated = obfuscate(ast, {
      renameLocals: !noRename,
      preserveGlobals: !noPreserve,
    });
    return oneLineOpt ? printChunkOneLine(obfuscated) : printChunk(obfuscated);
  }

  const tier: ProtectionTier =
    tierOpt === "lite" || tierOpt === "standard" || tierOpt === "hostile"
      ? tierOpt
      : "standard";

  return protect(code, {
    tier,
    seed: typeof opts.seed === "number" ? opts.seed : undefined,
    outerBlob: opts.outerBlob === true ? true : undefined,
    cff: opts.cff === true ? true : undefined,
  });
}
