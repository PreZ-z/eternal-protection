#!/usr/bin/env node
/**
 * Legacy obfuscate CLI.
 * Stack VM (`--vm`) removed from product — use `eternal protect --tier …`.
 */

import { readFileSync, writeFileSync } from "fs";
import { lex } from "../lexer/Lexer.js";
import { parse } from "../parser/Parser.js";
import { obfuscate } from "../obfuscator/Obfuscator.js";
import { encodeStrings } from "../obfuscator/StringEncoder.js";
import { scrambleControlFlow } from "../obfuscator/ControlFlowScrambler.js";
import { printChunk } from "../obfuscator/Printer.js";

const args = process.argv.slice(2);
const noRename = args.includes("--no-rename");
const noPreserve = args.includes("--no-preserve");
const encodeStringsOpt = args.includes("--encode-strings");
const noEncode = args.includes("--no-encode");
const scrambleOpt = args.includes("--scramble");
const vmOpt = args.includes("--vm");
const outIndex = args.findIndex((a) => a === "-o" || a === "--output");
const outFile = outIndex >= 0 ? args[outIndex + 1] : null;
const fileArgs = args.filter(
  (a, i) =>
    !a.startsWith("-") && (outIndex < 0 || i < outIndex || i > outIndex + 1)
);
const file = fileArgs[0];

if (vmOpt) {
  console.error(
    "stack VM removed from product; use protect --tier (lite|standard|hostile)"
  );
  process.exit(1);
}

const source = file
  ? readFileSync(file, "utf-8")
  : `local x = 42
local name = "World"
print("Hello " .. name)
function foo(a, b)
  return a + b
end
`;

const { tokens, errors } = lex(source);
if (errors.length > 0) {
  console.error("Lexer-Fehler:", errors);
  process.exit(1);
}

let ast = parse(tokens);
if (encodeStringsOpt && !noEncode) {
  ast = encodeStrings(ast, { enabled: true });
}
if (scrambleOpt) {
  ast = scrambleControlFlow(ast, { enabled: true });
}

const obfuscated = obfuscate(ast, {
  renameLocals: !noRename,
  preserveGlobals: !noPreserve,
});
const output = printChunk(obfuscated);

if (outFile) {
  writeFileSync(outFile, output, "utf-8");
  console.error(`Obfuskiert nach ${outFile}`);
} else {
  console.log(output);
}
