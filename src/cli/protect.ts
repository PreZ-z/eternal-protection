#!/usr/bin/env node
/**
 * Eternal Protection V2 CLI — register VM only (no stack path).
 * Usage: node dist/cli/protect.js [--tier lite|standard|hostile] [-o out.lua] input.lua
 */

import { readFileSync, writeFileSync } from "fs";
import { protect } from "../core/protect.js";
import type { ProtectionTier } from "../core/ProtectionProfile.js";

const args = process.argv.slice(2);

function usage(): never {
  console.error(
    "Usage: node dist/cli/protect.js [--tier lite|standard|hostile] [-o out.lua] input.lua"
  );
  process.exit(1);
}

let tier: ProtectionTier = "standard";
const tierIdx = args.findIndex((a) => a === "--tier");
if (tierIdx >= 0) {
  const v = args[tierIdx + 1];
  if (v !== "lite" && v !== "standard" && v !== "hostile") usage();
  tier = v;
}

const outIndex = args.findIndex((a) => a === "-o" || a === "--output");
const outFile = outIndex >= 0 ? args[outIndex + 1] : null;

const skip = new Set<number>();
if (tierIdx >= 0) {
  skip.add(tierIdx);
  skip.add(tierIdx + 1);
}
if (outIndex >= 0) {
  skip.add(outIndex);
  skip.add(outIndex + 1);
}

const fileArgs = args.filter((a, i) => !skip.has(i) && !a.startsWith("-"));
const file = fileArgs[0];
if (!file) usage();

const source = readFileSync(file, "utf-8");
console.error(`[protect] input=${file} tier=${tier} chars=${source.length}`);

const t0 = Date.now();
const output = protect(source, tier);
const elapsed = Date.now() - t0;
console.error(`[protect] output=${output.length} chars (${elapsed}ms)`);

if (outFile) {
  writeFileSync(outFile, output, "utf-8");
  console.error(`[protect] written ${outFile}`);
} else {
  process.stdout.write(output);
}
