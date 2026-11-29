#!/usr/bin/env node
/**
 * V2 Phase 12/13 — Size budget CI for Standard
 *
 * Fails if Standard protect output exceeds STANDARD_MAX_RATIO × source length.
 *
 * Phase 12 baseline (pre-shrink): min≈68, p50≈256, p95≈1470; N=1838 (~17KB fixed).
 * Phase 13 baseline (post-shrink, seed 0xE7E2A101, n=16):
 *   Standard out/in ratios: min≈22, p50≈85, p95=max≈439 (fixed RegVM ~5.3KB).
 *   N = ceil(p95 × 1.25) = 549
 *
 * Hostile: EXEMPT from the fail gate (envelope + VIP SoA + Lattice-4 is
 * intentionally large). Ratios are still printed for visibility.
 *
 * Usage: npm run size-budget
 * Requires: npm run build (dist/core/protect.js)
 */
import { readFileSync } from "fs";
import { protect } from "../dist/core/protect.js";

/** @see V2_PHASE13_NOTES.md — ceil(phase13_p95 * 1.25) */
export const STANDARD_MAX_RATIO = 549;

const SEED = 0xE7E2A101;

const FIXTURE = (name) =>
  readFileSync(new URL(`../tests/golden/${name}.lua`, import.meta.url), "utf-8");

/** Same corpus as golden-protect (micro + Phase 10/11 fixtures). */
const CASES = [
  { name: "arith", src: "print(1+2*3)" },
  { name: "locals", src: "local a=10; local b=a+5; print(b)" },
  { name: "tables", src: 'local t={x=1,y=2}; t.z=t.x+t.y; print(t.z)' },
  { name: "strings", src: 'print("hi".."!" )' },
  { name: "numeric_for", src: "local s=0; for i=1,5 do s=s+i end; print(s)" },
  {
    name: "pcall",
    src: "local ok,err=pcall(function() return 42 end); print(ok); print(err)",
  },
  {
    name: "namecall_self",
    src: 'local o={v=9}; function o:get() return self.v end; print(o:get())',
  },
  {
    name: "closure_upvalue",
    src: "local x=1; local function inc() x=x+1; return x end; print(inc()); print(inc()); print(x)",
  },
  {
    name: "nested_closure",
    src: "local function make(n) return function(x) return n+x end end; local f=make(10); print(f(5))",
  },
  {
    name: "generic_for",
    src: 'local t={a=1,b=2}; local s=0; for k,v in pairs(t) do s=s+v end; print(s)',
  },
  { name: "remote_eventish", src: FIXTURE("remote_eventish") },
  { name: "module_script", src: FIXTURE("module_script") },
  { name: "metatable_index", src: FIXTURE("metatable_index") },
  { name: "nested_factory", src: FIXTURE("nested_factory") },
  { name: "remotes_table", src: FIXTURE("remotes_table") },
  { name: "concat_chain", src: FIXTURE("concat_chain") },
];

function quietProtect(src, opts) {
  const err = console.error;
  const log = console.log;
  console.error = () => {};
  console.log = () => {};
  try {
    return protect(src, opts);
  } finally {
    console.error = err;
    console.log = log;
  }
}

const rows = [];
let failed = 0;

console.error(
  `[size-budget] Phase 13 — Standard max ratio N=${STANDARD_MAX_RATIO} (Hostile exempt)`
);

for (const c of CASES) {
  // Char length matches protect() string length (JS UTF-16 code units ≈ Lua source ASCII/UTF-8 here)
  const inChars = c.src.length;

  let stdOut;
  let hostOut;
  try {
    stdOut = quietProtect(c.src, { tier: "standard", seed: SEED });
    hostOut = quietProtect(c.src, { tier: "hostile", seed: SEED });
  } catch (e) {
    failed++;
    console.error(`[size-budget] ${c.name.padEnd(18)} FAIL protect: ${e.message}`);
    continue;
  }

  const rStd = stdOut.length / inChars;
  const rHost = hostOut.length / inChars;
  const pass = rStd <= STANDARD_MAX_RATIO;
  if (!pass) failed++;

  rows.push({
    name: c.name,
    in: inChars,
    std: stdOut.length,
    rStd,
    host: hostOut.length,
    rHost,
    pass,
  });

  console.error(
    `[size-budget] ${c.name.padEnd(18)} in=${String(inChars).padStart(4)} ` +
      `std=${String(stdOut.length).padStart(6)} r=${rStd.toFixed(2).padStart(8)} ` +
      `${pass ? "PASS" : "FAIL"}  ` +
      `host=${String(hostOut.length).padStart(6)} r=${rHost.toFixed(2)} (exempt)`
  );
}

const stdRatios = rows.map((r) => r.rStd).sort((a, b) => a - b);
const p95Idx = Math.min(stdRatios.length - 1, Math.ceil(stdRatios.length * 0.95) - 1);
console.error(
  `[size-budget] summary std ratios: min=${stdRatios[0]?.toFixed(2)} ` +
    `p50=${stdRatios[Math.floor(stdRatios.length * 0.5)]?.toFixed(2)} ` +
    `p95=${stdRatios[p95Idx]?.toFixed(2)} max=${stdRatios[stdRatios.length - 1]?.toFixed(2)} ` +
    `budget N=${STANDARD_MAX_RATIO}`
);
console.error(`[size-budget] done — failed=${failed}`);

if (failed > 0) {
  console.error("[size-budget] FAIL");
  process.exit(1);
}
console.error("[size-budget] PASS");
