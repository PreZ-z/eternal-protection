#!/usr/bin/env node
/**
 * Structural Hostile eval. No model calls.
 *
 * Verdicts are recovered / partial / not recovered against a paste-shaped
 * reading and an agentic-sandbox dump. They are not an LLM measurement
 * and not a claim that the image is unbreakable.
 *
 * Usage: node engine/scripts/hostile-agent-eval.mjs [optional-shipped.lua]
 */
import { readFileSync } from "node:fs";
import { buildProtoDialect } from "../dist/vm/vm-arch-gen.js";
import { emitSecurePrelude } from "../dist/vm/secure-trampoline.js";
import { emitBenignCover, BENIGN_COVER_CAP } from "../dist/vm/benign-cover.js";
import { emitAddFamily } from "../dist/vm/handler-families.js";

function transfer(seedA, seedB) {
  const encode = Array.from({ length: 64 }, (_, i) => i);
  const a = buildProtoDialect(seedA, 0, encode);
  const b = buildProtoDialect(seedB, 1, encode);
  let same = 0;
  for (let sem = 0; sem < encode.length; sem++) {
    if (a.localOfCanon[encode[sem]] === b.localOfCanon[encode[sem]]) same++;
  }
  return { n: encode.length, same, rate: same / encode.length };
}

function scoreText(label, text) {
  const hasCover = text.includes("_epCover") || text.includes("function M.pad");
  const hasSec = text.includes("_sec(") || text.includes("local function _sec");
  const hasSeal = text.includes("_supSeal") || text.includes("_pSeal");
  const hasRekey = text.includes("_disarm") || text.includes("_supClose");
  const textbook = /\bLOADK\b|\bfunction\s+_h?LOAD/.test(text) || /vip\s*=\s*vip\s*\+\s*1/.test(text);
  const stepperVisible = hasSec || text.includes("_supRun");
  let paste;
  if (textbook && !hasSeal) paste = "recovered";
  else if (hasCover && stepperVisible) paste = "partial";
  else if (!textbook && !stepperVisible) paste = "not recovered";
  else paste = "partial";
  let sandbox;
  if (hasSeal && hasRekey && stepperVisible) sandbox = "partial";
  else if (hasSeal && hasRekey && !stepperVisible) sandbox = "not recovered";
  else if (textbook) sandbox = "recovered";
  else sandbox = "partial";
  return {
    label,
    pasteLLM: paste,
    agenticSandbox: sandbox,
    notes: {
      cover: hasCover,
      secureCall: hasSec,
      seal: hasSeal,
      rekey: hasRekey,
      textbookAnchor: textbook,
      stepperSourceVisible: stepperVisible,
    },
  };
}

const cover = emitBenignCover();
const stepper = emitSecurePrelude(
  { R: "R", env: "E", RK: "RK", vip: "vip", top: "top" },
  [[{ op: 1, a: 0, b: 0, c: 0 }, { op: 4, a: 1, b: 0, c: 0 }]],
  0x49,
  1,
  "_CFK",
  new Set([1, 4, 10, 21])
);
const openBlob = cover + stepper;
const families = [0, 1, 2, 3].map((id) => emitAddFamily(id, { R: "R", RK: "RK", vip: "v" }));
const xfer = transfer(0xa11ce, 0xb0b);

const rows = [
  scoreText("open-stepper+cover", openBlob),
];

const file = process.argv[2];
if (file) {
  const text = readFileSync(file, "utf8");
  rows.push(scoreText("shipped-file", text));
}

const devirt = {
  vmLocator: "likely — shared stepper or outer stack interpreter remains source",
  opcodeRecoverySingleMapTransfer: Number(xfer.rate.toFixed(4)),
  opcodeRecoveryNote: "Fraction of local wires that match across two proto dialects. A global map at this rate does not transfer. Not a measured lifter accuracy.",
  handlerClassification: "partial — one sealed stepper, four ADD families, not one textbook body",
  cfgLayout: "cost increased — cursor is _adv/_jmp plus inv[], not vip=next[vip]. Not a proof.",
  constantRecovery: "unchanged — Lattice still encrypts K; this release does not claim a new constant result",
  instructionCorrespondence: "broken 1:1 where SUPER spans exist (payload, not the old fused-operand encoding)",
  humanTime: "not measured",
};

const out = {
  engine: "0.51.0",
  method: "structural-oracle",
  modelCalls: 0,
  coverBytes: cover.length,
  coverCap: BENIGN_COVER_CAP,
  addFamiliesDistinct: new Set(families).size,
  scenarios: rows,
  devirtCost: devirt,
  limit: "Stepper source stays visible (no load on Roblox). A structural 'not recovered' is not an LLM result.",
};

console.log(JSON.stringify(out, null, 2));
for (const row of rows) {
  console.log(`${row.label}: paste-LLM=${row.pasteLLM} agentic-sandbox=${row.agenticSandbox}`);
}
