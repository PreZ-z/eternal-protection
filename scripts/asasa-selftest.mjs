#!/usr/bin/env node
/**
 * Phase 76 — ASASA / MDS / S-box quality / masking roundtrip.
 */
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

const engineRoot = new URL("../dist/vm/", import.meta.url);
const {
  gfMul,
  mixColumns4,
  invMixColumns4,
  sboxQuality,
  createAsasaProfile,
  asasaEncrypt,
  asasaMix,
} = await import(new URL("whitebox-asasa.js", engineRoot).href);

function rng(seed) {
  let x = seed >>> 0;
  return () => {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    return x / 4294967296;
  };
}

function assert(c, m) {
  if (!c) {
    console.error(`[asasa] FAIL ${m}`);
    process.exit(1);
  }
}

const col = [0x32, 0x43, 0xf6, 0xa8];
const mixed = mixColumns4(col);
const back = invMixColumns4(mixed);
assert(back.every((v, i) => v === col[i]), "MixColumns inverse");
assert(gfMul(0x57, 0x13) === 0xfe, "gfMul AES test vector 0x57*0x13=0xFE");

const p = createAsasaProfile(rng(0xA5A5A5A5));
const q = sboxQuality(p.sbox);
console.error(`[asasa] sbox nl=${q.nl} du=${q.du} av=${q.av.toFixed(3)} ok=${q.ok}`);
assert(q.du <= 16, "DU bounded");
assert(q.av > 3.2, "avalanche");

const x = 0x12345678;
const h = 0x11111111;
const y = asasaEncrypt(x, p, h);
const y2 = asasaMix(x, h, p);
assert(y === y2, "encrypt/mix alias");
assert(y !== x, "ASASA not identity");
assert(asasaEncrypt(x ^ 1, p, h) !== y, "input avalanche-ish");

let sameMask = 0;
for (let i = 0; i < 256; i++) if (p.masked[i] === p.sbox[i]) sameMask++;
assert(sameMask < 16, "masked LUT differs from raw S");

assert(p.extMul.every((m) => (m & 1) === 1), "external encoding odd mul");
assert(new Set(p.lane).size === 4, "lane perm is 0..3");

console.error("[asasa] PASS");
