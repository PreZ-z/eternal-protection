# Phase 61 — Per-build mixers, mill permutation, IAT-bound K

Engine **0.11.0**. Four reconstruction holes closed; ten extras on the Hostile/Lite/Standard string path.

## Holes

1. **Seeds / hashes same across builds.** `createMixers(rng)` draws odd u32s that are not the stock golden-ratio set. `uniqueByteSalt`, Helix, Braid, Rift, Spin all consume `Mixers`. `emitMixLit` splits every mixer so `0x9E3779B9` never appears in the dump.
2. **One automatable decode loop.** Encrypt mills in one of 6 orders (`MILL_PERMS`) then Helix then Lattice. Decode is Lattice⁻¹ → Helix⁻¹ → reverse mills. Clan walk (ipairs / reverse / stride-2) is per-build. Decoy `_z` sits next to the real decoder and is never called.
3. **Static AT counters.** Outer `~=10` / `~=16` become `~=(a+b)`. Rbx and envlog are summed together; product `_mx` must not be 1. Hostile K salt xors `bit32.band(iatName,0xFF)` — IAT residue is mixed into string open, not a true/false flag.
4. **Predictable VM math.** `buildOpcodeRemap` xors `mix.m1` into wireSalt. VIP perm RNG uses `mix.m0` instead of `0x9e3779b9 * n`. Shuffle already consumes rng after mixers.

## Ten extras

1. Per-build Mixers on Lattice2Key / MultiLayerKey
2. 6 mill permutations (braid/rift/spin)
3. Clan walks
4. IAT-bound K salt (Hostile)
5. Opaque mixer literals
6. Per-build braidStep / spinMul
7. Outer expect a+b + interdependent sum
8. Decoder names from `mixIdent`
9. Decoy decoder
10. Mill extra scramble (k0⊕clan⊕spinMul)

## Standing bans (unchanged)

No AES/ChaCha, no stack VM, no 48th ARCH, no extra-at / poly-at / dump mill, no Kick / while-true freeze, do not poison on mere presence of hookfunction.

## Verify

- `cd engine && npm run build`
- `node dist/vm/semantic-layers-selftest.js`
- `npm run braid-k` / `rbx-at` / `envlog-at` / `smoke-protect` / `golden-protect`
- GET `/api/engine` → `0.11.0`
