# V2 Phase 37 — Eternal Ridge / anti-dump deepen / dispatchNest poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift, Ash, Vein, Mist, Thorn, Flint, Crag.

## Goal

1. New custom micro-layer **Eternal Ridge** ridge-fold-sealing Crag ciphertext so Crag words are not static in the VIP body.
2. Further anti-dump: reinforce wipe **32768** / proxy probe **1024** + fifth array pass; `_SP` `__len` poison; scrub Ridge temps; inner-AT `debug.getregistry`.
3. Polymorphic: per-build **dispatchNestStyle** for VIP dispatch wrap/shape (independent of handlerOrder/vipChunk/soaPack).
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump deepen (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| Reinforce wipe | `emitPulseAntiDumpReinforceLua` | Zero-fill up to **32768**; proxy rawget probe **1024**; **fifth** array pass |
| `_SP` `__len` poison | Pulse string-pool mt | Length dumps return 0 (pool reads stay keyed `__index`) |
| Ridge temp scrub | VIP body `postDecryptScrub` | Nil `_rd*` / `_erKS` + prior layer temps |
| Inner AT `debug.getregistry` | `inner-at` site 14 | Absent/normal fn → XOR `0x6F`; weird type → poison (key-bound) |

No outer AT islands (Phase 22). Logger/dump probes stay key-bound into Weave/Tide/VIP-mac salts only.

## B) Eternal Ridge

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-ridge.ts` |
| Mixer | Ridge-fold: crest XOR + trough SUB cascade + ridge rotate across 8-bit crest/trough lanes + trough-fold |
| Distinct from | Crag cliff-shear / Flint flint-strike / Thorn tip-shaft / Mist / Vein / Ash / Spark / Drift / Pulse / Coil / Ember |
| Surface | Ridge-seal Crag-sealed seed/oddMul/salt + expect/CFK |
| Runtime | Fused Ridge-open → Crag-open → Flint-open → Thorn-open → Mist-open → Vein-open → Ash/Spark-open → Coil-open |
| Crag helpers | `emitCragFusedOpenMacFromEncVarsLua` / `emitCragFusedOpenCfkFromEncVarLua` (FromEncVars nesting) |
| Temps | `_rdSd/_rdMul/_rdSa/_rdEx/_rdCf` + `_erKS` |
| Flag | `ridge=1` in Hostile build log |

## C) Polymorphic deltas (Phase 37)

| Dimension | Prior | Phase 37 |
|-----------|-------|----------|
| VIP naming / nest / loop / argTokens / numRadix / soaLit / soaPack / vipChunk / handlerOrder | Phase 28–36 | retained |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: dispatchNestStyle** | fixed dispatch emit | per-build `pickDispatchNestStyle` → 0 identity / 1 do+local alias wrap / 2 mutual half-fn nest / 3 inverted if/else tree emission (`dNest=N`) |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte\|sub\|gsub\|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `ridge=1 crag=1 flint=1 … dNest=* hOrder=* chunkStyle=* soaPack=* soaLit=* argTokens=1 innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Ridge u32 roundtrip | **true** (asserted at build) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-ridge.ts` **(new)**
- `src/vm/eternal-crag.ts` (Crag-from-var open helpers for Ridge)
- `src/vm/eternal-pulse.ts`
- `src/vm/vip-soa-runtime.ts` (`pickDispatchNestStyle` / `applyDispatchNestStyle`)
- `src/vm/reg-vm-v2.ts`
- `src/vm/inner-at.ts` (site 14 getregistry)
- `scripts/smoke-protect.mjs`
- `V2_PHASE37_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
