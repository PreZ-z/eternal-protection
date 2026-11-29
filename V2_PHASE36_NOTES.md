# V2 Phase 36 — Eternal Crag / anti-dump deepen / handlerOrder poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift, Ash, Vein, Mist, Thorn, Flint.

## Goal

1. New custom micro-layer **Eternal Crag** cliff-shear-sealing Flint ciphertext so Flint words are not static in the VIP body.
2. Further anti-dump: poison `__eq` + refuse `__mode`; empty-proxy `__newindex` drops all writes; deepen reinforce wipe + fourth array pass; inner-AT `debug.setlocal`.
3. Polymorphic: per-build **handlerOrderStyle** for VIP handler decl order/group (independent of vipChunkStyle/soaPack/soaLit).
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump deepen (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| `__eq` poison | Pulse K proxy + `_SP` mt | Equality dumps always false |
| Refuse `__mode` | `__metatable=false` lock | Weak-table tricks blocked |
| Empty-proxy `__newindex` | Pulse K proxy | All writes dropped (anti-rehydrate) |
| Reinforce wipe | `emitPulseAntiDumpReinforceLua` | Zero-fill up to **16384**; proxy rawget probe **512**; fourth array pass |
| Crag temp scrub | VIP body `postDecryptScrub` | Nil `_cg*` / `_ecKS` + Flint/Thorn/etc. |
| Inner AT `debug.setlocal` | `inner-at` site 13 | Absent/normal fn → ADD `0x5E`; weird type → poison (key-bound) |

No outer AT islands (Phase 22). Logger/dump probes stay key-bound into Weave/Tide/VIP-mac salts only.

## B) Eternal Crag

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-crag.ts` |
| Mixer | Cliff-shear: shear XOR + ledge ADD cascade + cliff rotate across 8-bit shear/ledge lanes + ledge-fold |
| Distinct from | Flint flint-strike / Thorn tip-shaft barb-pierce / Mist fog-dew / Vein / Ash / Spark / Drift / Pulse / Coil / Ember |
| Surface | Crag-seal Flint-sealed seed/oddMul/salt + expect/CFK |
| Runtime | Fused Crag-open → Flint-open → Thorn-open → Mist-open → Vein-open → Ash/Spark-open → Coil-open |
| Flag | `crag=1` in Hostile build log |

## C) Polymorphic deltas (Phase 36)

| Dimension | Prior | Phase 36 |
|-----------|-------|----------|
| VIP naming / nest / loop / argTokens / numRadix / soaLit / soaPack / vipChunk | Phase 28–35 | retained |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: handlerOrderStyle** | insertion order | per-build `pickHandlerOrderStyle` → 0 shuffle / 1 reverse-ish groups / 2 stride-interleave / 3 nest-pair bundles (`hOrder=N`) |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte\|sub\|gsub\|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `crag=1 flint=1 thorn=1 mist=1 vein=1 ash=1 spark=1 antiDump=1 hOrder=* chunkStyle=* soaPack=* soaLit=* argTokens=1 innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Crag u32 roundtrip | **true** (asserted at build) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-crag.ts` **(new)**
- `src/vm/eternal-flint.ts` (Flint-from-var open helpers for Crag)
- `src/vm/eternal-pulse.ts`
- `src/vm/vip-soa-runtime.ts` (`pickHandlerOrderStyle` / `applyHandlerOrderStyle`)
- `src/vm/reg-vm-v2.ts`
- `src/vm/inner-at.ts` (site 13 setlocal)
- `scripts/smoke-protect.mjs`
- `V2_PHASE36_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
