# V2 Phase 35 — Eternal Flint / anti-dump deepen / vipChunk poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift, Ash, Vein, Mist, Thorn.

## Goal

1. New custom micro-layer **Eternal Flint** flint-strike-sealing Thorn ciphertext so Thorn words are not static in the VIP body.
2. Further anti-dump: poison `__concat` + string-refuse `__newindex` on Pulse K/_SP; deepen reinforce wipe + third array pass; inner-AT `debug.setupvalue`.
3. Polymorphic: per-build **vipChunkStyle** for VIP local-chunk grouping (independent of soaPack/soaLit).
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump deepen (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| `__concat` poison | Pulse K proxy + `_SP` mt | Concat dumps yield empty string |
| String-refuse `__newindex` | Pulse K proxy | String rehydrate writes dropped |
| Reinforce wipe | `emitPulseAntiDumpReinforceLua` | Zero-fill up to **8192**; proxy rawget probe **256**; third array pass |
| Flint temp scrub | VIP body `postDecryptScrub` | Nil `_fl*` / `_efKS` + Thorn/Mist/Vein/Ash/Spark temps |
| Inner AT `debug.setupvalue` | `inner-at` site 12 | Absent/normal fn → XOR `0x4D`; weird type → poison (key-bound) |

No outer AT islands (Phase 22). Logger/dump probes stay key-bound into Weave/Tide/VIP-mac salts only.

## B) Eternal Flint

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-flint.ts` |
| Mixer | Flint-strike: strike XOR + spark ADD cascade + flint rotate across 8-bit strike/flint lanes + spark-fold |
| Distinct from | Thorn tip/shaft barb-pierce / Mist fog/dew / Vein hemocapillary / Ash sift / Spark arc / Ember nibble / Drift plate / Pulse heartbeat / Coil Feistel |
| Surface | Flint-seal Thorn-sealed seed/oddMul/salt + expect/CFK |
| Runtime | Fused Flint-open → Thorn-open → Mist-open → Vein-open → Ash/Spark-open → Coil-open |
| Flag | `flint=1` in Hostile build log |

## C) Polymorphic deltas (Phase 35)

| Dimension | Prior | Phase 35 |
|-----------|-------|----------|
| VIP naming / nest / loop / argTokens / numRadix / soaLit / soaPack | Phase 28–34 | retained |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: vipChunkStyle** | flat shuffled decls | per-build `pickVipChunkStyle` → 0 flat / 1 pair-do / 2 single-do / 3 stream-vs-meta (`chunkStyle=N`) |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte\|sub\|gsub\|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `flint=1 thorn=1 mist=1 vein=1 ash=1 spark=1 antiDump=1 chunkStyle=* soaPack=* soaLit=* argTokens=1 innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Flint u32 roundtrip | **true** (asserted at build) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-flint.ts` **(new)**
- `src/vm/eternal-thorn.ts` (Thorn-from-var open helpers for Flint)
- `src/vm/eternal-pulse.ts`
- `src/vm/vip-soa-runtime.ts` (`pickVipChunkStyle` / `emitVipChunkDecls`)
- `src/vm/reg-vm-v2.ts`
- `src/vm/inner-at.ts` (site 12 setupvalue)
- `scripts/smoke-protect.mjs`
- `V2_PHASE35_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
