# V2 Phase 32 — Anti-dump deepen / Eternal Vein / numRadix poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift, Ash.

## Goal

1. Further anti-dump scrub; harden Pulse/Ash paths; no plaintext strings linger in outer.
2. Polymorphic: new dimension — randomized constant encoding **radix** / opaque number emission styles.
3. New custom micro-layer **Eternal Vein** fusing Ash+Spark under one hemocapillary seal.
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump / Pulse+Ash harden (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| Pulse `__index` | `emitPulseStringPoolLua` | Never returns residual `_SP` strings — table-decode only |
| Encoder drop | after seal | `_penc=nil` (encode path gone; decode-only) |
| `_SP` string scrub | after seal | `pairs(_SP)` drops any accidental string values |
| Reinforce wipe | `emitPulseAntiDumpReinforceLua` | Zero-fill up to **1024**; proxy rawget probe depth **32** |
| Vein/Ash/Spark temp scrub | VIP body `postDecryptScrub` | Nil `_vn*` / `_as*` / `_spEx` / `_evKS` / `_eaKS` / `_esKS` |
| Fused open scrub | Vein ceremony | Intermediate Vein→Ash/Spark temps nilled inside one `do` |

No outer AT islands (Phase 22). Logger/dump probes stay key-bound XOR/ADD into Weave/Tide/VIP-mac salts only.

## B) Eternal Vein

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-vein.ts` |
| Mixer | Hemocapillary: capillary rotate + hemoglobin XOR fold + clot ADD (serum/clot 16-bit lanes) |
| Distinct from | Ash sift/cinder / Spark arc-flash / Drift plate / Pulse heartbeat / Coil Feistel |
| Surface | Vein-seal Ash-sealed seed/oddMul/salt + Spark-sealed expect/CFK |
| Runtime | Fused Vein-open → Ash/Spark-open → Coil-open (tighter Ash+Spark ceremony) |
| Flag | `vein=1` in Hostile build log |

## C) Polymorphic deltas (Phase 32)

| Dimension | Prior | Phase 32 |
|-----------|-------|----------|
| VIP naming / nest / loop / argTokens | Phase 28–31 | retained |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: numRadixStyle** | ad-hoc polyNum styles | per-build `pickNumRadixStyle` → 0 hex-bias / 1 decimal-opaque / 2 radix-split / 3 mixed+Glass-heavy (`numRadix=N`) |
| New emission forms | — | radix-65536 split, radix-256 lanes, decimal digit-groups, mixed-case hex groups, triple opaque subtract |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte\|sub\|gsub\|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `vein=1 ash=1 spark=1 antiDump=1 numRadix=* argTokens=1 innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Vein u32 roundtrip | **true** (128/128) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-vein.ts` **(new)**
- `src/vm/eternal-pulse.ts`
- `src/vm/luraph-surface.ts`
- `src/vm/reg-vm-v2.ts`
- `src/vm/eternal-coil.ts`
- `scripts/smoke-protect.mjs`
- `V2_PHASE32_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
