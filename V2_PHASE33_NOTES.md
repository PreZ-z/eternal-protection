# V2 Phase 33 — Eternal Mist / anti-dump iterators / soaLit poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift, Ash, Vein.

## Goal

1. New custom micro-layer **Eternal Mist** fog-sealing Vein ciphertext so Vein words are not static in the VIP body.
2. Further anti-dump: poison `__iter`/`__tostring` on Pulse K/_SP; deeper reinforce wipe + next-walk scrub.
3. Polymorphic: per-build **soaLitStyle** for SoA O/A/B/C literal emission.
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump deepen (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| `__iter` / `__tostring` poison | Pulse K proxy + `_SP` mt | Luau iterators / logger pretty-print yield empty |
| `_SP` behind mt | after seal | pairs/ipairs/iter/tostring poisoned; `__metatable=false` |
| Reinforce wipe | `emitPulseAntiDumpReinforceLua` | Zero-fill up to **2048**; proxy rawget probe **64** |
| next-walk scrub | reinforce on non-proxy tables | Hash-part leftover strings nilled |
| Mist temp scrub | VIP body `postDecryptScrub` | Nil `_ms*` / `_emKS` + Vein/Ash/Spark temps |
| Inner AT `debug.getupvalue` | `inner-at` site 10 | Absent/normal fn → XOR `0x2A`; weird type → poison (key-bound) |

No outer AT islands (Phase 22). Logger/dump probes stay key-bound into Weave/Tide/VIP-mac salts only.

## B) Eternal Mist

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-mist.ts` |
| Mixer | Fog-diffusion: vapor XOR + dew ADD + mist rotate across 8-bit fog/dew lanes + condensation fold |
| Distinct from | Vein hemocapillary 16-bit / Ash sift / Spark arc-flash / Drift plate / Pulse heartbeat / Coil Feistel |
| Surface | Mist-seal Vein-sealed seed/oddMul/salt + expect/CFK |
| Runtime | Fused Mist-open → Vein-open → Ash/Spark-open → Coil-open |
| Flag | `mist=1` in Hostile build log |

## C) Polymorphic deltas (Phase 33)

| Dimension | Prior | Phase 33 |
|-----------|-------|----------|
| VIP naming / nest / loop / argTokens / numRadix | Phase 28–32 | retained |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: soaLitStyle** | fixed decimal SoA literals | per-build `pickSoaLitStyle` → 0 decimal / 1 hex / 2 mixed / 3 upper-hex-wide (`soaLit=N`) |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte\|sub\|gsub\|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `mist=1 vein=1 ash=1 spark=1 antiDump=1 soaLit=* argTokens=1 innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Mist u32 roundtrip | **true** (128/128) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-mist.ts` **(new)**
- `src/vm/eternal-vein.ts` (Vein-from-var open helpers for Mist)
- `src/vm/eternal-pulse.ts`
- `src/vm/vip-soa-runtime.ts` (`pickSoaLitStyle` / `emitSoaLiteral`)
- `src/vm/reg-vm-v2.ts`
- `src/vm/inner-at.ts` (site 10 getupvalue)
- `scripts/smoke-protect.mjs`
- `V2_PHASE33_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
