# V2 Phase 34 — Eternal Thorn / anti-dump deepen / soaPack poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift, Ash, Vein, Mist.

## Goal

1. New custom micro-layer **Eternal Thorn** barb-sealing Mist ciphertext so Mist words are not static in the VIP body.
2. Further anti-dump: poison `__call` on Pulse K/_SP; deepen reinforce wipe + next-walk + second array pass; inner-AT `debug.getlocal`.
3. Polymorphic: per-build **soaPackStyle** for SoA table packing shape (independent of soaLit).
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump deepen (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| `__call` poison | Pulse K proxy + `_SP` mt | Call-as-function dumps yield nil |
| Reinforce wipe | `emitPulseAntiDumpReinforceLua` | Zero-fill up to **4096**; proxy rawget probe **128** |
| next-walk + 2nd array | reinforce on non-proxy tables | Hash-part strings zero-filled then nilled; second array pass |
| Thorn temp scrub | VIP body `postDecryptScrub` | Nil `_th*` / `_etKS` + Mist/Vein/Ash/Spark temps |
| Inner AT `debug.getlocal` | `inner-at` site 11 | Absent/normal fn → ADD `0x3C`; weird type → poison (key-bound) |

No outer AT islands (Phase 22). Logger/dump probes stay key-bound into Weave/Tide/VIP-mac salts only.

## B) Eternal Thorn

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-thorn.ts` |
| Mixer | Barb-pierce: tip XOR + shaft ADD + thorn rotate across 8-bit tip/shaft lanes + pierce fold |
| Distinct from | Mist fog/dew / Vein hemocapillary 16-bit / Ash sift / Spark arc-flash / Drift plate / Pulse heartbeat / Coil Feistel |
| Surface | Thorn-seal Mist-sealed seed/oddMul/salt + expect/CFK |
| Runtime | Fused Thorn-open → Mist-open → Vein-open → Ash/Spark-open → Coil-open |
| Flag | `thorn=1` in Hostile build log |

## C) Polymorphic deltas (Phase 34)

| Dimension | Prior | Phase 34 |
|-----------|-------|----------|
| VIP naming / nest / loop / argTokens / numRadix / soaLit | Phase 28–33 | retained |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: soaPackStyle** | fixed `local N={…}` | per-build `pickSoaPackStyle` → 0 assign / 1 split-decl / 2 IIFE / 3 do-local (`soaPack=N`) |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte\|sub\|gsub\|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `thorn=1 mist=1 vein=1 ash=1 spark=1 antiDump=1 soaPack=* soaLit=* argTokens=1 innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Thorn u32 roundtrip | **true** (128/128) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-thorn.ts` **(new)**
- `src/vm/eternal-mist.ts` (Mist-from-var open helpers for Thorn)
- `src/vm/eternal-pulse.ts`
- `src/vm/vip-soa-runtime.ts` (`pickSoaPackStyle` / `emitSoaLiteral` pack)
- `src/vm/reg-vm-v2.ts`
- `src/vm/inner-at.ts` (site 11 getlocal)
- `scripts/smoke-protect.mjs`
- `V2_PHASE34_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
