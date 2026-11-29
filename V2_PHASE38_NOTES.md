# V2 Phase 38 — Eternal Spur / anti-dump deepen / macFoldStyle poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift, Ash, Vein, Mist, Thorn, Flint, Crag, Ridge.

## Goal

1. New custom micro-layer **Eternal Spur** spur-pierce-sealing Ridge ciphertext so Ridge words are not static in the VIP body.
2. Further anti-dump: reinforce wipe **65536** / proxy probe **2048** + sixth array pass; deepen `_SP` `__pairs`/`__ipairs`; scrub Spur temps; inner-AT `debug.getmetatable`.
3. Polymorphic: per-build **macFoldStyle** for VIP mac accumulate surface (independent of dispatchNest/handlerOrder/vipChunk/soaPack).
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump deepen (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| Reinforce wipe | `emitPulseAntiDumpReinforceLua` | Zero-fill up to **65536**; proxy rawget probe **2048**; **sixth** array pass |
| `_SP` `__pairs`/`__ipairs` deepen | Pulse string-pool mt | Empty iterators + wipe sentinel on dump walk |
| Spur temp scrub | VIP body `postDecryptScrub` | Nil `_su*` / `_euKS` + prior layer temps |
| Inner AT `debug.getmetatable` | `inner-at` site 15 / `iatSite14` | Absent/normal fn → ADD `0x81`; weird type → poison (key-bound) |

No outer AT islands (Phase 22). Logger/dump probes stay key-bound into Weave/Tide/VIP-mac salts only.

## B) Eternal Spur

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-spur.ts` |
| Mixer | Spur-pierce: tip XOR + heel ADD cascade + spur rotate across 8-bit tip/heel lanes + heel-fold |
| Distinct from | Ridge crest/trough / Crag cliff-shear / Flint flint-strike / Thorn tip-shaft / Mist / Vein / Ash / Spark / Drift / Pulse / Coil / Ember |
| Surface | Spur-seal Ridge-sealed seed/oddMul/salt + expect/CFK |
| Runtime | Fused Spur-open → Ridge-open → Crag-open → Flint-open → Thorn-open → Mist-open → Vein-open → Ash/Spark-open → Coil-open |
| Ridge helpers | `emitRidgeFusedOpenMacFromEncVarsLua` / `emitRidgeFusedOpenCfkFromEncVarLua` (FromEncVars nesting) |
| Temps | `_suSd/_suMul/_suSa/_suEx/_suCf` + `_euKS` (avoid Spark `_spEx`) |
| Flag | `spur=1` in Hostile build log |

## C) Polymorphic deltas (Phase 38)

| Dimension | Prior | Phase 38 |
|-----------|-------|----------|
| VIP naming / nest / loop / argTokens / numRadix / soaLit / soaPack / vipChunk / handlerOrder / dispatchNest | Phase 28–37 | retained |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: macFoldStyle** | fixed VIP mac fold Lua | per-build `pickMacFoldStyle` → 0 identity / 1 XOR-then-ADD operand swap / 2 rotate-mix nested / 3 mul-mix temps (`mFold=N`) — same final mac |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte\|sub\|gsub\|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `spur=1 ridge=1 crag=1 … mFold=* dNest=* hOrder=* chunkStyle=* soaPack=* soaLit=* argTokens=1 innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Spur u32 roundtrip | **true** (asserted at build) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-spur.ts` **(new)**
- `src/vm/eternal-ridge.ts` (Ridge-from-var open helpers for Spur)
- `src/vm/eternal-pulse.ts`
- `src/vm/vip-mac.ts` (`pickMacFoldStyle` / fold surface variants)
- `src/vm/vip-soa-runtime.ts` (macFoldStyle opt + re-export)
- `src/vm/reg-vm-v2.ts`
- `src/vm/inner-at.ts` (site 15 getmetatable)
- `scripts/smoke-protect.mjs`
- `V2_PHASE38_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
