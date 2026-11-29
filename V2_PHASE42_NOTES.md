# V2 Phase 42 — Eternal Tusk / anti-dump deepen / tuskIdxStyle poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift, Ash, Vein, Mist, Thorn, Flint, Crag, Ridge, Spur, Fang, Claw, Horn.

## Goal

1. New custom micro-layer **Eternal Tusk** tusk-gore-sealing Horn ciphertext so Horn words are not static in the VIP body.
2. Further anti-dump: reinforce wipe **1048576** / proxy probe **32768** + tenth array pass; scrub Tusk temps; inner-AT `debug.gethook`.
3. Polymorphic: per-build **tuskIdxStyle** for Tusk lane-index bias/permutation (independent of laneOrderStyle/iatOrderStyle/saltMixStyle/macFoldStyle/dispatchNest/handlerOrder/vipChunk/soaPack).
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump deepen (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| Reinforce wipe | `emitPulseAntiDumpReinforceLua` | Zero-fill up to **1048576**; proxy rawget probe **32768**; **tenth** array pass |
| Tusk temp scrub | VIP body `postDecryptScrub` | Nil `_tk*` / `_tkKS` + prior `_hn*` / layer temps |
| Inner AT `debug.gethook` | `inner-at` site 19 / `iatSite18` | Absent/normal fn → XOR `0xC5`; weird type → poison (key-bound) |

No outer AT islands (Phase 22). Logger/dump probes stay key-bound into Weave/Tide/VIP-mac salts only.

## B) Eternal Tusk

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-tusk.ts` |
| Mixer | Tusk-gore: gore XOR + ivory ADD + twist rotate across byte/word lanes + ivory-fold |
| Encrypt cascade | ADD → XOR → rotl → ADD(rotl k) (≠ Horn XOR→ADD→rotl→XOR(rotl k)) |
| Distinct from | Horn horn-thrust / Claw claw-rake / Fang canine/jaw / Spur tip/heel / Ridge crest/trough / Crag cliff-shear / Flint flint-strike / Thorn tip-shaft / Mist / Vein / Ash / Spark / Drift / Pulse / Coil / Ember |
| Surface | Tusk-seal Horn-sealed seed/oddMul/salt + expect/CFK |
| Runtime | Fused Tusk-open → Horn-open → Claw-open → Fang-open → Spur-open → Ridge-open → Crag → Flint → Thorn → Mist → Vein → Ash/Spark → Coil-open |
| Horn helpers | `emitHornFusedOpenMacFromEncVarsLua` / `emitHornFusedOpenCfkFromEncVarLua` (FromEncVars nesting) |
| Temps | `_tkSd/_tkMul/_tkSa/_tkEx/_tkCf` + `_tkKS` (avoid Horn `_hn*` / `_ehKS`; never Thorn `_etKS`) |
| Flag | `tusk=1` in Hostile build log (before `horn=1`) |

## C) Polymorphic deltas (Phase 42)

| Dimension | Prior | Phase 42 |
|-----------|-------|----------|
| VIP naming / nest / loop / argTokens / numRadix / soaLit / soaPack / vipChunk / handlerOrder / dispatchNest / macFoldStyle / saltMixStyle / iatOrderStyle / laneOrderStyle | Phase 28–41 | retained |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: tuskIdxStyle** | fixed Tusk lanes 1..5 | per-build `pickTuskIdxStyle` → 0:1..5 / 1:6..10 / 2:11..15 / 3:perm(4,1,5,2,3) (`tuskIdx=N`) — value-preserving; same style encrypt+decrypt |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte\|sub\|gsub\|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `tusk=1 horn=1 claw=1 fang=1 spur=1 ridge=1 … tuskIdx=* laneOrd=* iatOrd=* sMix=* mFold=* dNest=* hOrder=* chunkStyle=* soaPack=* soaLit=* argTokens=1 innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Tusk u32 roundtrip | **true** (asserted at build) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-tusk.ts` **(new)**
- `src/vm/eternal-pulse.ts`
- `src/vm/vip-soa-runtime.ts` (`pickTuskIdxStyle` / `tuskLaneIndices`)
- `src/vm/reg-vm-v2.ts`
- `src/vm/inner-at.ts` (site 19 gethook)
- `scripts/smoke-protect.mjs`
- `V2_PHASE42_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
