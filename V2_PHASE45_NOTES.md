# V2 Phase 45 — Eternal Coral / anti-dump deepen / coralIdxStyle poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift, Ash, Vein, Mist, Thorn, Flint, Crag, Ridge, Spur, Fang, Claw, Horn, Tusk, Ivory, Pearl.

## Goal

1. New custom micro-layer **Eternal Coral** coral-reef-sealing Pearl ciphertext so Pearl words are not static in the VIP body.
2. Further anti-dump: reinforce wipe **8388608** / proxy probe **262144** + thirteenth array pass; scrub Coral temps; inner-AT `debug.upvaluejoin`.
3. Polymorphic: per-build **coralIdxStyle** for Coral lane-index bias/permutation (independent of pearlIdxStyle/ivoryIdxStyle/tuskIdxStyle/laneOrderStyle/iatOrderStyle/saltMixStyle/macFoldStyle/dispatchNest/handlerOrder/vipChunk/soaPack).
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump deepen (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| Reinforce wipe | `emitPulseAntiDumpReinforceLua` | Zero-fill up to **8388608**; proxy rawget probe **262144**; **thirteenth** array pass |
| Coral temp scrub | VIP body `postDecryptScrub` | Nil `_co*` / `_coKS` + prior `_pl*` / `_iy*` / `_tk*` / layer temps |
| Inner AT `debug.upvaluejoin` | `inner-at` site 22 / `iatSite21` | Absent/normal fn → XOR `0xF8`; weird type → poison (key-bound) |

No outer AT islands (Phase 22). Logger/dump probes stay key-bound into Weave/Tide/VIP-mac salts only.

## B) Eternal Coral

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-coral.ts` |
| Mixer | Coral-reef: reef XOR + coral ADD + tide-rotate across byte/word lanes + coral-fold |
| Encrypt cascade | XOR → ADD → rotl → XOR(rotr k) (≠ Pearl ADD→rotl→XOR→ADD(rotl k); ≠ Ivory XOR→rotl→ADD→XOR(rotl k)) |
| Distinct from | Pearl pearl-nacre / Ivory ivory-gouge / Tusk tusk-gore / Horn horn-thrust / Claw claw-rake / Fang canine/jaw / Spur tip/heel / Ridge crest/trough / Crag cliff-shear / Flint flint-strike / Thorn tip-shaft / Mist / Vein / Ash / Spark / Drift / Pulse / Coil / Ember |
| Surface | Coral-seal Pearl-sealed seed/oddMul/salt + expect/CFK |
| Runtime | Fused Coral-open → Pearl-open → Ivory-open → Tusk-open → Horn-open → Claw-open → Fang-open → Spur-open → Ridge-open → Crag → Flint → Thorn → Mist → Vein → Ash/Spark → Coil-open |
| Pearl helpers | `emitPearlFusedOpenMacFromEncVarsLua` / `emitPearlFusedOpenCfkFromEncVarLua` (FromEncVars nesting) |
| Temps | `_coSd/_coMul/_coSa/_coEx/_coCf` + `_coKS` (avoid Pearl `_pl*` / Ivory `_iy*` / Tusk `_tk*` / Horn `_hn*` / `_ehKS`; never Thorn `_etKS`) |
| Flag | `coral=1` in Hostile build log (before `pearl=1`) |

## C) Polymorphic deltas (Phase 45)

| Dimension | Prior | Phase 45 |
|-----------|-------|----------|
| VIP naming / nest / loop / argTokens / numRadix / soaLit / soaPack / vipChunk / handlerOrder / dispatchNest / macFoldStyle / saltMixStyle / iatOrderStyle / laneOrderStyle / tuskIdxStyle / ivoryIdxStyle / pearlIdxStyle | Phase 28–44 | retained |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: coralIdxStyle** | fixed Coral lanes | per-build `pickCoralIdxStyle` → 0:46..50 / 1:51..55 / 2:56..60 / 3:perm(48,60,46,57,53) (`coralIdx=N`) — value-preserving; same style encrypt+decrypt; ranges distinct from pearlLaneIndices (31..45), ivoryLaneIndices (16..30), and tuskLaneIndices (1..15) |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte\|sub\|gsub\|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `coral=1 pearl=1 ivory=1 tusk=1 horn=1 claw=1 fang=1 spur=1 ridge=1 … coralIdx=* pearlIdx=* ivoryIdx=* tuskIdx=* laneOrd=* iatOrd=* sMix=* mFold=* dNest=* hOrder=* chunkStyle=* soaPack=* soaLit=* argTokens=1 innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Coral u32 roundtrip | **true** (asserted at build) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-coral.ts` **(new)**
- `src/vm/eternal-pulse.ts`
- `src/vm/vip-soa-runtime.ts` (`pickCoralIdxStyle` / `coralLaneIndices`)
- `src/vm/reg-vm-v2.ts`
- `src/vm/inner-at.ts` (site 22 upvaluejoin)
- `scripts/smoke-protect.mjs`
- `V2_PHASE45_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
