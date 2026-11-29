# V2 Phase 47 — Eternal Scale / anti-dump deepen / scaleIdxStyle poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift, Ash, Vein, Mist, Thorn, Flint, Crag, Ridge, Spur, Fang, Claw, Horn, Tusk, Ivory, Pearl, Coral, Shell.

## Goal

1. New custom micro-layer **Eternal Scale** scale-plate-sealing Shell ciphertext so Shell words are not static in the VIP body.
2. Further anti-dump: reinforce wipe **33554432** / proxy probe **1048576** + fifteenth array pass; scrub Scale temps; inner-AT `debug.setuservalue`.
3. Polymorphic: per-build **scaleIdxStyle** for Scale lane-index bias/permutation (independent of shellIdxStyle/coralIdxStyle/pearlIdxStyle/ivoryIdxStyle/tuskIdxStyle/laneOrderStyle/iatOrderStyle/saltMixStyle/macFoldStyle/dispatchNest/handlerOrder/vipChunk/soaPack).
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump deepen (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| Reinforce wipe | `emitPulseAntiDumpReinforceLua` | Zero-fill up to **33554432**; proxy rawget probe **1048576**; **fifteenth** array pass |
| Scale temp scrub | VIP body `postDecryptScrub` | Nil `_sc*` / `_scKS` + prior `_sh*` / `_co*` / `_pl*` / `_iy*` / `_tk*` / layer temps |
| Inner AT `debug.setuservalue` | `inner-at` site 24 / `iatSite23` | Absent/normal fn → XOR `0x1A`; weird type → poison (key-bound) |

No outer AT islands (Phase 22). Logger/dump probes stay key-bound into Weave/Tide/VIP-mac salts only.

## B) Eternal Scale

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-scale.ts` |
| Mixer | Scale-plate: plate XOR + scale fold + kerate-rotate across byte/word lanes |
| Encrypt cascade | XOR → ADD → rotr → XOR(rotl k) (≠ Shell ADD→XOR→rotl→ADD(rotr k); ≠ Coral XOR→ADD→rotl→XOR(rotr k)) |
| Distinct from | Shell shell-armor / Coral coral-reef / Pearl pearl-nacre / Ivory ivory-gouge / Tusk tusk-gore / Horn horn-thrust / Claw claw-rake / Fang canine/jaw / Spur tip/heel / Ridge crest/trough / Crag cliff-shear / Flint flint-strike / Thorn tip-shaft / Mist / Vein / Ash / Spark / Drift / Pulse / Coil / Ember |
| Surface | Scale-seal Shell-sealed seed/oddMul/salt + expect/CFK |
| Runtime | Fused Scale-open → Shell-open → Coral-open → Pearl-open → Ivory-open → Tusk-open → Horn-open → Claw-open → Fang-open → Spur-open → Ridge-open → Crag → Flint → Thorn → Mist → Vein → Ash/Spark → Coil-open |
| Shell helpers | `emitShellFusedOpenMacFromEncVarsLua` / `emitShellFusedOpenCfkFromEncVarLua` (FromEncVars nesting) |
| Temps | `_scSd/_scMul/_scSa/_scEx/_scCf` + `_scKS` (avoid Shell `_sh*` / Coral `_co*` / Pearl `_pl*` / Ivory `_iy*` / Tusk `_tk*` / Horn `_hn*` / `_ehKS`; never Thorn `_etKS`) |
| Flag | `scale=1` in Hostile build log (before `shell=1`) |

## C) Polymorphic deltas (Phase 47)

| Dimension | Prior | Phase 47 |
|-----------|-------|----------|
| VIP naming / nest / loop / argTokens / numRadix / soaLit / soaPack / vipChunk / handlerOrder / dispatchNest / macFoldStyle / saltMixStyle / iatOrderStyle / laneOrderStyle / tuskIdxStyle / ivoryIdxStyle / pearlIdxStyle / coralIdxStyle / shellIdxStyle | Phase 28–46 | retained |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: scaleIdxStyle** | fixed Scale lanes | per-build `pickScaleIdxStyle` → 0:76..80 / 1:81..85 / 2:86..90 / 3:perm(78,90,76,87,83) (`scaleIdx=N`) — value-preserving; same style encrypt+decrypt; ranges distinct from shellLaneIndices (61..75), coralLaneIndices (46..60), pearlLaneIndices (31..45), ivoryLaneIndices (16..30), and tuskLaneIndices (1..15) |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte\|sub\|gsub\|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `scale=1 shell=1 coral=1 … scaleIdx=* shellIdx=* coralIdx=* … innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Scale u32 roundtrip | **true** (asserted at build) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-scale.ts` **(new)**
- `src/vm/eternal-pulse.ts`
- `src/vm/vip-soa-runtime.ts` (`pickScaleIdxStyle` / `scaleLaneIndices`)
- `src/vm/reg-vm-v2.ts`
- `src/vm/inner-at.ts` (site 24 setuservalue)
- `scripts/smoke-protect.mjs`
- `V2_PHASE47_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
