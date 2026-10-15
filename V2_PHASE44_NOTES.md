# V2 Phase 44 — Eternal Pearl / anti-dump deepen / pearlIdxStyle poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift, Ash, Vein, Mist, Thorn, Flint, Crag, Ridge, Spur, Fang, Claw, Horn, Tusk, Ivory.

## Goal

1. New custom micro-layer **Eternal Pearl** pearl-nacre-sealing Ivory ciphertext so Ivory words are not static in the VIP body.
2. Further anti-dump: reinforce wipe **4194304** / proxy probe **131072** + twelfth array pass; scrub Pearl temps; inner-AT `debug.upvalueid`.
3. Polymorphic: per-build **pearlIdxStyle** for Pearl lane-index bias/permutation (independent of ivoryIdxStyle/tuskIdxStyle/laneOrderStyle/iatOrderStyle/saltMixStyle/macFoldStyle/dispatchNest/handlerOrder/vipChunk/soaPack).
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump deepen (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| Reinforce wipe | `emitPulseAntiDumpReinforceLua` | Zero-fill up to **4194304**; proxy rawget probe **131072**; **twelfth** array pass |
| Pearl temp scrub | VIP body `postDecryptScrub` | Nil `_pl*` / `_plKS` + prior `_iy*` / `_tk*` / layer temps |
| Inner AT `debug.upvalueid` | `inner-at` site 21 / `iatSite20` | Absent/normal fn → XOR `0xE7`; weird type → poison (key-bound) |

No outer AT islands (Phase 22). Logger/dump probes stay key-bound into Weave/Tide/VIP-mac salts only.

## B) Eternal Pearl

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-pearl.ts` |
| Mixer | Pearl-nacre: nacre XOR + pearl ADD + luster rotate across byte/word lanes + pearl-fold |
| Encrypt cascade | ADD → rotl → XOR → ADD(rotl k) (≠ Ivory XOR→rotl→ADD→XOR(rotl k)) |
| Distinct from | Ivory ivory-gouge / Tusk tusk-gore / Horn horn-thrust / Claw claw-rake / Fang canine/jaw / Spur tip/heel / Ridge crest/trough / Crag cliff-shear / Flint flint-strike / Thorn tip-shaft / Mist / Vein / Ash / Spark / Drift / Pulse / Coil / Ember |
| Surface | Pearl-seal Ivory-sealed seed/oddMul/salt + expect/CFK |
| Runtime | Fused Pearl-open → Ivory-open → Tusk-open → Horn-open → Claw-open → Fang-open → Spur-open → Ridge-open → Crag → Flint → Thorn → Mist → Vein → Ash/Spark → Coil-open |
| Ivory helpers | `emitIvoryFusedOpenMacFromEncVarsLua` / `emitIvoryFusedOpenCfkFromEncVarLua` (FromEncVars nesting) |
| Temps | `_plSd/_plMul/_plSa/_plEx/_plCf` + `_plKS` (avoid Ivory `_iy*` / Tusk `_tk*` / Horn `_hn*` / `_ehKS`; never Thorn `_etKS`) |
| Flag | `pearl=1` in Hostile build log (before `ivory=1`) |

## C) Polymorphic deltas (Phase 44)

| Dimension | Prior | Phase 44 |
|-----------|-------|----------|
| VIP naming / nest / loop / argTokens / numRadix / soaLit / soaPack / vipChunk / handlerOrder / dispatchNest / macFoldStyle / saltMixStyle / iatOrderStyle / laneOrderStyle / tuskIdxStyle / ivoryIdxStyle | Phase 28–43 | retained |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: pearlIdxStyle** | fixed Pearl lanes | per-build `pickPearlIdxStyle` → 0:31..35 / 1:36..40 / 2:41..45 / 3:perm(33,45,31,42,38) (`pearlIdx=N`) — value-preserving; same style encrypt+decrypt; ranges distinct from ivoryLaneIndices (16..30) and tuskLaneIndices (1..15) |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte\|sub\|gsub\|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `pearl=1 ivory=1 tusk=1 horn=1 claw=1 fang=1 spur=1 ridge=1 … pearlIdx=* ivoryIdx=* tuskIdx=* laneOrd=* iatOrd=* sMix=* mFold=* dNest=* hOrder=* chunkStyle=* soaPack=* soaLit=* argTokens=1 innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Pearl u32 roundtrip | **true** (asserted at build) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-pearl.ts` **(new)**
- `src/vm/eternal-pulse.ts`
- `src/vm/vip-soa-runtime.ts` (`pickPearlIdxStyle` / `pearlLaneIndices`)
- `src/vm/reg-vm-v2.ts`
- `src/vm/inner-at.ts` (site 21 upvalueid)
- `scripts/smoke-protect.mjs`
- `V2_PHASE44_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
