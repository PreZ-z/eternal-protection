# V2 Phase 46 — Eternal Shell / anti-dump deepen / shellIdxStyle poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift, Ash, Vein, Mist, Thorn, Flint, Crag, Ridge, Spur, Fang, Claw, Horn, Tusk, Ivory, Pearl, Coral.

## Goal

1. New custom micro-layer **Eternal Shell** shell-armor-sealing Coral ciphertext so Coral words are not static in the VIP body.
2. Further anti-dump: reinforce wipe **16777216** / proxy probe **524288** + fourteenth array pass; scrub Shell temps; inner-AT `debug.getuservalue`.
3. Polymorphic: per-build **shellIdxStyle** for Shell lane-index bias/permutation (independent of coralIdxStyle/pearlIdxStyle/ivoryIdxStyle/tuskIdxStyle/laneOrderStyle/iatOrderStyle/saltMixStyle/macFoldStyle/dispatchNest/handlerOrder/vipChunk/soaPack).
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump deepen (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| Reinforce wipe | `emitPulseAntiDumpReinforceLua` | Zero-fill up to **16777216**; proxy rawget probe **524288**; **fourteenth** array pass |
| Shell temp scrub | VIP body `postDecryptScrub` | Nil `_sh*` / `_shKS` + prior `_co*` / `_pl*` / `_iy*` / `_tk*` / layer temps |
| Inner AT `debug.getuservalue` | `inner-at` site 23 / `iatSite22` | Absent/normal fn → XOR `0x09`; weird type → poison (key-bound) |

No outer AT islands (Phase 22). Logger/dump probes stay key-bound into Weave/Tide/VIP-mac salts only.

## B) Eternal Shell

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-shell.ts` |
| Mixer | Shell-armor: armor ADD + shell XOR + plate-rotate across byte/word lanes + shell-fold |
| Encrypt cascade | ADD → XOR → rotl → ADD(rotr k) (≠ Coral XOR→ADD→rotl→XOR(rotr k); ≠ Pearl ADD→rotl→XOR→ADD(rotl k)) |
| Distinct from | Coral coral-reef / Pearl pearl-nacre / Ivory ivory-gouge / Tusk tusk-gore / Horn horn-thrust / Claw claw-rake / Fang canine/jaw / Spur tip/heel / Ridge crest/trough / Crag cliff-shear / Flint flint-strike / Thorn tip-shaft / Mist / Vein / Ash / Spark / Drift / Pulse / Coil / Ember |
| Surface | Shell-seal Coral-sealed seed/oddMul/salt + expect/CFK |
| Runtime | Fused Shell-open → Coral-open → Pearl-open → Ivory-open → Tusk-open → Horn-open → Claw-open → Fang-open → Spur-open → Ridge-open → Crag → Flint → Thorn → Mist → Vein → Ash/Spark → Coil-open |
| Coral helpers | `emitCoralFusedOpenMacFromEncVarsLua` / `emitCoralFusedOpenCfkFromEncVarLua` (FromEncVars nesting) |
| Temps | `_shSd/_shMul/_shSa/_shEx/_shCf` + `_shKS` (avoid Coral `_co*` / Pearl `_pl*` / Ivory `_iy*` / Tusk `_tk*` / Horn `_hn*` / `_ehKS`; never Thorn `_etKS`) |
| Flag | `shell=1` in Hostile build log (before `coral=1`) |

## C) Polymorphic deltas (Phase 46)

| Dimension | Prior | Phase 46 |
|-----------|-------|----------|
| VIP naming / nest / loop / argTokens / numRadix / soaLit / soaPack / vipChunk / handlerOrder / dispatchNest / macFoldStyle / saltMixStyle / iatOrderStyle / laneOrderStyle / tuskIdxStyle / ivoryIdxStyle / pearlIdxStyle / coralIdxStyle | Phase 28–45 | retained |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: shellIdxStyle** | fixed Shell lanes | per-build `pickShellIdxStyle` → 0:61..65 / 1:66..70 / 2:71..75 / 3:perm(63,75,61,72,68) (`shellIdx=N`) — value-preserving; same style encrypt+decrypt; ranges distinct from coralLaneIndices (46..60), pearlLaneIndices (31..45), ivoryLaneIndices (16..30), and tuskLaneIndices (1..15) |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte\|sub\|gsub\|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `shell=1 coral=1 pearl=1 ivory=1 tusk=1 horn=1 claw=1 fang=1 spur=1 ridge=1 … shellIdx=* coralIdx=* pearlIdx=* ivoryIdx=* tuskIdx=* laneOrd=* iatOrd=* sMix=* mFold=* dNest=* hOrder=* chunkStyle=* soaPack=* soaLit=* argTokens=1 innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Shell u32 roundtrip | **true** (asserted at build) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-shell.ts` **(new)**
- `src/vm/eternal-pulse.ts`
- `src/vm/vip-soa-runtime.ts` (`pickShellIdxStyle` / `shellLaneIndices`)
- `src/vm/reg-vm-v2.ts`
- `src/vm/inner-at.ts` (site 23 getuservalue)
- `scripts/smoke-protect.mjs`
- `V2_PHASE46_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
