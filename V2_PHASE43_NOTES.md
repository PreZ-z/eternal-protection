# V2 Phase 43 — Eternal Ivory / anti-dump deepen / ivoryIdxStyle poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift, Ash, Vein, Mist, Thorn, Flint, Crag, Ridge, Spur, Fang, Claw, Horn, Tusk.

## Goal

1. New custom micro-layer **Eternal Ivory** ivory-gouge-sealing Tusk ciphertext so Tusk words are not static in the VIP body.
2. Further anti-dump: reinforce wipe **2097152** / proxy probe **65536** + eleventh array pass; scrub Ivory temps; inner-AT `debug.getinfo`.
3. Polymorphic: per-build **ivoryIdxStyle** for Ivory lane-index bias/permutation (independent of tuskIdxStyle/laneOrderStyle/iatOrderStyle/saltMixStyle/macFoldStyle/dispatchNest/handlerOrder/vipChunk/soaPack).
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump deepen (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| Reinforce wipe | `emitPulseAntiDumpReinforceLua` | Zero-fill up to **2097152**; proxy rawget probe **65536**; **eleventh** array pass |
| Ivory temp scrub | VIP body `postDecryptScrub` | Nil `_iy*` / `_iyKS` + prior `_tk*` / layer temps |
| Inner AT `debug.getinfo` | `inner-at` site 20 / `iatSite19` | Absent/normal fn → XOR `0xD6`; weird type → poison (key-bound) |

No outer AT islands (Phase 22). Logger/dump probes stay key-bound into Weave/Tide/VIP-mac salts only.

## B) Eternal Ivory

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-ivory.ts` |
| Mixer | Ivory-gouge: gouge XOR + ivory ADD + twist rotate across byte/word lanes + ivory-fold |
| Encrypt cascade | XOR → rotl → ADD → XOR(rotl k) (≠ Tusk ADD→XOR→rotl→ADD(rotl k)) |
| Distinct from | Tusk tusk-gore / Horn horn-thrust / Claw claw-rake / Fang canine/jaw / Spur tip/heel / Ridge crest/trough / Crag cliff-shear / Flint flint-strike / Thorn tip-shaft / Mist / Vein / Ash / Spark / Drift / Pulse / Coil / Ember |
| Surface | Ivory-seal Tusk-sealed seed/oddMul/salt + expect/CFK |
| Runtime | Fused Ivory-open → Tusk-open → Horn-open → Claw-open → Fang-open → Spur-open → Ridge-open → Crag → Flint → Thorn → Mist → Vein → Ash/Spark → Coil-open |
| Tusk helpers | `emitTuskFusedOpenMacFromEncVarsLua` / `emitTuskFusedOpenCfkFromEncVarLua` (FromEncVars nesting) |
| Temps | `_iySd/_iyMul/_iySa/_iyEx/_iyCf` + `_iyKS` (avoid Tusk `_tk*` / Horn `_hn*` / `_ehKS`; never Thorn `_etKS`) |
| Flag | `ivory=1` in Hostile build log (before `tusk=1`) |

## C) Polymorphic deltas (Phase 43)

| Dimension | Prior | Phase 43 |
|-----------|-------|----------|
| VIP naming / nest / loop / argTokens / numRadix / soaLit / soaPack / vipChunk / handlerOrder / dispatchNest / macFoldStyle / saltMixStyle / iatOrderStyle / laneOrderStyle / tuskIdxStyle | Phase 28–42 | retained |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: ivoryIdxStyle** | fixed Ivory lanes | per-build `pickIvoryIdxStyle` → 0:16..20 / 1:21..25 / 2:26..30 / 3:perm(3,5,1,4,2) (`ivoryIdx=N`) — value-preserving; same style encrypt+decrypt; ranges distinct from tuskLaneIndices |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte\|sub\|gsub\|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `ivory=1 tusk=1 horn=1 claw=1 fang=1 spur=1 ridge=1 … ivoryIdx=* tuskIdx=* laneOrd=* iatOrd=* sMix=* mFold=* dNest=* hOrder=* chunkStyle=* soaPack=* soaLit=* argTokens=1 innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Ivory u32 roundtrip | **true** (asserted at build) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-ivory.ts` **(new)**
- `src/vm/eternal-pulse.ts`
- `src/vm/vip-soa-runtime.ts` (`pickIvoryIdxStyle` / `ivoryLaneIndices`)
- `src/vm/reg-vm-v2.ts`
- `src/vm/inner-at.ts` (site 20 getinfo)
- `scripts/smoke-protect.mjs`
- `V2_PHASE43_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
