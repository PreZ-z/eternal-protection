# V2 Phase 49 — Eternal Plume / anti-dump deepen / plumeIdxStyle poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift, Ash, Vein, Mist, Thorn, Flint, Crag, Ridge, Spur, Fang, Claw, Horn, Tusk, Ivory, Pearl, Coral, Shell, Scale, Quill.

## Goal

1. New custom micro-layer **Eternal Plume** plume-vane-sealing Quill ciphertext so Quill words are not static in the VIP body.
2. Further anti-dump: reinforce wipe **134217728** / proxy probe **4194304** + seventeenth array pass; scrub Plume temps; inner-AT `debug.setfenv`.
3. Polymorphic: per-build **plumeIdxStyle** for Plume lane-index bias/permutation (independent of quillIdxStyle/scaleIdxStyle/shellIdxStyle/coralIdxStyle/pearlIdxStyle/ivoryIdxStyle/tuskIdxStyle/laneOrderStyle/iatOrderStyle/saltMixStyle/macFoldStyle/dispatchNest/handlerOrder/vipChunk/soaPack).
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump deepen (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| Reinforce wipe | `emitPulseAntiDumpReinforceLua` | Zero-fill up to **134217728**; proxy rawget probe **4194304**; **seventeenth** array pass |
| Plume temp scrub | VIP body `postDecryptScrub` | Nil `_pm*` / `_pmKS` + prior `_ql*` / `_sc*` / `_sh*` / `_co*` / `_pl*` / `_iy*` / `_tk*` / layer temps |
| Inner AT `debug.setfenv` | `inner-at` site 26 / `iatSite25` | Absent/normal fn → XOR `0x1C`; weird type → poison (key-bound). Type-check only; never call setfenv |

No outer AT islands (Phase 22). Logger/dump probes stay key-bound into Weave/Tide/VIP-mac salts only.

## B) Eternal Plume

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-plume.ts` |
| Mixer | Plume-vane: plume XOR + vane ADD + barb-rotate across byte/word lanes |
| Encrypt cascade | XOR → ADD → rotl → XOR(rotr k) (≠ Quill ADD→XOR→rotr→ADD(rotl k); ≠ Scale XOR→ADD→rotr→XOR(rotl k); ≠ Shell ADD→XOR→rotl→ADD(rotr k)) |
| Distinct from | Quill quill-barb / Scale scale-plate / Shell shell-armor / Coral coral-reef / Pearl pearl-nacre / Ivory / Tusk / Horn / Claw / Fang / Spur / Ridge / Crag / Flint / Thorn / Mist / Vein / Ash / Spark / Drift / Pulse / Coil / Ember |
| Surface | Plume-seal Quill-sealed seed/oddMul/salt + expect/CFK |
| Runtime | Fused Plume-open → Quill-open → Scale-open → Shell-open → Coral-open → Pearl-open → Ivory-open → Tusk-open → Horn-open → Claw-open → Fang-open → Spur-open → Ridge-open → Crag → Flint → Thorn → Mist → Vein → Ash/Spark → Coil-open |
| Quill helpers | `emitQuillFusedOpenMacFromEncVarsLua` / `emitQuillFusedOpenCfkFromEncVarLua` (FromEncVars nesting) |
| Temps | `_pmSd/_pmMul/_pmSa/_pmEx/_pmCf` + `_pmKS` (avoid Quill `_ql*` / Scale `_sc*` / Shell `_sh*` / Coral `_co*` / Pearl `_pl*` / Ivory `_iy*` / Tusk `_tk*` / Horn `_hn*` / `_ehKS`; never Thorn `_etKS`) |
| Flag | `plume=1` in Hostile build log (before `quill=1`) |

## C) Polymorphic deltas (Phase 49)

| Dimension | Prior | Phase 49 |
|-----------|-------|----------|
| VIP naming / nest / loop / argTokens / numRadix / soaLit / soaPack / vipChunk / handlerOrder / dispatchNest / macFoldStyle / saltMixStyle / iatOrderStyle / laneOrderStyle / tuskIdxStyle / ivoryIdxStyle / pearlIdxStyle / coralIdxStyle / shellIdxStyle / scaleIdxStyle / quillIdxStyle | Phase 28–48 | retained |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: plumeIdxStyle** | fixed Plume lanes | per-build `pickPlumeIdxStyle` → 0:106..110 / 1:111..115 / 2:116..120 / 3:perm(108,120,106,117,113) (`plumeIdx=N`) — value-preserving; same style encrypt+decrypt; ranges distinct from quill (91..105), scale (76..90), shell (61..75), coral (46..60), pearl (31..45), ivory (16..30), tusk (1..15) |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte|sub|gsub|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `plume=1 quill=1 … plumeIdx=* quillIdx=* … innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Plume u32 roundtrip | **true** (asserted at build) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-plume.ts` **(new)**
- `src/vm/eternal-pulse.ts`
- `src/vm/vip-soa-runtime.ts` (`pickPlumeIdxStyle` / `plumeLaneIndices`)
- `src/vm/reg-vm-v2.ts`
- `src/vm/inner-at.ts` (site 26 debug.setfenv)
- `scripts/smoke-protect.mjs`
- `V2_PHASE49_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
