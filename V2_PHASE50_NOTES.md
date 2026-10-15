# V2 Phase 50 — Eternal Crest / anti-dump deepen / crestIdxStyle poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift, Ash, Vein, Mist, Thorn, Flint, Crag, Ridge, Spur, Fang, Claw, Horn, Tusk, Ivory, Pearl, Coral, Shell, Scale, Quill, Plume.

## Goal

1. New custom micro-layer **Eternal Crest** crest-feather-sealing Plume ciphertext so Plume words are not static in the VIP body.
2. Further anti-dump: reinforce wipe **268435456** / proxy probe **8388608** + eighteenth array pass; scrub Crest temps; inner-AT `debug.debug`.
3. Polymorphic: per-build **crestIdxStyle** for Crest lane-index bias/permutation (independent of plumeIdxStyle/quillIdxStyle/scaleIdxStyle/shellIdxStyle/coralIdxStyle/pearlIdxStyle/ivoryIdxStyle/tuskIdxStyle/laneOrderStyle/iatOrderStyle/saltMixStyle/macFoldStyle/dispatchNest/handlerOrder/vipChunk/soaPack).
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump deepen (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| Reinforce wipe | `emitPulseAntiDumpReinforceLua` | Zero-fill up to **268435456**; proxy rawget probe **8388608**; **eighteenth** array pass |
| Crest temp scrub | VIP body `postDecryptScrub` | Nil `_ct*` / `_ctKS` + prior `_pm*` / `_ql*` / `_sc*` / `_sh*` / `_co*` / `_pl*` / `_iy*` / `_tk*` / layer temps |
| Inner AT `debug.debug` | `inner-at` site 27 / `iatSite26` | Absent/normal fn → XOR `0x1D`; weird type → poison (key-bound). Type-check only; never call debug.debug |

No outer AT islands (Phase 22). Logger/dump probes stay key-bound into Weave/Tide/VIP-mac salts only.

## B) Eternal Crest

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-crest.ts` |
| Mixer | Crest-feather: crest ADD + feather XOR + barb-rotate across byte/word lanes |
| Encrypt cascade | ADD → rotl → XOR → ADD(rotr k) (≠ Plume XOR→ADD→rotl→XOR(rotr k); ≠ Quill ADD→XOR→rotr→ADD(rotl k); ≠ Scale XOR→ADD→rotr→XOR(rotl k); ≠ Pearl ADD→rotl→XOR→ADD(rotl k)) |
| Distinct from | Plume plume-vane / Quill quill-barb / Scale scale-plate / Shell shell-armor / Coral coral-reef / Pearl pearl-nacre / Ivory / Tusk / Horn / Claw / Fang / Spur / Ridge / Crag / Flint / Thorn / Mist / Vein / Ash / Spark / Drift / Pulse / Coil / Ember |
| Surface | Crest-seal Plume-sealed seed/oddMul/salt + expect/CFK |
| Runtime | Fused Crest-open → Plume-open → Quill-open → Scale-open → Shell-open → Coral-open → Pearl-open → Ivory-open → Tusk-open → Horn-open → Claw-open → Fang-open → Spur-open → Ridge-open → Crag → Flint → Thorn → Mist → Vein → Ash/Spark → Coil-open |
| Plume helpers | `emitPlumeFusedOpenMacFromEncVarsLua` / `emitPlumeFusedOpenCfkFromEncVarLua` (FromEncVars nesting) |
| Temps | `_ctSd/_ctMul/_ctSa/_ctEx/_ctCf` + `_ctKS` (avoid Plume `_pm*` / Quill `_ql*` / Scale `_sc*` / Shell `_sh*` / Coral `_co*` / Pearl `_pl*` / Ivory `_iy*` / Tusk `_tk*` / Horn `_hn*` / Crag `_cg*` / `_ehKS`; never Thorn `_etKS`) |
| Flag | `crest=1` in Hostile build log (before `plume=1`) |

## C) Polymorphic deltas (Phase 50)

| Dimension | Prior | Phase 50 |
|-----------|-------|----------|
| VIP naming / nest / loop / argTokens / numRadix / soaLit / soaPack / vipChunk / handlerOrder / dispatchNest / macFoldStyle / saltMixStyle / iatOrderStyle / laneOrderStyle / tuskIdxStyle / ivoryIdxStyle / pearlIdxStyle / coralIdxStyle / shellIdxStyle / scaleIdxStyle / quillIdxStyle / plumeIdxStyle | Phase 28–49 | retained |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: crestIdxStyle** | fixed Crest lanes | per-build `pickCrestIdxStyle` → 0:121..125 / 1:126..130 / 2:131..135 / 3:perm(123,135,121,132,128) (`crestIdx=N`) — value-preserving; same style encrypt+decrypt; ranges distinct from plume (106..120), quill (91..105), scale (76..90), shell (61..75), coral (46..60), pearl (31..45), ivory (16..30), tusk (1..15) |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte|sub|gsub|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `crest=1 plume=1 … crestIdx=* plumeIdx=* … innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Crest u32 roundtrip | **true** (asserted at build) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-crest.ts` **(new)**
- `src/vm/eternal-pulse.ts`
- `src/vm/vip-soa-runtime.ts` (`pickCrestIdxStyle` / `crestLaneIndices`)
- `src/vm/reg-vm-v2.ts`
- `src/vm/inner-at.ts` (site 27 debug.debug)
- `scripts/smoke-protect.mjs`
- `V2_PHASE50_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
