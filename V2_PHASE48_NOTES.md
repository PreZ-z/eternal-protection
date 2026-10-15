# V2 Phase 48 — Eternal Quill / anti-dump deepen / quillIdxStyle poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift, Ash, Vein, Mist, Thorn, Flint, Crag, Ridge, Spur, Fang, Claw, Horn, Tusk, Ivory, Pearl, Coral, Shell, Scale.

## Goal

1. New custom micro-layer **Eternal Quill** quill-barb-sealing Scale ciphertext so Scale words are not static in the VIP body.
2. Further anti-dump: reinforce wipe **67108864** / proxy probe **2097152** + sixteenth array pass; scrub Quill temps; inner-AT `debug.getfenv`.
3. Polymorphic: per-build **quillIdxStyle** for Quill lane-index bias/permutation (independent of scaleIdxStyle/shellIdxStyle/coralIdxStyle/pearlIdxStyle/ivoryIdxStyle/tuskIdxStyle/laneOrderStyle/iatOrderStyle/saltMixStyle/macFoldStyle/dispatchNest/handlerOrder/vipChunk/soaPack).
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump deepen (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| Reinforce wipe | `emitPulseAntiDumpReinforceLua` | Zero-fill up to **67108864**; proxy rawget probe **2097152**; **sixteenth** array pass |
| Quill temp scrub | VIP body `postDecryptScrub` | Nil `_ql*` / `_qlKS` + prior `_sc*` / `_sh*` / `_co*` / `_pl*` / `_iy*` / `_tk*` / layer temps |
| Inner AT `debug.getfenv` | `inner-at` site 25 / `iatSite24` | Absent/normal fn → XOR `0x1B`; weird type → poison (key-bound). Type-check only; never call getfenv |

No outer AT islands (Phase 22). Logger/dump probes stay key-bound into Weave/Tide/VIP-mac salts only.

## B) Eternal Quill

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-quill.ts` |
| Mixer | Quill-barb: barb ADD + quill XOR + vane-rotate across byte/word lanes |
| Encrypt cascade | ADD → XOR → rotr → ADD(rotl k) (≠ Scale XOR→ADD→rotr→XOR(rotl k); ≠ Shell ADD→XOR→rotl→ADD(rotr k); ≠ Coral XOR→ADD→rotl→XOR(rotr k); ≠ Pearl ADD→rotl→XOR→ADD(rotl k)) |
| Distinct from | Scale scale-plate / Shell shell-armor / Coral coral-reef / Pearl pearl-nacre / Ivory / Tusk / Horn / Claw / Fang / Spur / Ridge / Crag / Flint / Thorn / Mist / Vein / Ash / Spark / Drift / Pulse / Coil / Ember |
| Surface | Quill-seal Scale-sealed seed/oddMul/salt + expect/CFK |
| Runtime | Fused Quill-open → Scale-open → Shell-open → Coral-open → Pearl-open → Ivory-open → Tusk-open → Horn-open → Claw-open → Fang-open → Spur-open → Ridge-open → Crag → Flint → Thorn → Mist → Vein → Ash/Spark → Coil-open |
| Scale helpers | `emitScaleFusedOpenMacFromEncVarsLua` / `emitScaleFusedOpenCfkFromEncVarLua` (FromEncVars nesting) |
| Temps | `_qlSd/_qlMul/_qlSa/_qlEx/_qlCf` + `_qlKS` (avoid Scale `_sc*` / Shell `_sh*` / Coral `_co*` / Pearl `_pl*` / Ivory `_iy*` / Tusk `_tk*` / Horn `_hn*` / `_ehKS`; never Thorn `_etKS`) |
| Flag | `quill=1` in Hostile build log (before `scale=1`) |

## C) Polymorphic deltas (Phase 48)

| Dimension | Prior | Phase 48 |
|-----------|-------|----------|
| VIP naming / nest / loop / argTokens / numRadix / soaLit / soaPack / vipChunk / handlerOrder / dispatchNest / macFoldStyle / saltMixStyle / iatOrderStyle / laneOrderStyle / tuskIdxStyle / ivoryIdxStyle / pearlIdxStyle / coralIdxStyle / shellIdxStyle / scaleIdxStyle | Phase 28–47 | retained |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: quillIdxStyle** | fixed Quill lanes | per-build `pickQuillIdxStyle` → 0:91..95 / 1:96..100 / 2:101..105 / 3:perm(93,105,91,102,98) (`quillIdx=N`) — value-preserving; same style encrypt+decrypt; ranges distinct from scale (76..90), shell (61..75), coral (46..60), pearl (31..45), ivory (16..30), tusk (1..15) |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte|sub|gsub|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `quill=1 scale=1 … quillIdx=* scaleIdx=* … innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Quill u32 roundtrip | **true** (asserted at build) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-quill.ts` **(new)**
- `src/vm/eternal-pulse.ts`
- `src/vm/vip-soa-runtime.ts` (`pickQuillIdxStyle` / `quillLaneIndices`)
- `src/vm/reg-vm-v2.ts`
- `src/vm/inner-at.ts` (site 25 debug.getfenv)
- `scripts/smoke-protect.mjs`
- `V2_PHASE48_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
