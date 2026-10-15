# V2 Phase 41 — Eternal Horn / anti-dump deepen / laneOrderStyle poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift, Ash, Vein, Mist, Thorn, Flint, Crag, Ridge, Spur, Fang, Claw.

## Goal

1. New custom micro-layer **Eternal Horn** horn-thrust-sealing Claw ciphertext so Claw words are not static in the VIP body.
2. Further anti-dump: reinforce wipe **524288** / proxy probe **16384** + ninth array pass; deepen empty-proxy `__gc` noop scrub (mirrors `_SP`); scrub Horn temps; inner-AT `debug.sethook`.
3. Polymorphic: per-build **laneOrderStyle** for Horn mac-lane decrypt order (independent of iatOrderStyle/saltMixStyle/macFoldStyle/dispatchNest/handlerOrder/vipChunk/soaPack).
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump deepen (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| Reinforce wipe | `emitPulseAntiDumpReinforceLua` | Zero-fill up to **524288**; proxy rawget probe **16384**; **ninth** array pass |
| Empty-proxy `__gc` deepen | Pulse string-pool mt | Noop scrub walks `next` + `rawset` nil on collect (mirrors `_SP` Phase 40) |
| Horn temp scrub | VIP body `postDecryptScrub` | Nil `_hn*` / `_ehKS` + prior `_cw*` / layer temps |
| Inner AT `debug.sethook` | `inner-at` site 18 / `iatSite17` | Absent/normal fn → XOR `0xB4`; weird type → poison (key-bound) |

No outer AT islands (Phase 22). Logger/dump probes stay key-bound into Weave/Tide/VIP-mac salts only.

## B) Eternal Horn

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-horn.ts` |
| Mixer | Horn-thrust: tip XOR + shaft ADD cascade + thrust rotate across byte/word lanes + tip-fold |
| Encrypt cascade | XOR → ADD → rotl → XOR(rotl k) (≠ Claw ADD→XOR→rotl→ADD) |
| Distinct from | Claw claw-rake / Fang canine/jaw / Spur tip/heel / Ridge crest/trough / Crag cliff-shear / Flint flint-strike / Thorn tip-shaft / Mist / Vein / Ash / Spark / Drift / Pulse / Coil / Ember |
| Surface | Horn-seal Claw-sealed seed/oddMul/salt + expect/CFK |
| Runtime | Fused Horn-open → Claw-open → Fang-open → Spur-open → Ridge-open → Crag-open → Flint-open → Thorn-open → Mist-open → Vein-open → Ash/Spark-open → Coil-open |
| Claw helpers | `emitClawFusedOpenMacFromEncVarsLua` / `emitClawFusedOpenCfkFromEncVarLua` (FromEncVars nesting) |
| Temps | `_hnSd/_hnMul/_hnSa/_hnEx/_hnCf` + `_ehKS` (avoid Claw `_cw*` / `_ecKS`) |
| Flag | `horn=1` in Hostile build log (before `claw=1`) |

## C) Polymorphic deltas (Phase 41)

| Dimension | Prior | Phase 41 |
|-----------|-------|----------|
| VIP naming / nest / loop / argTokens / numRadix / soaLit / soaPack / vipChunk / handlerOrder / dispatchNest / macFoldStyle / saltMixStyle / iatOrderStyle | Phase 28–40 | retained |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: laneOrderStyle** | fixed Horn mac-lane decrypt order | per-build `pickLaneOrderStyle` → 0 identity / 1 swap seed↔oddMul / 2 swap salt↔expect / 3 both (`laneOrd=N`) — value-preserving; same final lanes |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte\|sub\|gsub\|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `horn=1 claw=1 fang=1 spur=1 ridge=1 … laneOrd=* iatOrd=* sMix=* mFold=* dNest=* hOrder=* chunkStyle=* soaPack=* soaLit=* argTokens=1 innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Horn u32 roundtrip | **true** (asserted at build) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-horn.ts` **(new)**
- `src/vm/eternal-pulse.ts`
- `src/vm/vip-soa-runtime.ts` (`pickLaneOrderStyle` / `applyLaneOrderStyle`)
- `src/vm/reg-vm-v2.ts`
- `src/vm/inner-at.ts` (site 18 sethook)
- `scripts/smoke-protect.mjs`
- `V2_PHASE41_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
