# V2 Phase 40 — Eternal Claw / anti-dump deepen / iatOrderStyle poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift, Ash, Vein, Mist, Thorn, Flint, Crag, Ridge, Spur, Fang.

## Goal

1. New custom micro-layer **Eternal Claw** claw-rake-sealing Fang ciphertext so Fang words are not static in the VIP body.
2. Further anti-dump: reinforce wipe **262144** / proxy probe **8192** + eighth array pass; deepen empty-proxy `__index` refuse non-number keys + `_SP` `__gc` noop scrub; scrub Claw temps; inner-AT `debug.traceback`.
3. Polymorphic: per-build **iatOrderStyle** for IAT consecutive-XOR site emit order (independent of saltMixStyle/macFoldStyle/dispatchNest/handlerOrder/vipChunk/soaPack).
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump deepen (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| Reinforce wipe | `emitPulseAntiDumpReinforceLua` | Zero-fill up to **262144**; proxy rawget probe **8192**; **eighth** array pass |
| Empty-proxy `__index` deepen | Pulse string-pool mt | Refuse non-number keys (`type(i)~="number" → nil`) |
| `_SP` `__gc` scrub | Pulse sealed pool mt | Noop scrub walks `next` + `rawset` nil on collect |
| Claw temp scrub | VIP body `postDecryptScrub` | Nil `_cw*` / `_ecKS` + prior layer temps |
| Inner AT `debug.traceback` | `inner-at` site 17 / `iatSite16` | Absent/normal fn → XOR `0xA3`; weird type → poison (key-bound) |

No outer AT islands (Phase 22). Logger/dump probes stay key-bound into Weave/Tide/VIP-mac salts only.

## B) Eternal Claw

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-claw.ts` |
| Mixer | Claw-rake: rake XOR + pad ADD cascade + claw rotate across nibble/byte lanes + pad-fold |
| Encrypt cascade | ADD → XOR → rotl → ADD(rotl k) (≠ Fang XOR→ADD→rotl→XOR(rotl k)) |
| Distinct from | Fang canine/jaw / Spur tip/heel / Ridge crest/trough / Crag cliff-shear / Flint flint-strike / Thorn tip-shaft / Mist / Vein / Ash / Spark / Drift / Pulse / Coil / Ember |
| Surface | Claw-seal Fang-sealed seed/oddMul/salt + expect/CFK |
| Runtime | Fused Claw-open → Fang-open → Spur-open → Ridge-open → Crag-open → Flint-open → Thorn-open → Mist-open → Vein-open → Ash/Spark-open → Coil-open |
| Fang helpers | `emitFangFusedOpenMacFromEncVarsLua` / `emitFangFusedOpenCfkFromEncVarLua` (FromEncVars nesting) |
| Temps | `_cwSd/_cwMul/_cwSa/_cwEx/_cwCf` + `_ecKS` (avoid Fang `_fg*` / `_efKS`) |
| Flag | `claw=1` in Hostile build log (before `fang=1`) |

## C) Polymorphic deltas (Phase 40)

| Dimension | Prior | Phase 40 |
|-----------|-------|----------|
| VIP naming / nest / loop / argTokens / numRadix / soaLit / soaPack / vipChunk / handlerOrder / dispatchNest / macFoldStyle / saltMixStyle | Phase 28–39 | retained |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: iatOrderStyle** | fixed IAT site emit order | per-build `pickIatOrderStyle` → 0 identity / 1 swap info↔upv / 2 swap setmeta↔traceback / 3 both (`iatOrd=N`) — only consecutive pure-XOR pairs; same final IAT |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte\|sub\|gsub\|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `claw=1 fang=1 spur=1 ridge=1 … iatOrd=* sMix=* mFold=* dNest=* hOrder=* chunkStyle=* soaPack=* soaLit=* argTokens=1 innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Claw u32 roundtrip | **true** (asserted at build) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-claw.ts` **(new)**
- `src/vm/eternal-pulse.ts`
- `src/vm/vip-soa-runtime.ts` (`pickIatOrderStyle` / `applyIatOrderStyle`)
- `src/vm/reg-vm-v2.ts`
- `src/vm/inner-at.ts` (site 17 traceback)
- `scripts/smoke-protect.mjs`
- `V2_PHASE40_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
