# V2 Phase 39 — Eternal Fang / anti-dump deepen / saltMixStyle poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift, Ash, Vein, Mist, Thorn, Flint, Crag, Ridge, Spur.

## Goal

1. New custom micro-layer **Eternal Fang** fang-bite-sealing Spur ciphertext so Spur words are not static in the VIP body.
2. Further anti-dump: reinforce wipe **131072** / proxy probe **4096** + seventh array pass; deepen `_SP` `__tostring` wipe-sentinel + `__len=0`; scrub Fang temps; inner-AT `debug.setmetatable`.
3. Polymorphic: per-build **saltMixStyle** for Weave/Tide salt-mix surface (independent of macFoldStyle/dispatchNest/handlerOrder/vipChunk/soaPack).
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump deepen (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| Reinforce wipe | `emitPulseAntiDumpReinforceLua` | Zero-fill up to **131072**; proxy rawget probe **4096**; **seventh** array pass |
| `_SP` `__tostring`/`__len` deepen | Pulse string-pool mt | Wipe-sentinel empty tostring + `__len=0` on main `_SP` |
| Fang temp scrub | VIP body `postDecryptScrub` | Nil `_fg*` / `_efKS` + prior layer temps |
| Inner AT `debug.setmetatable` | `inner-at` site 16 / `iatSite15` | Absent/normal fn → XOR `0x92`; weird type → poison (key-bound) |

No outer AT islands (Phase 22). Logger/dump probes stay key-bound into Weave/Tide/VIP-mac salts only.

## B) Eternal Fang

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-fang.ts` |
| Mixer | Fang-bite: canine XOR + jaw ADD cascade + fang rotate across nibble/byte lanes + jaw-fold |
| Distinct from | Spur tip/heel / Ridge crest/trough / Crag cliff-shear / Flint flint-strike / Thorn tip-shaft / Mist / Vein / Ash / Spark / Drift / Pulse / Coil / Ember |
| Surface | Fang-seal Spur-sealed seed/oddMul/salt + expect/CFK |
| Runtime | Fused Fang-open → Spur-open → Ridge-open → Crag-open → Flint-open → Thorn-open → Mist-open → Vein-open → Ash/Spark-open → Coil-open |
| Spur helpers | `emitSpurFusedOpenMacFromEncVarsLua` / `emitSpurFusedOpenCfkFromEncVarLua` (FromEncVars nesting) |
| Temps | `_fgSd/_fgMul/_fgSa/_fgEx/_fgCf` + `_efKS` (avoid Spur `_su*` / `_euKS`) |
| Flag | `fang=1` in Hostile build log (before `spur=1`) |

## C) Polymorphic deltas (Phase 39)

| Dimension | Prior | Phase 39 |
|-----------|-------|----------|
| VIP naming / nest / loop / argTokens / numRadix / soaLit / soaPack / vipChunk / handlerOrder / dispatchNest / macFoldStyle | Phase 28–38 | retained |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: saltMixStyle** | fixed Weave/Tide salt `bxor(raw,efp,iat)` | per-build `pickSaltMixStyle` → 0 identity / 1 operand reorder / 2 nested pairwise / 3 XOR-0 wrap (`sMix=N`) — same final salt |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte\|sub\|gsub\|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `fang=1 spur=1 ridge=1 … sMix=* mFold=* dNest=* hOrder=* chunkStyle=* soaPack=* soaLit=* argTokens=1 innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Fang u32 roundtrip | **true** (asserted at build) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-fang.ts` **(new)**
- `src/vm/eternal-pulse.ts`
- `src/vm/vip-soa-runtime.ts` (`pickSaltMixStyle` / `emitSaltMixExpr`)
- `src/vm/reg-vm-v2.ts`
- `src/vm/inner-at.ts` (site 16 setmetatable)
- `scripts/smoke-protect.mjs`
- `V2_PHASE39_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
