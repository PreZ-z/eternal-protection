# V2 Phase 31 — Anti-dump/logger deepen / Eternal Ash / VIP poly

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark, Drift.

## Goal

1. Further anti-dump/logger scrub; optional poison **debug.info** source returns via key-bound AT.
2. Polymorphic: amplify handler body **a/b/c token naming** + shuffle **VIP loop structure** variants.
3. New custom micro-layer **Eternal Ash** on Coil mac seed/oddMul/salt (complements Spark expect+CFK).
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump / anti-logger (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| Inner AT `debug.info` | `inner-at` site 9 | Absent/normal short source → XOR `0x1F`; dump-like (`#_r>80` or newline) / non-string / weird type → `0x0BADINFO` poison |
| Probe temp scrub | site 9 | Nil contrib / name / debug table / info fn temps after fold |
| Pulse reinforce deepen | `emitPulseAntiDumpReinforceLua` | Zero-fill up to 512; defensive `rawget` probe on proxy K |
| Post-decrypt scrub | VIP body | Extra nil of Ash/Spark KS temps (`_as*` / `_spEx` / `_eaKS` / `_esKS`) |
| IAT before salts | body order | All **9** sites run **before** Tide/Weave saltExpr |

No outer AT islands (Phase 22). Logger/dump probes are key-bound XOR/ADD into Weave/Tide/VIP-mac salts only.

## B) Eternal Ash

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-ash.ts` |
| Mixer | Ash-sift: sift rotate + fall ADD cascade + cinder XOR (NOT Ember nibble-ash) |
| Distinct from | Spark arc-flash / Drift wander / Pulse heartbeat / Coil Feistel / Ember nibble / Tide SRX / Frost rime |
| Surface | Ash-seal Coil ciphertext of VIP mac **seed** + **oddMul** + **salt**; runtime Ash-open → Coil-open |
| Complements | Spark (expect + CFK); together all five Coil mac/CFK words are double-sealed |
| Flag | `ash=1` in Hostile build log |

## C) Polymorphic deltas (Phase 31)

| Dimension | Prior | Phase 31 |
|-----------|-------|----------|
| VIP naming scheme | 4 schemes | unchanged (a/b/c reserved) |
| Handler nest style | 3 | unchanged |
| Bootstrap / dual morph | Phase 30 | retained |
| **NEW: handler arg tokens** | always `local a,b,c=…` | per-build `argA/argB/argC` via naming scheme + `remapHandlerAbc` (`argTokens=1`) |
| **NEW: VIP loop style** | fixed `while vip<=#O` | `pickVipLoopStyle` → 0 classic / 1 break-guard / 2 bound-lim / 3 nested-do (`loopStyle=N`) |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte\|sub\|gsub\|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `ash=1 antiDump=1 antiLog=1 loopStyle=* argTokens=1 innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Ash u32 roundtrip | **true** (128/128) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-ash.ts` **(new)**
- `src/vm/eternal-coil.ts`
- `src/vm/vip-mac.ts`
- `src/vm/inner-at.ts`
- `src/vm/vip-soa-runtime.ts`
- `src/vm/eternal-pulse.ts`
- `src/vm/reg-vm-v2.ts`
- `scripts/smoke-protect.mjs`
- `V2_PHASE31_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
