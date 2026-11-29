# V2 Phase 29 — Anti-logger / Eternal Spark / VIP poly amplify

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump.

## Goal

1. Anti-logger: `tostring` / `print` hook detection mixed into inner AT key contrib; scrub more temporaries after decrypt stages + mid-handler key temps.
2. Polymorphic: randomize more VIP structure — **handler function nesting style** + **opcode wire encoding salt layout**.
3. New custom micro-layer **Eternal Spark** on VIP mac expect word + CFK lane (over Coil ciphertext).
4. Keep: outer `string.char`/`bit32.` = 0, inner key-bound AT, one-line, Luau parse, smoke+golden PASS.
5. Regenerate sample + zip + these notes.

## A) Anti-logger (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| Inner AT `tostring` | `inner-at` site 7 | Absent/normal fn returning string for `1` → good XOR `0x53`; hooked non-string → `0x0BADTSTR` poison |
| Inner AT `print` | `inner-at` site 8 | Type-check only (never call with data). Absent/function → ADD `0x70`; weird type → `0x0BADPRNT` |
| Probe temp scrub | all inner-AT sites | Nil contrib temps / name strings after fold |
| GETGLOBAL/GETTABLE/SETTABLE wipe | `unique-vm` variants | Nil key/table temps after use |
| Post-decrypt scrub | VIP body after Lattice/Weave/stream/frag | Drop `_ELC/_ELf/_ELa/_ELp/_BM/_KFP` |
| Envelope wipe | `eternal-envelope` load/tide | Retain Phase 28 zero-fill; extra scrub locals |
| IAT before salts | body order | All 8 sites run **before** Tide/Weave saltExpr (fix: sites after Tide would mismatch `iatExpected`) |

No outer AT islands (Phase 22). Logger probes are key-bound XOR/ADD into Weave/Tide/VIP-mac salts only.

## B) Eternal Spark

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-spark.ts` |
| Mixer | Arc-flash: 16-bit flash lanes + carry bleed + oddMul arc + flash rotate |
| Distinct from | Coil Feistel / Ember nibble-ash / Pulse heartbeat / Tide SRX / Frost rime / … |
| Surface | Spark-seal Coil ciphertext of **mac expect** + **CFK**; runtime Spark-open → Coil-open |
| Flag | `spark=1` in Hostile build log |

## C) Polymorphic deltas (Phase 29)

| Dimension | Prior | Phase 29 |
|-----------|-------|----------|
| VIP naming scheme | 4 schemes | unchanged |
| SoA / envelope helper shuffle | Phase 28 | unchanged |
| VIP dispatch | binary-tree / dual-bank / xor-masked | unchanged |
| **NEW: handler nest style** | always `local function h()…end` | `pickVipHandlerNestStyle` → 0 decl / 1 assign / 2 IIFE-wrap (`nestStyle=N`) |
| **NEW: wireSalt O-remap** | `fp ^ golden` only | per-build `wireSalt` XOR into Fisher–Yates seed; unmap Lua matches (`wireSalt=1`) |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte\|sub\|gsub\|rep)` / `table.concat` | **0** |
| Outer AT-ish islands | **0** (inner tostring/print only) |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `spark=1 antiLog=1 nestStyle=* wireSalt=1 innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Spark u32 roundtrip | **true** (95/95) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-spark.ts` **(new)**
- `src/vm/inner-at.ts`
- `src/vm/eternal-coil.ts`
- `src/vm/vip-mac.ts`
- `src/vm/vip-soa-runtime.ts`
- `src/vm/eternal-weave.ts`
- `src/vm/unique-vm.ts`
- `src/vm/eternal-envelope.ts`
- `src/vm/reg-vm-v2.ts`
- `scripts/smoke-protect.mjs`
- `V2_PHASE29_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
