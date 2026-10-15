# V2 Phase 30 — Anti-dump deepen / Eternal Drift / dual morph

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind, Pulse anti-dump, Spark.

## Goal

1. Further anti-dump: wipe nested proto K strings after materialize; poison rawget/next iteration of K; Pulse pool stays primary.
2. Polymorphic: shuffle more bootstrap statement order + dual morph shapes same build for decoys.
3. New custom micro-layer **Eternal Drift** on SoA stream salts.
4. Keep: outer `string.char`/`bit32.` = 0, smoke+golden PASS, lua parse OK, one-line.
5. Regenerate sample + zip + these notes.

## A) Anti-dump deepen (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| Residual `_raw` string wipe | Pulse main + nested seal | After hash replace, any leftover `type==string` slots → scrubbed |
| `__metatable=false` | Pulse proxy mt | Locks metatable; dumpers cannot steal `__index` via getmetatable |
| Empty-proxy primary | Pulse `_proxy={}` | `rawget(K,i)` / `next(K)` see **nil** (no plaintext K walk) |
| `__pairs`/`__ipairs` | retained Phase 28 | Still poisoned empty iterators |
| `emitPulseAntiDumpReinforceLua` | after string-pool | Defensive walk of plain (non-proxy) nested K; zero-fill+nil residual strings |
| Pulse stays primary | Hostile path | No Ember/Tide pool regress — Pulse seals `_SP` only |

Handlers / RK still use `K[i]` → `__index` → Pulse-open on demand.

## B) Eternal Drift

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-drift.ts` |
| Mixer | Continental wander: tectonic plate ADD/XOR + ridge rotate + wander-amp (oddMul) |
| Distinct from | Spark arc-flash / Pulse heartbeat / Coil Feistel / Ember nibble / Tide SRX / Frost rime |
| Surface | Drift-seal SoA stream **salt / saltA / saltB / saltC**; runtime Drift-open → stream decrypt → nil salts |
| Emit | `emitDriftOpenThenStreamLua` wraps main+proto SoA stream decrypt |
| Flag | `drift=1` in Hostile build log |

## C) Polymorphic deltas (Phase 30)

| Dimension | Prior | Phase 30 |
|-----------|-------|----------|
| Envelope morph shapes | 4 (linear/SM/nested/reverse) | unchanged |
| Helper decl shuffle | Phase 28 | retained |
| **NEW: bootstrap stmt order** | fixed per morph | morph0/2 shuffle decoys↔helpers relative order |
| **NEW: dual morph decoys** | decoys always linear body | each decoy wrapped in morph `(live+1+di)&3` (SM / nested-do / fn) |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer hot `string.(byte\|sub\|gsub\|rep)` / `table.concat` | **0** |
| Interior newlines | **0** |
| Plaintext `hi guys` / `EP_V2` / `i see you` | absent |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `drift=1 pulse=1 antiDump=1 dualMorph=1 spark=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Drift u32 roundtrip | **true** (128/128) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-drift.ts` **(new)**
- `src/vm/eternal-pulse.ts`
- `src/vm/elite-isa.ts`
- `src/vm/eternal-envelope.ts`
- `src/vm/reg-vm-v2.ts`
- `scripts/smoke-protect.mjs`
- `V2_PHASE30_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
