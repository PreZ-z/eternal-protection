# V2 Phase 2b — notes

**Date:** 2026-09-09  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA (no flatten-before-dispatch).

## Goal

Make VIP SoA the **live** Hostile interpreter — not `if false then … end` dead code.

## Approach taken

**Option 3 — dedicated `generateHostileVipSoa(chunk, profile)`** in `reg-vm-v2.ts`, routed from `generateRegVMV2` when `tier=hostile && vipSoa && EP_VIP_SOA≠0`.

Grafting into `generateRegVM` / `expandCodeData` was too entangled (flat IP+4 loop, `__SOA__` rematerialize-to-flat, ESB→flat). Dedicated path is maintainable and correct for the supported subset.

## What runs live (Hostile VIP SoA)

| Layer | Status |
|-------|--------|
| Opcode shuffle | ✓ |
| Arg-field permutation | ✓ (unpermute inside each VIP handler) |
| VIP-keyed field protect | ✓ O XOR; A/B/C **additive** (preserves RK≥256 + signed JMP) |
| Runtime decrypt | ✓ in-place on O/A/B/C arrays — **not** flat rematerialize |
| VIP+=1 SoA loop + binary-tree dispatch | ✓ `emitVipSoaRuntime` |
| Luraph surface wrap + `decoyCount` | ✓ (default 20) |
| Dead `if false` hybrid | **Removed** |

### Opcode handlers — LIVE

`NOP`, `EXTRAARG`, `LOADK`, `LOADNIL`, `LOADBOOL`, `MOVE`, `GETGLOBAL`, `SETGLOBAL`, `GETTABLE`, `SETTABLE`, `NEWTABLE`, `ADD`/`SUB`/`MUL`/`DIV`/`MOD`/`POW`/`IDIV` (via **RK**), `UNM`, `NOT`, `LEN`, `CONCAT`, `JMP`, `EQ`/`LT`/`LE` (RK), `TEST`, `TESTSET`, `CALL`, `TAILCALL`, `RETURN`, `FORPREP`, `FORLOOP`, `SELF` (RK), `VARARG` (clears only), `PCALL`, `SETLIST`, plus fused: `FUSED_GLOADK_CALL`, `FUSED_GGET_CALL`, `FUSED_LOADK_RET`, `FUSED_MOVE_RET`, `FUSED_GGET`, `FUSED_LOADKK`, `FUSED_MOVE_MOVE`, `FUSED_LOADK_MOVE`, `FUSED_MOVE_LOADK`, `FUSED_LOADNIL2`, `FUSED_ADD_MOVE`.

Smoke `print(1+2)` → GETGLOBAL + ADD(RK) + CALL + RETURN — **verified** via JS VIP simulation (`PRINT: 3`).

### Opcode handlers — STUB (`error("EP VIP stub: OP")`)

`CLOSURE`, `GETUPVAL`, `SETUPVAL`, `CLOSEUPVAL`, `TFORLOOP`, `ITERPREP`, `XPCALL`, `LOADKX`, `FUSED_TEST_JMP`, `FUSED_EQ_JMP`, `FUSED_LT_JMP`, `FUSED_LE_JMP`, `FUSED_TESTSET_JMP`, `FUSED_SELF_CALL`, `FUSED_GETTABLE_CALL`.

Honest stubs beat silent `vip+=1` lies.

## Deliberately deferred / gaps

| Gap | Why |
|-----|-----|
| **ESB pack** | Current ESB packs A/B/C into **8-bit** lanes — destroys RK (e.g. ADD `B=257`). VIP path skips ESB until wide-field ESB exists. Marker: `esb=deferred(rk)`. |
| **Lattice-4 string cipher** | Plain K literals on VIP path for correctness. Marker: `lattice4=deferred(plainK)`. |
| **Fusion / junk islands** | Disabled on VIP live path (correctness first; fusion may emit stubbed fused ops). |
| **Closures / upvalues / generic-for** | Stubbed — Phase 2c. |
| **Protos / nested chunks** | Top-level chunk only on VIP path today. |

Kill-switch: `EP_VIP_SOA=0` falls back to legacy `generateRegVM` max path (still rematerialize SoA→flat).

## Lite / Standard

Unchanged — still `generateRegVM` level=normal. Smoke PASS.

## Files touched

- `src/vm/vip-soa-runtime.ts` — RK helper, full-width `flatToSoa`, argPerm unpermute, live/stub handlers
- `src/vm/reg-vm-v2.ts` — `generateHostileVipSoa`, route Hostile away from hybrid
- `scripts/smoke-protect.mjs` — assert live VIP markers; forbid dead hybrid + flat rematerialize
- `V2_PHASE2B_NOTES.md` — this file

## Smoke (2026-09-09)

| Tier | Chars | Notes |
|------|------:|-------|
| lite | 13747 | PASS |
| standard | 16719 | PASS |
| hostile | ~6–7k (wrap) / ~3.4k (no wrap) | PASS — live Phase2b marker; VIP loop; no `if false` hybrid; no flat rematerialize expand |

`tsc` clean.

## Success criteria

- [x] Hostile live path uses VIP+=1 SoA
- [x] No flatten-before-dispatch on Hostile VIP path
- [x] Dead `if false` prepend removed
- [x] Lite/Standard smoke PASS
- [x] Hostile build smoke PASS + VIP pattern asserts
- [x] Notes written; stubs vs live documented
- [x] `tsc` clean

## Next (Phase 2c+)

1. Wide-field ESB (or ESB→SoA direct materialize) that preserves RK / signed B.
2. Lattice-4 (or Lattice-2) constant cipher on VIP path.
3. Port CLOSURE / upvalue / TFORLOOP handlers.
4. Nested `protos` on VIP SoA.
5. Optional: re-enable measured fusion subset that maps to live fused handlers only.
