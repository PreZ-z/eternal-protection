# V2 Phase 3 — closures + goldens

**Date:** 2026-09-09  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA (no flatten-before-dispatch).

## Goal

1. Live VIP SoA handlers for `CLOSURE` / `GETUPVAL` / `SETUPVAL` / `CLOSEUPVAL` — nested functions that capture locals.
2. Nested protos on Hostile VIP path (serialized as SoA, passed into recursive `run`).
3. `TFORLOOP` / `ITERPREP` for generic-for.
4. Golden runner with multiple cases; VIP-sim for semantic verification (no Luau binary required).
5. Lite/standard smoke green; `tsc` clean.

## What changed

### `src/vm/vip-soa-runtime.ts`

| Item | Detail |
|------|--------|
| `run` signature | `run(K,O,A,B,C,protos,upvalues,nParams,maxRegs,isVararg,env,...)` — recursive for closures |
| `openUVs` / `top` | Open upvalue list + multi-ret `top` (matches flat RegVM) |
| `GETUPVAL` / `SETUPVAL` | Box form `{storage, index\|nil}` — live |
| `CLOSEUPVAL` | Closes open boxes with reg ≥ A+1 — live |
| `CLOSURE` | Captures locals via open UV boxes; chains parent UVs; builds Lua function → recursive `run` |
| `ITERPREP` | Table → `next`/state/nil or `__iter` — live |
| `TFORLOOP` | Call iterator; continue → `vip+2` (skip trailing JMP); done → `vip+1` — live |
| `CALL` / `RETURN` | Fixed RETURN off-by-one (values from `R[a+1]`); B=0 uses `top-a-1` |

Proto layout (positional): `{K, O, A, B, C, P, U, nParams, maxRegs, isVararg}`.

### `src/vm/reg-vm-v2.ts` — `generateHostileVipSoa`

- Collect used ops **recursively** across nested protos.
- `serializeVipProtos` — shuffle + argPerm + VIP field protect per nested SoA.
- `emitVipProtoDecrypt` — in-place decrypt of nested O/A/B/C (no flat rematerialize).
- Marker: `EP_V2_VIP_SOA live Phase3 … closures=live`.
- `VIP_LIVE` now includes CLOSURE / GETUPVAL / SETUPVAL / CLOSEUPVAL / TFORLOOP / ITERPREP.

### Goldens

| Path | Role |
|------|------|
| `scripts/vip-sim.mjs` | JS VIP SoA semantic interpreter (mirrors handlers) |
| `scripts/golden-protect.mjs` | protect × tiers + structural asserts + VIP-sim |
| `tests/golden/results.json` | last run summary |
| `npm run golden-protect` | entry |

Cases: `arith`, `locals`, `tables`, `strings`, `numeric_for`, `pcall`, `namecall_self`, `closure_upvalue`, `nested_closure`, `generic_for`.

## Results (2026-09-09)

| Check | Result |
|-------|--------|
| `tsc` | clean |
| smoke lite/standard/hostile | PASS |
| golden protect (all tiers × 10 cases) | PASS structural |
| golden VIP-sim (10/10) | PASS — including `closure_upvalue` → `2,3,3` and `nested_closure` → `15` |
| Hostile flat rematerialize | absent |
| Dead `if false` hybrid | absent |

### Closure smoke (Hostile VIP path)

`local x=1; local function inc() x=x+1; return x end; print(inc()); print(inc()); print(x)`

- Protect Hostile: live Phase3 marker, protos serialized, **no** `EP VIP stub: CLOSURE|GETUPVAL`.
- VIP-sim: prints `2`, `3`, `3` — **success**.

## Still stubbed / deferred

| Gap | Notes |
|-----|-------|
| `XPCALL`, `LOADKX`, fused JMP/SELF_CALL/GETTABLE_CALL | Honest `error("EP VIP stub: …")` |
| ESB on VIP path | Still deferred (8-bit pack destroys RK) |
| Lattice-4 on VIP path | Plain K still |
| Fusion / junk on VIP | Off (correctness) |
| Native Luau exec of Hostile output | No `luau` in CI box — VIP-sim + structural asserts stand in |
| Full vararg multi-ret in VIP | `VARARG` still clears only; OK for golden set |

## Files touched

- `src/vm/vip-soa-runtime.ts`
- `src/vm/reg-vm-v2.ts`
- `scripts/smoke-protect.mjs` (Phase3 marker)
- `scripts/vip-sim.mjs` (new)
- `scripts/golden-protect.mjs` (new)
- `tests/golden/` (results + sample hostile closure output)
- `package.json` (`golden-protect` script)
- `V2_PHASE3_NOTES.md` (this file)

## Success criteria

- [x] CLOSURE + upvalue handlers live on Hostile VIP SoA
- [x] Nested protos passed into runtime (SoA, decrypt in-place)
- [x] TFORLOOP / ITERPREP live
- [x] Closure smoke works on Hostile VIP path (VIP-sim + structural)
- [x] Golden runner with multiple cases
- [x] Lite/standard/hostile smoke green
- [x] `tsc` clean
- [x] No stack VM; no SoA→flat rematerialize before VIP loop

## Next

1. Wide-field ESB (or ESB→SoA direct) preserving RK / signed B.
2. Lattice-2/4 constant cipher on VIP path.
3. Optional: re-enable measured fusion subset mapping only to live fused handlers.
4. Wire Luau binary into CI when available for end-to-end Hostile exec.
