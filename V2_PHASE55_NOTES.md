# Phase 55 — Result-chain, hook-cloak, live-at/JMP fix

## Result-chain

Compile (after data-cf, before live-at/product/chain):

- Walk `next[]` from VIP entry. Jump targets clear the known-integer map.
- Producers: `LOADK` of an i32 K slot; `ADD` of two RK integer constants; `MOVE` of a src that this walk already knows.
- If successor is not a jump target, `O[succ] ^= mix(value)`.
- Dest table `{[vip]=destReg}` (0-based A) is serialized per proto (`proto[14]`).

Runtime peel (after product, after live-at, before dispatch):

- `if _rkOn then op ^= mix(_rk) end`
- Save vip, dispatch (JMP may rewrite pc), sample `R[dest+1]` at the saved vip.

A dump of O after bulk peel still has result-chain xor under chain/product/live-at. Recovering opcode N requires the register file after N−1 actually ran, for every integer producer.

## Live-at / JMP

Phase 53 called `applyLiveAtBind` *before* `applyHostileSemanticStack`. `collectJumpTargets` / `applyDataDrivenCf` decoded live-at-xored O, so JMP/FOR rows could miss the data-cf mask. Bind now lives inside the stack, after JT+data-cf.

Peel order: chain → product → live-at → result-chain → dispatch.

## Hook-cloak

Env-logger families 9–10 (outer expect 10):

- `getrenv().print ~= print` (and warn/error) — newcclosure wrap that still looks like `[C]` / no upvalues. Absent `getrenv` is clean (CLI / vanilla).
- `warn` / `error` linedefined>0 / `what` length 3 — Lua wraps of the other log sinks.

Does not fire on mere presence of `hookfunction` (exploit users must still run). In-place `hookfunction` that keeps identity is a remaining hole; the newcclosure rebind is closed.

## Ship

Every tier still `return setmetatable({}):Invoke()`. Hostile IAT lattice-folds the 10-family residue. Version `0.5.0`.
