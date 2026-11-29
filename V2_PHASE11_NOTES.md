# V2 Phase 11 — Chained concat `a..b..c` fix

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal ARX outer. No AES/ChaCha. No fixed fail strings. One-line Hostile.

## Goal

Fix Phase 10 documented gap: chained concatenation `a..b..c` (and longer) dropping middle operands.

## Root cause

Phase 10 attributed the drop to RegCompiler. **RegCompiler was already correct:**

- `collectConcatChain` flattens right-assoc `..` trees into consecutive registers
- Emits `CONCAT dest, first, last` with Lua/RegOp semantics: **R(A) := R(B) .. … .. R(C)** (inclusive range)

The bug was in **VIP SoA** (`vip-soa-runtime.ts`), **luraph-class-vm.ts**, and **vip-sim.mjs**: CONCAT only did `R[B] .. R[C]` (two endpoints), so `"a"..":".."b"` became `"ab"`.

Flat `reg-vm-gen` CONCAT already looped B..C — Hostile VIP path did not.

## Fix

- VIP SoA / luraph-class: `for _i=b,c do … end` + `table.concat`
- vip-sim: JS loop `b..c` inclusive
- RegCompiler: comment only (contract documentation)
- Legacy stack `Compiler.ts`: left untouched (quarantined; pairwise stack CONCAT is fine there)

## Golden

`tests/golden/concat_chain.lua` expects:

| Expression | Print |
|------------|-------|
| `a .. b .. c` with `"a",":","b"` | `a:b` |
| `"w".."x".."y".."z"` | `wxyz` |
| `"hi".." ".."ep"` | `hi ep` |

Wired in `scripts/golden-protect.mjs`.

## Verify

```bash
npm run build && npm run smoke-protect && npm run golden-protect
```

## Files touched

- **Updated:** `vip-soa-runtime.ts`, `luraph-class-vm.ts`, `vip-sim.mjs`, `RegCompiler.ts` (comment), `golden-protect.mjs`, `CHANGELOG_V2.md`, `OWNER_BACKLOG.md`, golden README
- **New:** `tests/golden/concat_chain.lua`, `V2_PHASE11_NOTES.md`

## Success criteria

- [x] `a..b..c` / `a..b..c..d` correct under VIP-sim
- [x] tsc + smoke + golden PASS
- [x] No stack VM product work; Hostile one-line envelope unchanged
