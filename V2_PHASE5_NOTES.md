# V2 Phase 5 — Polymorphic fail (no fixed "i see you")

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA.

## Goal

Remove every stable fail/error message (`"i see you"` and hex `\x69\x20\x73…`) from product-path emitters. Fail sites must be **polymorphic per call site / per build** so string-xref and hex grep no longer fingerprint AT.

## Central API — `src/vm/fail-emit.ts`

| Export | Role |
|--------|------|
| `createFailProfile(rng)` | Build-unique tag + silent preference |
| `emitFail(rng, kind?, ctx?)` | Statement convenience |
| `emitFailStmt(rng, ctx?)` | Full Luau statement for `if … then ${fail} end` |
| `emitFailExpr(rng)` | Expression for `error(${expr})` |

### Strategies (picked randomly; AT prefers silent / non-string)

1. **Silent poison** — set `vip`/`ip` to a huge u32 and `return`, or `do return end` when no PC name
2. **Infinite cheap loop** — `while true do end` / `repeat until false`
3. **Opaque error** — `error()` / `error(nil)` / `error(number)` / `error(string.char(bit32.bxor…))` with **build-varying** bytes (never a fixed phrase)
4. **Stack overflow** — local recursive thunk

## Wired call sites

- `anti-tamper-gen.ts` — `poison()` → `emitFailStmt({ at, ip })`
- `vip-soa-runtime.ts` — empty/miss dispatch → polymorphic fail (VIP poison when names known)
- `luraph-class-vm.ts` — empty binary-tree leaf
- `luraph-surface.ts` / `dual-vm-stage0.ts` — removed `E = \x69…`; per-site `emitFailStmt`
- `hardening.ts` — defaults no longer `"i see you"`; take `rng` (+ optional fail stmt)
- `bootstrap-template.ts` — integ / verify / anti-hook load fails
- `anti-debug-lib-gen.ts` — all family / runner / chain fails via `em: () => emitFailStmt…`
- `reg-vm-gen.ts` — max-path AT call sites pass `rng`

`rg 'i see you' src` must be empty (comments may say "polymorphic fail").

## Quick harden wins (this phase)

- Hostile VIP / AT fail paths use polymorphic fail (silent poison when VIP/IP available)
- Thin surface no longer embeds a fixed hex fail constant
- Stealth anti-hook no longer encrypts a fixed slogan token

## Next harden backlog

| Item | Notes |
|------|-------|
| **MBA opaques that aren't constant-foldable** | Mix runtime state (vip, prev-op, K[1]) into predicates so Luau/const-prop cannot fold |
| **Handler body variants** | Per-build semantic handler templates (load order, temp names, MBA arith) beyond current elite CFF |
| **Size budget** | Cap decoy / anti-debug expansion vs Hostile size; profile smoke chars and trim low-value decoys |
| Lazy per-const decrypt on VIP K | Still bulk Lattice at init (Phase 4); optional later |
| Native Luau exec in CI | Still VIP-sim + structural |

## Success criteria

- [x] No fixed fail string / hex phrase in `src/`
- [x] `npm run build && npm run smoke-protect && npm run golden-protect` PASS
- [x] Regenerate `/workspace/ep-hi-guys-hostile.lua` — neither `"i see you"` nor its hex appears
