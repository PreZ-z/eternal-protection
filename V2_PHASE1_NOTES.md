# V2 Phase 1 — notes

**Date:** 2026-09-09  
**Constraint:** NEVER use stack VM on the V2 path (`protect` / CLI). Register (RegOp) + ESB/VIP SoA only.

## What works

| Piece | Status |
|-------|--------|
| `src/core/ProtectionProfile.ts` — tiers + `resolveProfile` | Done |
| `src/core/protect.ts` — lex→parse→rename→regCompile→generateRegVMV2 | Done (no AST CFF, no AST encodeStrings, **no stack**) |
| `src/vm/vip-soa-runtime.ts` — VIP+=1 SoA loop + binary-tree/table dispatch | Done (handlers core + stubs) |
| `src/vm/reg-vm-v2.ts` — profile → `generateRegVM` for Lite/Standard; Hostile→max+ESB flags | Done |
| `src/cli/protect.ts` | Done |
| Package exports + `npm run protect` | Done |
| Smoke `scripts/smoke-protect.mjs` (lite) | Done |

## Tier mapping (Phase 1 pragmatic)

| Tier | Live generator | Notes |
|------|----------------|-------|
| lite | `generateRegVM` level=`normal`, no fusion/CFF/junk | Runnable; XOR/ARX strings |
| standard | `generateRegVM` level=`normal`, fusion on, CFF off | Runnable; Lattice-2 deferred |
| hostile | `generateRegVM` level=`max` + `EP_ESB` (+ optional blob) | Runnable via existing max path; VIP SoA skeleton comment prepended, **not wired as interpreter yet** |

## What's next (Phase 2 recommendation)

1. **Wire VIP SoA as Hostile interpreter** — replace rematerialize-to-flat SoA in `reg-vm-gen` with `emitVipSoaRuntime`; port remaining handlers (FOR*, PCALL, upvalues, fused) from reg-vm-gen.
2. **Lattice-2 for Standard** — slim `createMultiLayerKey` / profile gating inside generator (no EP_* customer API).
3. **Cap decoys** — `wrapLuraphSurface(inner, rng, { decoyCount })` honoring profile (8 / 20).
4. **uniqueHandlers=false** — allow max-without-unique-VM tables when profile says so.
5. Quarantine stack under `src/legacy/stack-vm/` and drop from default README/API.
6. Golden roundtrips per ARCHITECTURE_V2 testing section.

## Explicit non-goals this pass

- Did not delete stack VM files (Phase 2 quarantine).
- Did not change `ARCHITECTURE_V2.md`.
- Did not call `Compiler.ts` / `generateVM` from V2 entry points.

## Smoke result

- `npx tsc` — clean (minimal pre-existing TS fixes in `hardening.ts` / `reg-vm-gen.ts`: BNOT→NOT, TFORCALL→ITERPREP, dead `cInv`, opaque-table stub, debug/max dead branch).
- `node scripts/smoke-protect.mjs` — **PASS** (`/tmp/ep-v2-smoke-lite.lua`, ~13KB).
- `node dist/cli/protect.js --tier lite -o …` — **PASS**.
- V2 path imports: RegCompiler / generateRegVM only — **no** Compiler.ts / vm-gen stack.
