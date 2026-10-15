# V2 Phase 2 — notes

**Date:** 2026-09-09  
**Constraint:** NEVER use stack VM on the V2 path (`protect` / CLI / default API). RegOp + ESB/VIP SoA only.

## A) Stack VM quarantine

| Action | Status |
|--------|--------|
| Move `Compiler.ts`, `vm-gen.ts`, `vm-runner.ts` → `src/legacy/stack-vm/` | Done |
| Keep `bytecode.ts` in `src/vm/` (RegOp + stack `Op` types) | Done |
| `src/cli/obfuscate.ts` rejects `--vm` with message to use `protect --tier` | Done |
| `api-entry` / `server` reject `vmType: "stack"`; default register / `tier`→`protect()` | Done |
| `index.ts` re-exports stack from legacy with `@deprecated` strong warning | Done |
| `protect()` path unchanged — RegCompiler only | Done |

## B) Decoy cap

- `wrapLuraphSurface(inner, rng, opts?: { decoyCount?: number })` — honors cap (default 90 for legacy callers).
- `generateRegVM` accepts `decoyCount` and passes it into wrap sites (max/Luraph path).
- `generateRegVMV2` passes `profile.decoyCount` (lite 0 / standard 8 / hostile 20).

Note: lite/standard use `level=normal` and do **not** apply Luraph wrap today; decoyCount is wired for when wrap runs (Hostile max). Thin Standard surface wrap deferred if size budgets require it.

## C) Profile-driven generator

| Profile field | Wiring |
|---------------|--------|
| `decoyCount` | → `generateRegVM({ decoyCount })` → wrap |
| `uniqueHandlers` | → `generateRegVM({ uniqueHandlers })`; `false` skips `createUniqueVmProfile` on max |
| `stringCipher` | → `stringCrypto` option; `lattice4` forces multiKey; `xor`/`lattice2` keep ARX |

### Lattice-2 (Standard) — TODO

`ResolvedProfile.stringCipher` is already `"lattice2"` for Standard. Full Lattice-2 (2-layer) emitter is **not** surgically available without deeper `eternal-cipher` / decoder changes. Phase 2 sets `EP_LATTICE2=1` as an engineering marker and keeps the runnable ARX path for Standard. Hostile continues to use Lattice-4 via max `multiKey`.

## D) VIP SoA Hostile wire-up (pragmatic / honest)

| Piece | Status |
|-------|--------|
| `vip-soa-runtime.ts` handler coverage | Expanded: LOADK/MOVE/ADD/JMP/RETURN/CALL/GETGLOBAL + arith/table/TEST/FOR*/SELF/VARARG/PCALL/SETLIST + several fused ops |
| Closures / upvalues / generic-for | Still stub (`vip+=1`) — **Phase 2b** |
| Hostile emit | When `profile.vipSoa` (default true) and `EP_VIP_SOA≠0`, prepends a dead-but-valid `if false then <emitVipSoaRuntime> end` hybrid + marker comment |
| Live interpreter | Still `generateRegVM` max path — **full swap = Phase 2b** |
| Lite/Standard | Unaffected (`vipSoa: false`) |

Env: `EP_VIP_SOA=0` disables hybrid emit; Hostile defaults to on via profile.

## E) Docs + smoke

- This file: `V2_PHASE2_NOTES.md`
- `scripts/smoke-protect.mjs` — lite + standard + hostile(build-only)

## Success criteria checklist

- [x] Stack not reachable from `protect()` / default API
- [x] `decoyCount` honored on wrap path (hostile log: `decoys=20`)
- [x] `tsc` clean
- [x] lite+standard smoke PASS (+ hostile build-only PASS)
- [x] Phase 2 notes written

## Smoke results (2026-09-09)

| Tier | Chars | Notes |
|------|------:|-------|
| lite | 13747 | PASS |
| standard | 16719 | PASS (Lattice-2 marker `EP_LATTICE2`; cipher still ARX) |
| hostile | 32150 | build-only PASS; VIP SoA marker present; decoys=20 |

## Next (Phase 2b)

1. Replace rematerialize-to-flat SoA in max with live `emitVipSoaRuntime` interpreter.
2. Port closure/upvalue/TFOR handlers to VIP SoA.
3. Implement true Lattice-2 constant cipher for Standard.
4. Optional thin Luraph wrap on Standard with `decoyCount=8`.
5. Golden roundtrips per ARCHITECTURE_V2.
