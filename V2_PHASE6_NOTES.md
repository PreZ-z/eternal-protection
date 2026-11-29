# V2 Phase 6 — Opaque predicates + unique hot handlers + size/perf

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA.

## Goal

Raise Hostile deobfuscation cost without stacking a VM-in-VM: **runtime opaque AT gates**, **per-build hot-handler body variants**, **cheaper decoys**, and **no stable brand/fail xrefs** — while keeping goldens/smoke green and output lean.

## 1. Opaque predicates (survive trivial const-fold)

New module: `src/vm/opaque-pred.ts`

| API | Role |
|-----|------|
| `createOpaqueSecret(rng, expr, value)` | Build-secret tied to runtime expr (e.g. `#K`) |
| `opaqueTrueSecret` / `opaqueFalseSecret` | `bit32.bxor(#K, mix)==expect` etc. — Luau cannot fold post-decrypt `#K` |
| `opaqueTrueLoop` / `opaqueFalseLoop` | Runtime accum IIFE (table/local loop) — no K required |
| `emitOpaqueGateSecret` / `emitOpaqueGateLoop` | Fail-closed gates |

**Hostile wiring (`generateHostileVipSoa`):** after Lattice + SoA stream + VIP field decrypt, emit **two one-shot AT gates** before `run`:
1. Secret gate on `#K` (known length + build mix)
2. Loop opaque gate (belt-and-suspenders)

**Not** per-handler (would tax every LOADK/ADD) — preserves perf.

**Surface (`luraph-surface.ts`):** entry CF states use `opaqueTrueLoop` instead of foldable `bit32.bxor(7,7)==0`.

**Elite CF (`control-flow-elite.ts`):** `opaqueTrue`/`opaqueFalse` now delegate to loop opaques.

## 2. Handler body variants (Hostile uniqueHandlers)

`unique-vm.ts` Phase 6 exports: `vipAddVariants` / `vipMoveVariants` / `vipLoadkVariants` / `vipGetglobalVariants` / `vipCallVariants` + `pickVipHotVariant`.

- **2–3 MBA/algebraic equivalents** per hot op (ADD/MOVE/LOADK/GETGLOBAL); CALL gets structural wraps only
- Picked per-build via `variantIndex(op, profile, 3)`
- Wired in `emitVipSoaRuntime` when `uniqueHandlers` / `uniqueVm` set
- **Only `usedSemantic` opcodes** enter the VIP binary-tree — no unused fused stubs

## 3. Perf / size

| Lever | Behavior |
|-------|----------|
| Dispatch | Used opcodes only (unchanged, verified) |
| Decoys | Profile `decoyCount=20` kept; bodies are **empty / poison / identity / hang** — not heavy fake VMs |
| unique-vm decoyCount | Capped at 20 on VIP path (VIP does not emit dual-bank decoy tables) |
| Watermark | Default **off**; `EP_WATERMARK=1` or `options.watermark` → polymorphic `--[[ ep/<tag> ]]` (no "protected by eternal") |

Hostile `print("hi guys")` sample ≈ **10.1KB** (was ~10.5KB with heavy decoys).

## 4. Brand / fail string hygiene

- VIP stubs → `emitFailStmt` (no `EP VIP stub: OP`)
- Flat RegVM watermark slogan removed from default path
- Golden asserts: no `i see you`, no `protected by eternal`, no `EP VIP stub:`

## Files touched

- **New:** `src/vm/opaque-pred.ts`, `V2_PHASE6_NOTES.md`
- **Updated:** `vip-soa-runtime.ts`, `unique-vm.ts`, `luraph-surface.ts`, `control-flow-elite.ts`, `reg-vm-v2.ts`, `reg-vm-gen.ts`, smoke/golden scripts, `CHANGELOG_V2.md`
- **Sample:** `/workspace/ep-hi-guys-hostile.lua` regenerated

## Success criteria

- [x] Opaque AT gates use `#K`/seed mix or runtime loops — not `7*7==49`
- [x] Hot-op handler variants on Hostile (`uniqueHot=1` marker)
- [x] Only-used VIP dispatch; cheap decoys @ 20
- [x] No fixed fail / "eternal" brand / stub slogan in Hostile sample
- [x] `npm run build && npm run smoke-protect && npm run golden-protect` PASS

## Next harden backlog

| Item | Notes |
|------|-------|
| Lazy per-const decrypt on VIP K | Still bulk Lattice at init |
| Optional light handler mini-CFF | Size-budgeted; off by default |
| Native Luau exec in CI | Still VIP-sim + structural |
| ESB 8-bit on VIP | Still deferred (RK width) |
