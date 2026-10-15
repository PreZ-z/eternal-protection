# V2 Phase 13 — Shrink Standard/Lite fixed overhead

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal ARX outer. No AES/ChaCha. No fixed fail strings. One-line Hostile.

## Goal

Cut Lite/Standard fixed RegVM overhead (~17KB in Phase 12) without weakening Hostile envelope behavior. Owner priority: **low output size**.

## Changes (safe + measurable)

| # | Change | Where |
|---|--------|--------|
| 1 | **No Luraph surface wrap** on Lite/Standard (already `level!==max`); Standard `decoyCount` default **0** | `ProtectionProfile`, `reg-vm-gen` |
| 2 | Dead handler elimination verified (`usedOps` / `buildHandlerBodies`) — only used opcodes | `reg-vm-gen` |
| 3 | Lattice-2 / XOR finalize via `string.char` (no `_BM` glyph table); Lattice-2 decoder unchanged math | `buildDecoderChain` |
| 4 | No anti-debug / AT suite on Standard/Lite (`level===max` only); Hostile VIP AT gates unchanged | already + left alone |
| 5 | **Slim env**: Lite/Standard seed `SLIM_CORE_GLOBALS` only; open `__index` covers rest — drop ~116 EXECUTOR + fat CORE payload | `buildEnvFragments` / `buildEnvSetup` |
| 6 | **Direct builtin captures** on Lite/Standard (no encName + 256-map dance) | `buildBuiltinCaptures` |
| 7 | **Disable `doMut`** on Standard/normal (ARCHITECTURE: self-mod Hostile-only) | `buildVMRuntime` |
| 8 | **Skip junk** islands + bootstrap junk fragments for Lite+Standard (`EP_NO_JUNK`) | `reg-vm-v2` + `generateRegVM` |
| 9 | Handler noise only on max | `buildHandlerBodies` |

Hostile VIP SoA + Eternal ARX one-line envelope **unchanged** (same host ratios on size-budget).

## Before / after (seed `0xE7E2A101`, golden corpus n=16)

### Standard ratios `out.length / source.length`

| Stat | Phase 12 (before) | Phase 13 (after) | Δ |
|------|-------------------|------------------|---|
| min | ≈68.4 | ≈22.4 | **−67%** |
| **p50 (median)** | **≈256.4** | **≈85.3** | **−66.7%** |
| p95 / max | ≈1470.3 (`arith`) | ≈438.6 (`arith`) | **−70.2%** |
| Fixed overhead (tiny `arith` out) | ≈17644 chars | ≈5263 chars | **−70.2%** |

### Size-budget N

```
Phase 12: N = ceil(1470.33 × 1.25) = 1838
Phase 13: N = ceil(438.58 × 1.25) = 549
```

`STANDARD_MAX_RATIO = 549` in `scripts/size-budget.mjs`.

### Hostile (exempt)

arith host out **14542** before and after — envelope path not touched.

### Lite

`print(1+2*3)` / smoke `print(1+2)`: ~13.5KB → ~4.3KB class (same slim path).

## Verify

```bash
npm run build && npm run smoke-protect && npm run golden-protect && npm run size-budget
```

## Files touched

- **New:** `V2_PHASE13_NOTES.md`
- **Updated:** `src/vm/reg-vm-gen.ts`, `src/vm/reg-vm-v2.ts`, `src/core/ProtectionProfile.ts`, `scripts/size-budget.mjs`, `OWNER_BACKLOG.md`, `CHANGELOG_V2.md`, `README.md`, `ARCHITECTURE_V2.md` (decoy default)

## Success criteria

- [x] Median Standard ratio cut meaningfully (~67%)
- [x] smoke + golden + size-budget PASS
- [x] Hostile one-line envelope behavior unchanged
- [x] No stack VM / stock crypto / fixed fail strings
