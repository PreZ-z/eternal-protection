# V2 Phase 12 — Size budget CI for Standard

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal ARX outer. No AES/ChaCha. No fixed fail strings. One-line Hostile.

## Goal

CI gate so Standard protect output cannot silently balloon vs golden sources.

## Baseline (seed `0xE7E2A101`)

Protected all golden-protect cases (16) at **standard**. Char ratios `out.length / source.length`:

| Case | in | std out | ratio |
|------|-----|---------|-------|
| arith | 12 | ~17644 | **~1470** (p95/max) |
| strings | 17 | ~17176 | ~1010 |
| locals | 33 | ~18084 | ~548 |
| … mid micros | ~40–90 | ~16–22k | ~240–400 |
| Phase 10/11 fixtures | ~160–290 | ~16–28k | **~68–129** |

Fixed RegVM runtime (~17KB) dominates tiny sources; larger fixtures show ratios closer to 100×.

### N chosen

```
p95 ≈ 1470.33  (arith)
N   = ceil(p95 × 1.25) = 1838
```

Documented constant: `STANDARD_MAX_RATIO = 1838` in `scripts/size-budget.mjs`.

## Hostile

**Exempt** from the fail gate. VIP SoA + Lattice-4 + Eternal ARX one-line envelope is intentionally heavier / differently shaped; Phase 12 only budgets **Standard**. Script still prints Hostile ratios for visibility (no loftier numeric cap yet).

## Verify

```bash
npm run build && npm run size-budget
npm run smoke-protect && npm run golden-protect
```

## Files touched

- **New:** `scripts/size-budget.mjs`, `V2_PHASE12_NOTES.md`
- **Updated:** `package.json` (`size-budget`), `OWNER_BACKLOG.md`, `CHANGELOG_V2.md`, `README.md` (testing)

## Success criteria

- [x] Baseline ratios recorded; N=1838 documented
- [x] `npm run size-budget` PASS on current tree
- [x] Hostile exempt (documented)
- [x] smoke / golden unchanged / still green
