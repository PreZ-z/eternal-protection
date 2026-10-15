# V2 Phase 4 — Hostile VIP crypto (Lattice + SoA stream)

**Date:** 2026-09-09  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA (no flatten-before-dispatch).

## Goal

Close Hostile VIP protection gaps without breaking goldens:

1. Lattice (Lattice-4 / `multiEncrypt`) for **K strings** on Hostile VIP — not plain K.
2. Proper stream protection on SoA columns — **not** broken 8-bit packed ESB that truncates RK (>255).
3. Keep: no stack VM; no SoA→flat before VIP loop; goldens PASS; `tsc` clean.

## What Hostile VIP has now vs Standard / Lite

| Layer | Lite | Standard | Hostile VIP (Phase 4) |
|-------|------|----------|------------------------|
| Opcode shuffle + argPerm | yes (flat RegVM) | yes | yes |
| IP-keyed field ROT | yes | yes | yes VIP-keyed on O/A/B/C |
| 8-bit packed ESB (`encodeEsb`) | no | no | **No** (would destroy RK) |
| **SoA stream** (`encodeSoaStreams`) | no | no | **Yes** — full-int delta chain on O/A/B/C |
| Constants: XOR | yes | no | no |
| Constants: Lattice-2 (ARX alias) | no | yes | no |
| Constants: Lattice-4 (`multiEncrypt`) | no | flat max path yes | **Yes** on VIP K strings |
| Outer blob | no | no | opt (`outerBlob`) |
| Interpreter | flat RegVM | flat RegVM | VIP+=1 SoA (no rematerialize) |

### Honest naming

- **`encodeSoaStreams`** is ESB-inspired (build-unique mixes + delta chain, prev=ciphertext) but is **not** 8-bit packed ESB.
- VIP fetch remains `O[vip], A[vip], B[vip], C[vip]` as **full integers**.
- O is byte-masked; A/B/C use signed int32 additive mixes so RK and signed JMP survive.

## Bootstrap order (Hostile VIP)

```
emit Lattice-4 decoder + byte map
serialize K (strings -> encrypted byte tables; numbers plain)
serialize SoA literals (after VIP field protect + encodeSoaStreams)
Lattice bulk decrypt -> materialize strings into K
encodeSoaStreams inverse (top + nested protos)
VIP field protect inverse (top + nested protos)
run(K, O, A, B, C, protos, ...)
```

## Files touched

- `src/vm/elite-isa.ts` — `SoaStreamProfile`, `encodeSoaStreams`, `decodeSoaStreams`, Lua emitters
- `src/vm/reg-vm-v2.ts` — `generateHostileVipSoa` Phase 4 wiring; Lattice K serialize; nested protos
- `scripts/smoke-protect.mjs` / `scripts/golden-protect.mjs` — Phase 4 markers + no-plaintext string assert
- `V2_PHASE4_NOTES.md` (this file)

## Still deferred / non-goals

| Item | Notes |
|------|-------|
| 8-bit packed ESB on VIP | Intentionally not used; would truncate RK |
| Lattice on numeric K | Numbers stay plain (or light MBA later); strings are the leak surface |
| Fusion / junk on VIP | Off (correctness) |
| Native Luau exec in CI | Still VIP-sim + structural; no `luau` binary required |
| Lazy per-const decrypt | Bulk at init (same as flat max Lattice path — stable) |

## Success criteria

- [x] Hostile K strings encrypted at rest (Lattice-4); decrypt into K before `run`
- [x] SoA column stream protection via `encodeSoaStreams` (full int, not 8-bit ESB)
- [x] No stack VM; no SoA→flat rematerialize before VIP loop
- [x] Goldens + smoke green
- [x] `tsc` clean
- [x] Honest notes (this file)
