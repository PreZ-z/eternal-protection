# Research note — arithmetic bit core (not a bit32 façade)

**Date:** 2026-09-19  
**Against:** Friend dump: `bit32.bxor` / `bit32.band` reverse everything; custom-bitops was only a rename (`_G[string.char(98,105,116,51,50)]`).  
**Priors:** `2026-09-19-bit32-reverse-and-structural-layers.md`, Move C (no XOR onions).

## Evidence

1. Alias ≠ implementation. A logger that wraps `bit32.bxor` reconstructs mill, chain, envelope ARX, and VIP field protect regardless of the local name.
2. IEEE doubles are exact through 2^53, so unsigned 32-bit with `% 4294967296` and floor-div is exact. `x * 2^n` for n≥22 is not — use a pow2 table.
3. Luraph does not fetch `bit32` for its VM ALU. Public RE shows custom handlers. Matching that bar means the ship form must `grep` to zero `bit32`.

## Decision

| Item | Decision |
|------|----------|
| 32-step residue loop / 4-bit salted nibble LUT / 8-bit byte split, per-build | **ADOPT** |
| MBA identities `a^b=a+b-2(a&b)` as a fourth flavour | **ADOPT** (mixes with LUT/loop) |
| Keep writing `bit32.*` in TS emitters + rewrite to mangled locals | **ADOPT** (one kernel, many call sites) |
| Fetch real `bit32` as fallback | **REJECT** |
| More Vein→Crest XOR onions | **REJECT** (Move C) |

**Executive:** The bit core is now a different algebra. Hooking `bit32` is a no-op on Hostile.
