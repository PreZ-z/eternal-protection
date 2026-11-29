# Research note — bit32 reverse vs structural layers

**Date:** 2026-09-19 (Europe/Istanbul)  
**Against:** Friend dump (GAY-LOGGER 3000 / 6Vms) + AI rewrite of Eternal output.  
**Priors:** `2026-09-16-real-crypto-and-mixer-redundancy.md` (Move C: reject XOR onions), `2026-09-16-ai-deobfuscators-hostile-luau.md`, Luraph RE [B5][F3].

## Evidence

1. **bit32 is a hook point, not a cipher.** XOR/rotate are involutive. An env logger that wraps `bit32.bxor` / `lrotate` reconstructs every Eternal mill that used those ops. “50 layers” of bxor collapse to one inverse script.
2. **Eager K decrypt is a dump point.** `nAll(K)` at VIP init turned sealed byte tables into plaintext strings before the first instruction. Dump-after-open = source constants.
3. **Luraph’s “many layers” are not XOR onions.** Public RE: custom ISA, constants encrypted until use, VM bytecode encoded, dispatcher scrambled, anti-tamper. Later builds moved constants out of IR so a lift ≠ a string dump [B5][F3].
4. **Paste-LLM recovery is post-dump rewrite** (same as MoonSec anecdotes). The fix is: don’t hand the dumper plaintext, and don’t use the primitive they hook.

## Decision

| Item | Decision |
|------|----------|
| Aegis S-box SPN (add/mul/table, zero bit32) as outer string mill | **ADOPT** |
| Encrypt-until-use (no bulk `nAll`; RK/LOADK open one slot; no write-back) | **ADOPT** |
| Stage-0 nested VM to rebuild S-box from AT-bound seed | **ADOPT** |
| String-hook AT on char/byte/sub/concat | **ADOPT** |
| More Eternal-* XOR/MAC onions (Vein→Crest style) | **REJECT** (already Move C) |
| Dual clear-IR VMs | **DEFER** (intercept unless IR stays keyed) |

**Executive:** Real protection against this dump is a *different algebra* + *lazy constants* + *nested VM key schedule*, not more bit32.
