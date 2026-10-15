# Phase 60 — Luau number lex + k1 salt

## Bug
Roblox/Luau (and Lua 5.1 dumpers) report:

```
Error while dumping. Most likely an invalid script.
syntax error: line 1: Malformed number
```

Hostile is one line, so any glued numeral is line 1.

Phase 59 stopped `1..` concat glue. The leftover case is **hex swallowing keyword prefixes**:

- `e` is a hex digit, so `0xFFFFFFFFend` is lexed as `0xFFFFFFFFe` + `nd`
- Luau then errors "Malformed number" because `n` continues an identifier after a number
- Same family: `0xABand`, `0xFFfor`, `0xABif`

Lua 5.1 dumpers also reject decimal `08`/`09` (invalid octal).

## Fix
`densifyRepairLuauNumbers` (last densify pass, string-aware):

1. Hex + leftover ident → longest Lua-keyword suffix split (`0xFF end`)
2. Decimal number + ident (`123end` → `123 end`); `e` is exponent only with a digit
3. `08`/`09` → `8`/`9`

Emit path: `polyNum` / SoA hex / rInt hex wrap as `(0x…)`.

## Crypto
`uniqueByteSalt` xors ARX `k1` into the per-slot salt. Decoder Lua matches.

## Not copied
Kick / while-true freeze / TEST_MODE still off.
