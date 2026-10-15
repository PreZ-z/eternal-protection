# Phase 68 — Arithmetic bit core (not a bit32 rename)

Hostile used to bind `_G[string.char(98,105,116,51,50)]` and alias `bit32.bxor` to a mangled local. An env-logger that hooks `bit32` still saw every mill/chain/envelope op. The friend was right: that was a name change.

## Kernel (arith-bitops.ts)

Three shapes, rolled per build:

| style | algebra |
|-------|---------|
| 0 | 32-step residue: `xa*yb==1` AND, `xa+yb>=1` OR, `xa+yb==1` XOR |
| 1 | 4-bit nibble LUT, 256-entry tables sealed `(v*oddMul+salt+idx)%256`, peeled with modular inverse |
| 2 | 8-bit byte split, inner 8-step loop |

Shifts/rotates: pow2 table `{1,2,…,2^31}` so `x * 2^n` never leaves the 53-bit mantissa. `u32` via `% 4294967296`. Empty `band()` = `0xFFFFFFFF`, empty `bor/bxor` = 0 (Lua bit32). Optional MBA: `bxor = u32(a+b-2*band)`, `bor = u32(a+b-band)`, `bnot = 4294967295-u32(a)`.

`rewrite()` still maps `bit32.<op>` tokens so VIP/envelope emitters keep writing `bit32.*` in TypeScript. Leftover `bit32` identifiers become the pow2 local. Envelope `SURFACE_LEAKS` includes `"bit32"` so a random base85 blob is re-keyed.

## Outer AT

`buryAtIdents` (string-aware): dotted fields, colon methods with explicit self, globals via `_G["\\ddd…"]`. Invoke `setmetatable` is the same. Anti-devirt already emitted decimal-escaped `debug`/`sethook`/`gethook`.

## Verify

- `node scripts/bitops-selftest.mjs` — all 3 styles ± MBA vs JS uint32; preamble has no `bit32`
- `npm run semantic-layers` — outer dump does not spell `debug`/`getmetatable`/`sethook`; Hostile rewrite has no `bit32`
- `npm run smoke-protect` — Hostile `grep bit32` (whole file) is 0; `arithBit=1`
