# Phase 70 — S-box MBA + leftover AT identifiers

Standing bans unchanged: no AES/ChaCha, no stack VM, no Kick/freeze, extra-at/poly-at/dump mill off, no Vein→Crest XOR onions.

## Why

GÖREV 2 named `hard-mba.ts` next to Lattice. Lattice got Knot in Phase 69. MBA family 2 was still the textbook linear identity `x+y = (x⊕y)+2(x∧y)` emitted as `bit32.bxor` / `bit32.band`. A solver that pattern-matches 2-var linear MBA inverts it.

Hostile dumps also still spelled `mustC` (the C-closure probe) and `pcall` in the envelope / luraph surface / getfenv binder.

## MBA

| Piece | What |
|---|---|
| LUT | 16 random bytes, affine-encoded `wire[i]=(raw·mul+add+i·roll) mod 256` |
| Runtime | Decode once into `_mbaS` inside `run()` |
| Family 2/4/5 | `p = S[x]; q = S[p+y]` — previous lookup feeds the next index |
| Value | Still x+y (`S[i]-S[i]` cancels). Floats fall back to `a+b`. |

## Identifiers

- `mustC` → `_q{seed}`
- Inner rbx sites: `buryAtIdents`
- Envelope load, luraph `S=`, custom-bitops binder: `_G["\\112\\99…"]`

## Not done

- Burying every remaining `type(` / `error(` / `select(` in the VM body (Lua keywords and stdlib still exist; AT-shaped names were the leak).
- Dual-IR VMs (deferred).
