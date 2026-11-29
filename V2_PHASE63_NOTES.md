# Phase 63 — Full polymorphism +5 / buried AT / CFF SM v2

Standing bans unchanged: no AES/ChaCha, no stack VM, no Kick/freeze, extra-at/poly-at/dump mill off, anti-hook does not poison on mere `hookfunction`.

## CFF +5
`cff-state-machine.ts` style 2 nested or-grouped if, opaque next (`st=st+d` / `st+k-k`), nop islands between live blocks, 8 dummy-body shapes, dead states exit to END (not restart), per-build idents.

## AT burial +5
- Wrap styles 11→16 (nested do, `not not`, bounded while, identity locals, second mini-CFF)
- Outer envlog/rbx: decoy CFF blocks interleaved, nops, style 0|2, identity-if around the machine
- Acc is a function-local (`local acc,rbxAcc` in Invoke) — not a global counter
- Poison `0x0BADF00D` never appears as a literal (split decimal outer, emitMixLit inner)
- Increments use 10 one-forms, not naked `+1`

## Envelope / unique output +5
- Base85 retry until blob has no `_ELC` / `_i32` / `while true` / poison / Kick substrings
- mixIdent bans those tokens
- Invoke 6 surface shapes, 8 lock lits, per-build mix local
- Unique-VM more MBA add/sub/mul + LOADK/MOVE wraps
- Product dummy fn, data-cf extraAdd, hard-MBA families 0..5, opaque-pred 5 loop styles, fail-emit 10 error shapes

## Tests
Golden identifier-aware leak check (ciphertext `_i32` substring is not a helper). Envlog/rbx still expect 10/16 on a clean host.
