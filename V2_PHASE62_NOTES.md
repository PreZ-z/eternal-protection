# Phase 62 — Polymorphic surfaces, buried AT, CFF state machine

Standing bans unchanged: no AES/ChaCha, no stack VM, no Kick/freeze, extra-at/poly-at/dump mill off, anti-hook does not poison on mere `hookfunction`.

## CFF
`src/vm/cff-state-machine.ts` flattens an ordered block list into a per-build dispatcher:
- live states run in order; dead states are emitted but unreachable
- `while st~=END` (not `while true`)
- style 0 if-elseif (bit32-free, outer-safe); style 1 function table
- shuffled branch emit order so a dump is not sequential AT

Handler elite CFF uses this. Outer AT uses this. Wrap style 6 is a 1-block mini CFF.

## AT burial
- Outer envlog (10) and rbx (16) follow `plan.order` and sit inside CFF
- Acc increments are `(2-1)` / `(0+1)` … not naked `+1`
- Invoke acc names are per-build (no `_el` / `_rb`)
- 11 wrap styles on inner sites
- Geom 8-law locals are mix-named

## Other +5
- Product automaton: idxXor, dummy table, named tables
- Data-cf: extraXor + emitMixLit
- Unique-VM: more MBA add/sub forms; variantIndex from profile salt
- Invoke: 4 wrap shapes, 5 lock lits, decoy method key
- AT wrap: 6 extra styles including CFF
