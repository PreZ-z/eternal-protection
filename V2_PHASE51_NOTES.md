# Phase 51 — Hostile semantic reconstruction resistance

Wired into `generateHostileVipSoa` / `emitVipSoaRuntime` / nested protos.

| Layer | Compile | Runtime |
|---|---|---|
| data-driven CF | xor semantic B of JMP/FOR* | handler unmask of `b` |
| product automaton | xor O from (vip,A,B) 3×8 FSM | `_paXor` before dispatch |
| execution-chain | ARX per row from prev decoded fields; JT salts | decrypt in place, restore at `_ov`, prev update |
| semantic drift | — | `_drM` selects 4 MBA ADD shapes |
| distance-split | decoy fragments around reals, rekey ids | load() still sequential |
| hard MBA | unique-vm ADD/SUB variants | 8-var cancelled polynomial |
| geom + extra AT | residue xor into IAT expected | sites before Tide/Weave salts |

Layer order on SoA (after perm, before field-protect):

```
data-cf → product xor → execution-chain → field → stream → weave → remap → Feistel
```

Runtime reverse bulk peel, then per-row chain + product in the VIP loop.

Self-test: `node dist/vm/semantic-layers-selftest.js`
