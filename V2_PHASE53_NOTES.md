# Phase 53 — Lattice AT + live decode pulse

High-level polymorphic anti-tamper on the V2 Hostile path. Studio Protect remains POST `/api/protect` → `engine/dist/core/protect.js`.

## Lattice poly-AT

- 14 identity families (reverse, select, rawequal, abs, pack, type, newproxy, hash2, tonumber, select2, min, pcall, byte, idx).
- 9 of 14 fire per build, shuffled.
- 3 algebraic emit forms each, 6 wrap styles (plain / IIFE / do-end / local-fn / repeat / for-1).
- Mix is `rotl(acc+site+k,r) xor site` — skip-one cannot be patched by XORing a captured term.
- Residue is lattice-folded onto inner ⊕ geom ⊕ extra, then 0-forced to 1.

## Extra-at

- Spire (xor-shift) and vault (add-rotate-xor) join loom/nexus/rivet/kite/lintel.

## Live decode AT

- After VIP perm, plaintext `O[i]` is xored with `mask(vip=i+1, iatExpected, identVal)`.
- VIP loop peels after product unxor, re-evaluating the identity every row.
- Nested protos share the profile (same iat acc, own vip).
- Injecting the compile-time accumulator is not enough: NOP the in-loop mix and dispatch is wrong.

## Studio

- `GET /api/engine` identity probe (engine=v2, version=0.3.0).
- Header and stack copy name V2. Full engine zip is the V2 tree.
