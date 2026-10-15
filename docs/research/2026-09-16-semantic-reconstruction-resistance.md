# Hostile semantic reconstruction resistance (Phase 51)

Date: 2026-09-16  
Status: SHIPPED on Hostile VIP SoA  
Constraint: no AES/ChaCha, no stack VM, custom Eternal ARX only.

## Problem

VIP SoA after Lattice / Weave / Tide / Feistel still has an extract-then-decrypt
gap: those layers use **build-time keys**. A memory dump after init, or a
lifter that recovers the key schedule, yields a plaintext `(O,A,B,C)` that
still looks like a conventional bytecode stream. Handler tables remain
1-1 opcode→ADD. JMP `B` is an absolute physical target after Move A.

The six layers below do not add “more encryption for its own sake”. They
break **static semantic reconstruction**: CFG recovery, opcode maps, and
local MBA simplification.

## 1. Execution-chained stream (control-flow key)

Each physical row is ARX-encrypted under

```
k = mix(master, vip, prevDecoded.O/A/B/C)
```

Jump targets and the VIP entry use a **salt prev** (the CFK analogue) so
the chain does not break at branches. After a handler runs, ciphertext is
restored at the **saved** vip (`_ov`) so a JMP that rewrites `vip` cannot
leave plaintext in the SoA.

Honest limit: a true “register-result chain” is not compile-time sound for
unknown values (CALL, GETTABLE). Decoded-field chaining is the implementable
version; an attacker who single-steps and records every decoded row can still
walk the chain, but a one-shot dump cannot.

Layering: applied **after** VIP perm, **before** field-protect / stream /
weave / remap / Feistel. Bulk peel therefore leaves chain ciphertext in
memory. Nested protos share mix keys and carry their own jump-target set
as `proto[13]`.

## 2. Product automaton explosion

Three independent 8-state tables. Dispatch xor is

```
slot = T1[vip&7] + (T2[A&7]<<3) + (T3[B&7]<<6)   // 512 slots
wire' = wire xor xorTab[slot]
```

An LLM that explains “the 8-state table” misses the Cartesian product.
Compile and runtime use the same `(vip, A, B)` of the **decoded** row, so
no CFG simulation is required to stay in sync.

## 3. Data-driven control flow

JMP / FORPREP / FORLOOP semantic `B` is stored as

```
B' = B xor fold(kFingerprint, vip, A)
```

A static CFG walk that treats `B` as an offset is wrong. The handler
unmasks `b` after argPerm load using the same fold. Applied on plaintext
`B` before the execution-chain so the chain covers the masked operand.

## 4. Semantic drift

The same ADD wire runs one of four equivalent MBA **shapes** selected by

```
mode = (vip + A + runningNumericFold + salt) & 3
```

Mode is sparse (per instruction, from live state) — not a shuffled 1-1
opcode map. Floats fall back to `+` because Luau numbers are not a ring.

## 5. Context-window saturation

Split-handler fragments already exist (Weave reconstitutes them). This
phase inserts a computed-distance decoy cluster **before and after** the
real fragment block (span = 3..11, function of seed) and rekeys
`splitTable[id]` so a paste of “the handler table” is not a contiguous
semantic unit.

## 6. Provably-harder MBA

Linear 2-var MBA is SMT-easy. Hostile ADD/SUB variants use 8-temporary
polynomial covers over Z/2^32Z. Family 1 **never squares user values**
(2^53). Dummy constants are seed-derived and cancelled. Each build picks
a family + k-vector.

## Anti-tamper port (5.x → V2 inner-AT)

V2 inner-AT was debug-probe only. Phase 51 folds:

- **geom-at** 8-law subset (SL(2), leapfrog, rot90, helix, Newton-ish, twist,
  coupled, lattice) over Z/65536Z
- **extra-at** loom / nexus / rivet identities over Z/2^32Z

Residues XOR into the inner-AT accumulator **before** Weave/Tide/mac salt
use. Skip/patch garbles keys. Still **zero outer AT islands**.

## What this does not claim

- Not “mathematically impossible” deobfuscation.
- Not a substitute for the existing Lattice/Weave/Tide/Feistel/sponge onion.
- A dedicated instrumented stepper can still record decoded rows. The cost
  model is “one-shot dump / slice / AI window” not “unbounded interactive
  execution”.
