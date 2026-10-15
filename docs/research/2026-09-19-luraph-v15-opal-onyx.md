# Research note — Luraph v15 OPAL/ONYX, Intense VM, VCP, TRANSFORM

**Date:** 2026-09-19 (Europe/Istanbul)  
**Against:** Owner ask: Intense VM Structure, quality VM encryption, Virtualized Constant Protection, anti-devirtualizer, Control-flow/Bytecode Protection, TRANSFORM(CONTROL_FLOW, EXTRACT) on code left outside the VM, custom bytecode in own VM, v15 OPAL + security-priority ONYX.  
**Priors:** `2026-09-19-luraph-layers-and-typed-k.md`, public Luraph notes (lura.ph, ferib.dev, birk.blog, coazy/luraph-v14.7-unwrap, terrorlua v15).

## Public Luraph v15 (what they actually are)

| Layer | Public evidence | Liftability |
|---|---|---|
| OPAL VM | v15 dual ISA; OPAL = performance + security | Unique opcode map per VM-type **and** per-build. Census of one dump does not apply to the other. |
| ONYX VM | v15 security-over-perf ISA | Same: different handler shapes / encoding. Still a Lua interpreter after deserialize. |
| Intense VM Structure | Extra obfuscation of the VM itself (factorized methods + CFF) | Dump is a method table + state machine, not a linear handler list. |
| Virtualized Constant Protection | Constants decoded through a nested VM, not a straight-line recipe | Lifter must emulate the const ISA. |
| TRANSFORM(CONTROL_FLOW, EXTRACT) | Applied to **non-virtualized** code (`LPH_NO_VIRTUALIZE` regions, loader, AT) | EXTRACT lifts stmts to functions; CONTROL_FLOW flattens the call sequence. |
| LPH_ATTRIBUTES VM(OPAL\|ONYX\|NONE) | Per-function VM family | NONE leaves Lua that TRANSFORM still hits. |
| Anti-devirt | Public unwraps (birk, luauvmp, coazy) census dispatch with `debug.sethook`/`gethook` then lift 1:1 handlers | Hook the interpreter, record (pc → handler), emit equivalent Lua. |
| Dual blob | Interpreter Lua + bytecode blob | Intercept after deserialize beats dual-VM unless IR stays keyed. |

Luraph’s “many layers” are **structure**. Dual clear-IR VMs do not survive intercept (birk). We do not ship a second plaintext interpreter.

## Decision

| Item | Decision |
|---|---|
| OPAL = Lite/Standard RegVM; ONYX = Hostile VIP SoA + additive opcode mask | **ADOPT** |
| ONYX algebra = modular add keyed by vip×oddMul+salt+iat, not XOR | **ADOPT** |
| VCP nested 5-op VM around encrypt-until-use openK | **ADOPT** |
| Intense VM: AT stages → method table + bit32-free CFF | **ADOPT** |
| TRANSFORM(CONTROL_FLOW, EXTRACT) on Invoke/AT (all tiers) | **ADOPT** |
| Anti-devirt sethook/gethook/getinfo AT into iat | **ADOPT** |
| Dual clear-IR VMs | **REJECT** (intercept wins unless IR stays keyed — ONYX is keyed encoding of the same RegOp) |
| More XOR onions | **REJECT** (Move C) |
| Kick / while-true freeze | **REJECT** |

## Why this is not “bit32 reverse”

- ONYX peel is `(op - (vip*mul+salt+iat%256) + 256) % 256`. XOR of O is the wrong inverse.
- VCP is a remapped ISA; inlining “the decoder” still requires emulation.
- Intense + EXTRACT remove sequential-probe signatures.
- sethook census poisons iat, which is the ONYX bind, Weave salt, Tide bind, and mac.
