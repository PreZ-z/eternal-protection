# Research note — Luraph layers vs Eternal, then typed K

**Date:** 2026-09-19 (Europe/Istanbul)  
**Against:** Owner ask: metrics 0 / Lattice-2 mill “unused” / “research Luraph layers then ship many real layers, better”.  
**Priors:** `2026-09-19-bit32-reverse-and-structural-layers.md`, Luraph RE [B5][F3][C14][V15].

## Public Luraph layers (what they actually are)

| Layer | Public evidence | Liftability |
|---|---|---|
| Envelope | v14.7: base85 + raw LZMA1, loader in the clear ([C14]) | Static peel. Not crypto. |
| Dual blob | literal 1 = VM interpreter (plain Lua), literal 2 = bytecode | Interpreter is readable after unzip. |
| Register SoA VM | parallel operand arrays, binary-tree dispatch, unique handler names | Real. We already have VIP SoA. |
| Opcode remap | per-build wire ids | Real. We already shuffle. |
| CF scramble | flattening around the LEB128 reader and dispatch | Real. Our Hostile CFF flag was **off**. |
| String encryption | v14.7 **does not encrypt string constants** at the VM layer — `string.sub` of the payload ([C14] vm-layer.md). v15 XOR-stream of the buffer uses `bit32.bxor` as it is read. | v14.7: dump strings. v15: hook bit32, invert. |
| Numbers | immediates / plaintext after unpack | Dump. |
| LPH_PRECHECK | v15: user fn return values key the bytecode | Real AT-bind. We already bind iat into Aegis seed. |
| Dual ISA (OPAL/ONYX) | v15 per-function VM type | **Adopted Phase 67** as keyed encoding of the same RegOp (not a second clear IR). |

Luraph’s “many layers” are **structure** (envelope → VM → SoA → remap → CFF → AT-bound key). They are not XOR onions. v14.7 is weaker than Hostile Eternal on constants. v15’s lazy XOR buffer is the same algebra the friend already reversed with GAY-LOGGER.

## Gaps we still had (Phase 65)

1. Studio `protos/insns/blocks` hardcoded 0 — not a protection bug, a wiring bug.
2. Lattice-2 mill card grey on Hostile because DEFAULT_BUILD is Eternal → Hostile → Lattice-4. Mill (Braid/Rift/Spin/Helix) **was** inside Lattice-4. UX lied.
3. **Numbers and bools plaintext in K** — largest remaining dump. Luraph has this hole too; we should not.
4. Hostile `cff: false` so VIP handler CFF never ran (`wrapHandlerEliteCFF` also skipped any body with `return`).
5. No constant-pool permutation, no fragment packing of sealed K.

## Decision

| Item | Decision |
|------|----------|
| Typed tagged K (string/i32/bool/decimal/spec) sealed like strings | **ADOPT** |
| Fragment packing of sealed bytes + flatten-first walkers | **ADOPT** |
| Per-proto K permutation + LOADK/RK rewrite | **ADOPT** |
| VIP handler CFF (bit32-free, return-safe) + hostile `cff: true` | **ADOPT** |
| Studio stats from `protectDetailed` + mill card always-armed | **ADOPT** |
| More XOR/MAC onions | **REJECT** (Move C) |
| Dual clear-IR VMs / stock AES | **REJECT** |
| Bytecode-shuffle CFF on VIP SoA (`flattenControlFlow`) | **REJECT** (JMP/stream risk). Handler CFF instead. |

**Executive:** Beat Luraph by sealing what Luraph leaves in the clear (numbers, bools, v14.7 strings) with a different algebra (Aegis, not bit32), and by permuting the pool so a decrypted slot is not instruction-aligned.

## Citations

- [C14] https://github.com/coazy/luraph-v14.7-unwrap — envelope + “v14.7 does not encrypt string constants”
- [V15] luraph v15 notes: XOR-stream `bit32.bxor` of VM buffer, LPH_PRECHECK, OPAL/ONYX
- [B5] birk.blog Lua virtualization
- [F3] ferib.dev Luraph analysis (1:1 Lua ISA, unpack-then-interpret)
