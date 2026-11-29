# Phase 67 — OPAL / ONYX, VCP, Intense VM, EXTRACT, anti-devirt

Standing bans unchanged: no AES/ChaCha, no stack VM, no Kick/freeze, extra-at/poly-at/dump mill off, no Vein→Crest XOR onions.

## What the user asked for (Luraph-class)

| Ask | What shipped |
|---|---|
| Intense VM Structure | `intense-vm.ts` — AT stages → scrambled method table + decoys + bit32-free CFF |
| Quality VM encryption | ONYX additive opcode mask (not XOR) bound to iat; Aegis still the mill |
| Virtualized Constant Protection | `vcp-const-vm.ts` — nested 5-op VM around openK |
| Anti-devirtualizer | `anti-devirt.ts` — sethook/gethook/getinfo Lua-hook census poisons iat |
| Control-flow / bytecode protection | VIP perm + handler CFF + data-cf + ONYX + Intense CFF |
| TRANSFORM on code outside the VM | `transform-extract.ts` on Invoke/AT (all tiers) |
| Custom bytecode in own VM | already the spine (RegOp); OPAL vs ONYX is the wire |
| v15 OPAL / ONYX | `vm-family.ts` — lite/standard OPAL, hostile ONYX |

## Encode / decode (Hostile ONYX)

```
shuffle → VIP perm → data-cf → result-chain → live-at → product xor
  → ONYX add (vip×mul+salt+iat) → execution-chain
  → field protect → stream → weave → remap → Feistel
```

Runtime VIP loop:

```
chain decrypt row → ONYX peel (modular sub) → product/live-at/result unxor → CFF handler
```

ONYX **must** sit before the execution-chain. Add and XOR do not commute; a post-chain mask makes chain decrypt garbage.

## Dual clear-IR VMs: still deferred

Luraph v15 dual-VM (two deserialized interpreters) loses to intercept of the IR after deserialize (birk). ONYX is the **same** RegOp with a different keyed wire, not a second clear interpreter.

## Not done

- Bytecode-shuffle CFF on VIP (`flattenControlFlow` stays EP_CFF-gated).
- Per-function OPAL|ONYX mix (Hostile is all-ONYX; Lite/Standard all-OPAL).
