# Eternal Protection — Research Log

Dated notes that feed **Architecture V2** (`ARCHITECTURE_V2.md`).  
Each entry should end with **adopt / defer / reject** impact on the product spine (RegOp + ESB + VIP SoA).

Public sources only. Do not check in private commercial obfuscator source.

## Index

| Date | Doc | Topic | V2 impact (summary) |
|------|-----|-------|---------------------|
| 2026-09-19 | [2026-09-19-arith-bit-core.md](./2026-09-19-arith-bit-core.md) | bit32 façade was a rename; arithmetic % // * + kernel + buried outer AT idents | **Adopt** 32-loop / nibble LUT / byte-split kernel, zero bit32 in Hostile output; **reject** bit32 fallback |
| 2026-09-19 | [2026-09-19-luraph-v15-opal-onyx.md](./2026-09-19-luraph-v15-opal-onyx.md) | Luraph v15 OPAL/ONYX, Intense VM, VCP, TRANSFORM, anti-devirt vs Eternal | **Adopt** ONYX additive mask + VCP nested const VM + Intense method-table CFF + EXTRACT on Invoke + sethook AT; **reject** dual clear-IR VMs |
| 2026-09-19 | [2026-09-19-luraph-layers-and-typed-k.md](./2026-09-19-luraph-layers-and-typed-k.md) | Luraph v14.7/v15 public layers vs Eternal; numbers/bools plaintext; mill UX; handler CFF | **Adopt** typed K + frag pack + K-perm + VIP handler CFF + studio stats; **reject** bytecode-shuffle CFF on VIP and more XOR onions |
| 2026-09-19 | [2026-09-19-bit32-reverse-and-structural-layers.md](./2026-09-19-bit32-reverse-and-structural-layers.md) | Friend dump: bit32 reverse peels XOR onions; Luraph-class layers are structural (lazy K, nested VM, different algebra) | **Adopt** Aegis SPN + encrypt-until-use + Stage-0 VM + string-hook AT; **reject** more XOR mills |
| 2026-09-16 | [2026-09-16-ai-deobfuscators-hostile-luau.md](./2026-09-16-ai-deobfuscators-hostile-luau.md) | AI deobfuscators (Claude/ChatGPT/Astra-class) vs Hostile Luau one-liners; recovery evidence + 3 structural counters + have/gap | **Adopt** keep density/keyed-IR/VIP-perm/traps; **narrow adopt** blind-agent cover + handler-anchor strip; **reject** vanity mixers; **defer** sandbox anti-dump + LLM eval harness |
| 2026-09-16 | [2026-09-16-crypto-design-target-feistel-sponge-ksa.md](./2026-09-16-crypto-design-target-feistel-sponge-ksa.md) | Post-P0 design target: unbalanced Feistel (ARX+T-fn), sponge keyed tag, ARX/T-fn KSA; keep Moves A/C | **Adopt** Feistel + sponge tag + KSA (interfaces only); **keep** VIP perm + Coil-only; **defer** CA / Mutated-RC4 primary / vanity mixers / new phases until P0 |
| 2026-09-16 | [2026-09-16-real-crypto-and-mixer-redundancy.md](./2026-09-16-real-crypto-and-mixer-redundancy.md) | Real crypto worth adopting vs stacked Eternal-* mixer redundancy; AEAD-style bind; cut Vein→Crest onion | **Adopt** VIP perm + AEAD-style mac AAD + keep Lattice/Weave/Tide/Prism/Shard/Coil; **reject** further MAC-seal onions / IB2 XOR upgrade; **defer** dual-VM / GF AEAD |
| 2026-09-09 | [2026-09-09-pushan-vpc-anti-devirt.md](./2026-09-09-pushan-vpc-anti-devirt.md) | Pushan VPC-CFG & anti-devirt deltas; polymorphic IR caveat; S&P 2025 diversification | **Adopt** non-linear VIP→SoA map; keyed poly patches only; **reject** stack / clear dual-VM IR |
| 2026-09-09 | [2026-09-09-custom-vm-isa.md](./2026-09-09-custom-vm-isa.md) | Professional Lua/Luau custom VMs: register vs stack, superops, SoA VIP, encoding, dispatch, cost vs size; recommendations for ESB + VIP SoA + RegOp | **Adopt** real VIP SoA (no flatten), ESB Hostile, RegOp+fusion, binary-tree dispatch, hard constant isolation; **reject** stack VM & cosmetic SoA |
| (prior) | [../ANTI_DEBUG_RESEARCH.md](../ANTI_DEBUG_RESEARCH.md) | Anti-debug / anti-analysis notes | Curated Hostile subset only; cut bloated defaults |

## How to add an entry

1. Create `docs/research/YYYY-MM-DD-slug.md`.
2. Cite URLs; separate evidence from opinion.
3. Explicit **adopt / defer / reject** for V2 modules.
4. Link the row in this table.

## Locked product spine (do not re-open without evidence)

```
RegCompiler → RegOp → Protect (profile) → VIP SoA runtime (+ ESB on Hostile)
```

Stack VM is banned for product. Continuous research may refine ISA/runtime, not resurrect stack shipping paths.
