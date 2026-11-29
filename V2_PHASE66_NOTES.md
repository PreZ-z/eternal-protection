# Phase 66 — Typed K, mill UX, VIP CFF

Standing bans unchanged: no AES/ChaCha, no stack VM, no Kick/freeze, extra-at/poly-at/dump mill off, no Vein→Crest XOR onions.

## User-visible bugs

1. **Metrics 0.** `protect()` returned a string. Studio hardcoded `protos/insns/blocks = 0`. Now `protectDetailed` + `chunkStats` walk the compiled RegOp chunk (recursive protos, insn count, branch-ops+1 blocks, maxRegs). API `/api/protect` forwards `stats`. MetricsBar shows real numbers. CLI `protect()` still returns string.

2. **Lattice-2 mill “unused”.** Lattice-2 is Lite-only ARX depth by design. Mill (Braid-3 + Rift + Spin + Helix + Nexus, unique per-slot salt) was already inside `sealStringBytes` for every tier. The stack card listed mill only on the Lattice-2 row, so Hostile greys it. Split: mill card armed all tiers; Lattice-2 Lite-only; Lattice-4 Standard/Hostile. Preset blurbs no longer claim Aegis = Lattice-2.

## Real layers (Luraph-better, not XOR onions)

| Layer | What it does | Why a bit32 reverse fails |
|---|---|---|
| Typed K | tag 1–5 then mill+Lattice+Aegis | Dump of K is `{n,n,n}` ciphertext, not `42`/`true`/`"hi"` |
| Fragment pack | nested tables after Tide | Lifter looking for flat byte arrays misses the pool |
| K-perm | shuffle pool, rewrite LOADK/RK | Decrypting slot i is the wrong constant for insn i |
| VIP handler CFF | bit32-free state machine around each handler | `return vip+1` still exits; dump is not a linear handler list |
| Mill card | always-on UX | Not a new mill — the existing mill was already running |

Wire order (K):

```
typed tag → mill → nexus → helix → lattice → Aegis → (Hostile) Tide → fragment pack
```

Runtime Hostile:

```
flatten fragments → Tide peel → VIP loop openK: copy → Aegis peel → Lattice peel → typed materialize
```

Lite/Standard: bulk peel still, but nFin is typed materialize (not `table.concat` everything into a string).

## Not done

- Dual clear-IR VMs (deferred).
- Bytecode-shuffle CFF on VIP (`flattenControlFlow` stays EP_CFF-gated, risky).
- LOADBOOL immediates (B/C flags, not K) — bools *in K* are sealed.
