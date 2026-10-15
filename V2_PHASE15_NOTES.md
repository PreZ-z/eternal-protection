# V2 Phase 15 — Hostile depth (Tide + metamorphic + superop noise + string pool)

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile.

## Goal

Add **more custom encryption layers and anti-deobf features** toward near-impossible static deobfuscation. Size is not a concern.

## New Hostile-only mechanisms (shipped)

| # | Feature | Effect |
|---|---------|--------|
| 1 | **Eternal Tide** | New SRX + triangular-phase ARX family (distinct from Lattice / Weave / SoA-stream / envelope ARX). Applied to **K byte tables** (after Lattice encrypt) **and** **envelope inner plaintext** (before Eternal ARX). |
| 2 | **Metamorphic bootstrap** | Per-build structural variants of `eternal-envelope` decrypt stub (linear / state-machine / nested-dos / reverse-helper+nested-load) so two builds do not share the same skeleton. |
| 3 | **Instruction fusion noise / superop randomization** | Build-unique fake superop **wire aliases** (extra wires → real handlers) + randomized **decoy FUSED_*** handlers that alias live semantics — static handler set differs per build. (Bytecode fusion still deferred on VIP — packed VIP fused encoding ≠ flat NOP-skip fusion.) |
| 4 | **String pool indirection** | After Lattice materializes K strings (+ fp/unmap), strings move into a side table keyed by runtime hash; K becomes a metatable proxy — no linear plaintext K array visible post-bootstrap. |

## Layer stack (Hostile VIP) — full updated order

### Build (encode)

```
RegCompile → flat IR
  │
  ├─ CF key += JMP/FOR* B
  ├─ opcode shuffle + argPerm
  ├─ flat → SoA
  ├─ VIP field protect
  ├─ encodeSoaStreams
  ├─ encodeWeaveSoa
  ├─ O-remap(fp(K))
  ├─ Lattice-4 on K strings
  ├─ Eternal Tide on K byte tables          ★ NEW
  │
  ├─ split handler frags (weave-enc)
  ├─ superop alias wires + decoy FUSED_*    ★ NEW
  │
  └─ wrap:
       VIP one-line
         → Eternal Tide encrypt             ★ NEW
         → Eternal ARX + base85 envelope
         → metamorphic bootstrap            ★ NEW
         → decoy blobs → Luraph surface → one-line
```

### Runtime (decode)

```
1. Metamorphic envelope bootstrap opens
2. Decoy blob Adler gates
3. Eternal ARX decrypt outer blob
4. Eternal Tide decrypt inner → VIP source   ★ NEW
5. load/loadstring VIP IIFE
   ── inside VIP ──
6. Eternal Tide decrypt K byte tables       ★ NEW
7. Lattice-4 decrypt + materialize K
8. fp = kFingerprint(K) → unmap O[] (+ nested)
9. String pool indirection (K → hash side table) ★ NEW
10. Eternal Weave decrypt SoA (+ nested)
11. SoA stream decrypt (+ nested)
12. VIP field decrypt (+ nested)
13. Reconstitute split handler fragments
14. Assign _CFK
15. Opaque AT gates → run(...)
```

## Eternal Tide (`src/vm/eternal-tide.ts`)

- Pure ARX / modular-arithmetic; **no S-box**, no AES/ChaCha  
- **SRX cascade** (subtract-rotate-xor) + triangular tidal phase — distinct from Weave RXA, Lattice Speck pairs, envelope `arxStreamByte`  
- Build-unique keys via `createTideKey`  
- Envelope path uses `encryptAndEncodeFromBytes` so Tide ciphertext bytes are not UTF-8-mangled

## Metamorphic bootstrap shapes (`eternal-envelope.ts`)

| Shape | Skeleton |
|-------|----------|
| 0 | Linear (decoys → blob → checks → helpers → decrypt → Tide → load) |
| 1 | State machine (`_st` stages for blob / checks / decrypt / Tide / load) |
| 2 | Nested `do` blocks; helpers after blob; interleaved checks |
| 3 | Reverse helper order + nested boot function returning loader |

## Superop noise (`vip-soa-runtime.ts`)

- 6–15 unused wire bytes alias live handlers (thin wrappers)  
- 3–7 unused `FUSED_*` semantics emit decoy handlers that run an aliased live body  
- Dispatch tables / trees include the expanded wire set → per-build ISA surface drift

## String pool (`emitStringPoolIndirectionLua`)

- Hash: salt ⊕ i·golden + byte rotate/xor (mirrors `stringPoolHash`)  
- `setmetatable` proxy with `__index` / `__newindex` / `__len` so handlers/RK keep using `K[i]`  
- Applied to main K and nested proto K after fingerprint (fp needs plaintext strings)

## Verify

```bash
npm run build && npm run smoke-protect && npm run golden-protect
```

Hostile sample regenerated: `/workspace/ep-hi-guys-hostile.lua` (one-line; no plaintext `hi guys` / `EP_V2` / `i see you`).

## Files touched

- **New:** `src/vm/eternal-tide.ts`, `V2_PHASE15_NOTES.md`
- **Updated:** `src/vm/eternal-envelope.ts`, `src/vm/reg-vm-v2.ts`, `src/vm/vip-soa-runtime.ts`, `CHANGELOG_V2.md`, `OWNER_BACKLOG.md`

## Success criteria

- [x] ≥3 new Hostile mechanisms (shipped 4)
- [x] Eternal Tide wired (K tables + envelope inner) with documented order
- [x] Metamorphic envelope bootstrap (4 shapes)
- [x] Superop / fusion-noise aliases on Hostile VIP
- [x] String pool indirection on K
- [x] smoke-protect + golden-protect PASS
- [x] Hostile one-line; no plaintext secrets / hi guys / EP_V2 / i see you
