# V2 Phase 14 — Hostile hardening (custom Weave + anti-deobf)

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile.

## Goal

Add a **new custom cipher layer** (Eternal Weave) and **anti-deobfuscation depth** so static deobf is near-impractical. Owner pivot: **do not** prioritize output size reduction — size-budget CI may stay, but do not cut protection to save bytes.

## Layer stack (Hostile VIP)

Highest-leverage Weave placement: **SoA columns after `encodeSoaStreams`** (bytecode path), then runtime O-remap.

```
Build (encode)                          Runtime (decode)
──────────────                          ────────────────
RegCompile → flat IR
  │
  ├─ CF key += JMP/FOR* B               (handlers subtract _CFK after open)
  ├─ opcode shuffle + argPerm
  ├─ flat → SoA
  ├─ VIP field protect                  ← VIP field decrypt
  ├─ encodeSoaStreams                   ← SoA stream decrypt
  ├─ encodeWeaveSoa  ★ NEW              ← Eternal Weave decrypt ★ NEW
  ├─ O-remap(fp(K)) ★ NEW               ← unmap O via fp(K) after Lattice ★
  ├─ Lattice-4 on K strings             ← Lattice bulk decrypt (first)
  │
  └─ split handler frags weave-enc ★    ← load-reconstitute + checksum ★
     │
     └─ wrap: decoy blobs ★ → Eternal ARX envelope → Luraph surface → one-line
```

**Runtime order (inner VIP after envelope open):**

1. Lattice-4 decrypt + materialize K  
2. `fp = kFingerprint(K)` → rebuild inverse remap → unmap `O[]` (+ nested protos)  
3. Eternal Weave decrypt SoA (+ nested)  
4. SoA stream decrypt (+ nested)  
5. VIP field decrypt (+ nested)  
6. Reconstitute split handler fragments (weave byte decrypt + `load`/`loadstring`, checksum gate)  
7. Assign `_CFK` (CF state key)  
8. Opaque AT gates → `run(...)`

## New cipher: Eternal Weave (`src/vm/eternal-weave.ts`)

- Pure ARX / modular-arithmetic; **no S-box**, no AES/ChaCha  
- Dual-word RXA expand (Fibonacci-coupled rotate-xor-add) — distinct from Lattice Speck-like pairs and from envelope `arxStreamByte`  
- Invertible cross-column mix on O/A/B/C after SoA stream  
- Build-unique keys from polymorphic seed (`createWeaveKey`)

## Anti-deobf layers (shipped)

| # | Feature | Effect |
|---|---------|--------|
| 1 | **Runtime-bound opcode remap** | Secondary shuffle of wire bytes from `fp(K)`; static `O[]` ≠ dispatch keys until Lattice K executes |
| 2 | **Split VIP handler bodies** | ~half (odd wire) of eligible handlers live as weave-encrypted `return function(...)...` fragments; reconstituted after Weave key material is in scope |
| 3 | **CF state key on JMP** | Build-secret additive on JMP/FORPREP/FORLOOP `B`; handlers subtract `_CFK` only after envelope/Lattice path assigns it |
| 4 | **Decoy ciphertext blobs** | 1–2 Eternal ARX decoys must Adler-checksum-verify before the real blob opens (poison wrong path) |

## Verify

```bash
npm run build && npm run smoke-protect && npm run golden-protect
```

Hostile sample regenerated: `/workspace/ep-hi-guys-hostile.lua` (one-line; no plaintext `hi guys` / `EP_V2` / `i see you`).

## Files touched

- **New:** `src/vm/eternal-weave.ts`, `V2_PHASE14_NOTES.md`
- **Updated:** `src/vm/reg-vm-v2.ts`, `src/vm/vip-soa-runtime.ts`, `src/vm/eternal-envelope.ts`, `CHANGELOG_V2.md`, `OWNER_BACKLOG.md`

## Success criteria

- [x] New custom Weave layer on Hostile VIP SoA  
- [x] ≥2 anti-deobf features (shipped 4)  
- [x] smoke-protect + golden-protect PASS  
- [x] Hostile one-line; no plaintext secrets / hi guys / EP_V2 / i see you  
- [x] Size shrink deprioritized in backlog  
