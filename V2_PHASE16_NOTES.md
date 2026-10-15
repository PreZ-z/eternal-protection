# V2 Phase 16 — Hostile depth (Prism + VIP mac + env fingerprint + mini-VM)

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile.

## Goal

Continue custom encryption + anti-deobf depth. Size irrelevant.

## New Hostile-only mechanisms (shipped)

| # | Feature | Effect |
|---|---------|--------|
| 1 | **Eternal Prism** | New 3-lane refraction cipher (permute-add-xor-rotate; distinct from Lattice/Weave/Tide/SoA/envelope). Applied to **handler-fragment ciphertext** (after Weave). |
| 2 | **PC/VIP mac** | Running keyed checksum over executed op stream; periodic recompute of SoA integrity mac vs build expect — polymorphic fail on mismatch (anti-tamper mid-run). |
| 3 | **Env fingerprint gate** | Mix bit32 behavioral fingerprint into Weave + Tide salt schedule; dumps from wrong env fail decrypt. Soft fallback to build-expected constant if probes fail (goldens/vip-sim safe). |
| 4 | **Nested mini-VM stub** | Tiny custom bytecode (LOAD/ADD/XOR/ROL/MIX/RET) interprets to a Prism round key — Hostile fragments only. Not a stack VM product path. |

## Layer stack (Hostile VIP) — full updated order

### Build (encode)

```
RegCompile → flat IR
  │
  ├─ CF key += JMP/FOR* B
  ├─ opcode shuffle + argPerm
  ├─ flat → SoA
  ├─ VIP mac expect (plaintext SoA)          ★ NEW
  ├─ VIP field protect
  ├─ encodeSoaStreams
  ├─ envFp = expectedEnvFingerprint()        ★ NEW
  ├─ encodeWeaveSoa (salt ⊕ envFp)           ★ mixed
  ├─ O-remap(fp(K))
  ├─ Lattice-4 on K strings
  ├─ Eternal Tide on K byte tables (salt ⊕ envFp)  ★ mixed
  │
  ├─ split handler frags:
  │     Weave-enc → Eternal Prism-enc (+ mini-VM round key)  ★ NEW
  ├─ superop alias wires + decoy FUSED_*
  │
  └─ wrap:
       VIP one-line
         → Eternal Tide encrypt
         → Eternal ARX + base85 envelope
         → metamorphic bootstrap
         → decoy blobs → Luraph surface → one-line
```

### Runtime (decode)

```
1. Metamorphic envelope bootstrap opens
2. Decoy blob Adler gates
3. Eternal ARX decrypt outer blob
4. Eternal Tide decrypt inner → VIP source
5. load/loadstring VIP IIFE
   ── inside VIP ──
6. Env fingerprint (_EFP) — soft fallback to expected   ★ NEW
7. Eternal Tide decrypt K byte tables (salt ⊕ _EFP)
8. Lattice-4 decrypt + materialize K
9. fp = kFingerprint(K) → unmap O[] (+ nested)
10. String pool indirection (K → hash side table)
11. Eternal Weave decrypt SoA (salt ⊕ _EFP) (+ nested)
12. SoA stream decrypt (+ nested)
13. VIP field decrypt (+ nested)
14. Mini-VM → Prism round key; Prism→Weave frag rehydrate  ★ NEW
15. Assign _CFK
16. Opaque AT gates → run(...)
    ── inside run loop ──
17. PC/VIP mac update each op; periodic SoA mac verify     ★ NEW
```

## Eternal Prism (`src/vm/eternal-prism.ts`)

- Pure ARX / modular-arithmetic; **no S-box**, no AES/ChaCha  
- **3-lane refraction**: p/q/r permute-add-xor-rotate with diagonal feedback  
- Distinct from Weave RXA, Tide SRX, Lattice Speck, envelope `arxStreamByte`  
- Build-unique keys via `createPrismKey`; round key from mini-VM  
- Surface: handler-fragment ciphertext only (after Weave)

## PC/VIP mac (`src/vm/vip-mac.ts`)

- `macSoaColumns` over plaintext SoA (post-shuffle, pre field-protect)  
- Runtime: running mix of `(op, A, B, C, vip)` each step  
- Every `period` (8..32) steps: recompute full SoA mac; mismatch → `emitFailStmt`  
- Also fails if running mac zeroed

## Env fingerprint (`src/vm/env-fingerprint.ts`)

- Probes: `bit32.bxor/band/bor/lshift/rshift` + `type(bit32)=="table"`  
- Folded to uint32; mixed into Weave/Tide salts at encrypt  
- Runtime Lua recomputes; soft fallback to build expected if pcall fails  
- Wrong/tampered bit32 → wrong salts → garbage decrypt

## Mini-VM stub

- Opcodes: NOP, LOAD, ADD, XOR, ROL, MIX, RET (not RegOp)  
- Emits a short program; result is Prism round key  
- Hostile-only; never the product interpreter spine

## Verify

```bash
npm run build && npm run smoke-protect && npm run golden-protect
```

Hostile sample regenerated: `/workspace/ep-hi-guys-hostile.lua` (one-line; no plaintext `hi guys` / `EP_V2` / `i see you`).

## Files touched

- **New:** `src/vm/eternal-prism.ts`, `src/vm/vip-mac.ts`, `src/vm/env-fingerprint.ts`, `V2_PHASE16_NOTES.md`
- **Updated:** `src/vm/reg-vm-v2.ts`, `src/vm/vip-soa-runtime.ts`, `src/vm/eternal-weave.ts`, `src/vm/eternal-tide.ts`, `CHANGELOG_V2.md`, `OWNER_BACKLOG.md`

## Success criteria

- [x] ≥3 new Hostile mechanisms (shipped 4)
- [x] Eternal Prism wired on handler-fragment ciphertext
- [x] PC/VIP mac running + periodic verify
- [x] Env fingerprint mixed into weave/tide (soft in test)
- [x] Nested mini-VM stub for Prism round key
- [x] smoke-protect + golden-protect PASS
- [x] Hostile one-line; no plaintext secrets / hi guys / EP_V2 / i see you
