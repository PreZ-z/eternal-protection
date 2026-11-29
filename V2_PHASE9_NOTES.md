# V2 Phase 9 — Standard Lattice-2 + denser Hostile bootstrap

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal ARX outer. No AES/ChaCha. No fixed fail strings.

## Goal

Ship **true Lattice-2** for Standard string K (ARCHITECTURE_V2 table 4b) — not the Phase 2 ARX alias — wired through `ProtectionProfile.stringCipher` → `generateRegVMV2` → `stringCrypto` (no EP_* customer API). Keep Hostile one-line envelope + polymorphic fail.

## A) Lattice-2 (Standard)

| Item | Detail |
|------|--------|
| Layers | **A→B only**: Eternal ARX residual + odd-multiply affine (not pairARX/wave) |
| API | `createLattice2Key` / `lattice2Encrypt` / `lattice2Decrypt` / `emitLattice2DecoderLua` in `eternal-cipher.ts` |
| Tier map | Lite=`xor`, Standard=`lattice2`, Hostile=`lattice4` (unchanged profile defaults) |
| Wiring | `generateRegVM({ stringCrypto: "lattice2" })` sets `ctx.lattice2Key`; encode + bulk decoder match |
| Not | Full Lattice-4; not EP_LATTICE2-driven customer switch |

Hostile VIP string K remains **Lattice-4** (`multiEncrypt`) as in Phase 4/8.

## B) Hostile densify (cheap)

- Envelope bootstrap locals (`_ARX`, `_D85`, `_ks`, …) replaced with per-build `mangleBootId` short identifiers
- Framing / base85 / Eternal ARX math unchanged; smoke still keys off `52200625` + `bit32`

## C) Kept invariants

- Hostile one-line + Eternal ARX outer (`outerBlob` default true)
- Polymorphic fail (`fail-emit`) — no fixed `"i see you"`
- No stock AES/ChaCha; no stack VM product path

## D) Verify

```bash
npm run build && npm run smoke-protect && npm run golden-protect
```

- Standard: plaintext string marker absent; encrypted byte-table K
- Hostile sample `/workspace/ep-hi-guys-hostile.lua`: newlines ≤ 1, no `EP_V2`, no `hi guys`

## Files touched

- **New:** `V2_PHASE9_NOTES.md`
- **Updated:** `eternal-cipher.ts`, `reg-vm-gen.ts`, `reg-vm-v2.ts`, `eternal-envelope.ts`, smoke/golden, README, CHANGELOG_V2, OWNER_BACKLOG

## Success criteria

- [x] Standard Lattice-2 (ARX+affine) for string K — architecture table parity
- [x] Wired via profile `stringCipher` / `stringCrypto` (no EP_* customer API)
- [x] Hostile one-line envelope + poly fail + no stock crypto + no stack VM
- [x] Bootstrap ids denser (mangled)
- [x] smoke + golden PASS; sample regenerated one-line
