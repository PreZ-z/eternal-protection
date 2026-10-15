# V2 Phase 18 — Eternal Coil + stability soak

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile.

## Goal

A) One more custom Hostile crypto layer that hides static CF/MAC constants.  
B) Stability soak across golden sources × seeds.  
C) Docs + sample + zip refresh.

## New Hostile-only mechanism (shipped)

| # | Feature | Effect |
|---|---------|--------|
| 1 | **Eternal Coil** | Helical Feistel ARX (16-bit L/R + spiral pinch F). Distinct from Lattice / Weave / Tide / Prism / Shard. Applied to **mac-tag blob** (`expect` / `seed` / `oddMul` / `salt`) and **CFK** so those constants are not plaintext in the VIP body. |

## Eternal Coil placement

**File:** `src/vm/eternal-coil.ts`

### Build

```
vipMac expect finalized (plaintext SoA)
  → coilHideMacAndCfk(expect, seed, oddMul, salt, cfKey)
  → coiled u32 lanes 1..5 embedded as ciphertext literals
```

### Runtime (VIP body)

```
… → miniVM+Prism frag rehydrate
  → ★ Coil-open CFK (_CFK ← helical decrypt lane 5)
  → AT gates → run(...)
      ★ Coil-open mac-tag prelude (_pmEx/_pmSeed/_pmMul/_pmSalt ← lanes 1..4)
      → VIP mac update / periodic verify (unchanged math)
```

- `local _CFK=0` remains a placeholder only; real value comes from Coil open.  
- `rot` / `period` stay as small build-unique ints (low sensitivity).  
- Coil key material (`c0/c1/c2/oddMul/rA/rB/salt/rounds`) is build-unique; F is unmarked.

## Layer stack (Hostile VIP) — Phase 18 delta

### Runtime decode (delta)

```
… → Prism→Weave frag rehydrate
  → ★ Eternal Coil open CFK
  → AT → run (★ Coil open mac-tag → VIP mac loop)
```

## Stability soak

```
5 golden sources × 3 seeds hostile
  concat_chain, remote_eventish, module_script, metatable_index, nested_factory
  seeds: 0xE7E2A101, 0xC0FFEE01, 0xDEADBEEF
Assert: one-line, no plaintext hi guys / i see you / EP_V2
Result: 15/15 PASS (no flakes)
```

Also: `npm run build` (tsc clean), `smoke-protect` PASS, `golden-protect` PASS.

## Verify

```bash
npm run build && npm run smoke-protect && npm run golden-protect
```

Hostile sample regenerated: `/workspace/ep-hi-guys-hostile.lua` (one-line; no plaintext `hi guys` / `EP_V2` / `i see you`).

## Files touched

- **New:** `src/vm/eternal-coil.ts`, `V2_PHASE18_NOTES.md`
- **Updated:** `src/vm/vip-mac.ts`, `src/vm/vip-soa-runtime.ts`, `src/vm/reg-vm-v2.ts`, `CHANGELOG_V2.md`, `OWNER_BACKLOG.md`

## Success criteria

- [x] Eternal Coil distinct ARX/mix (helical Feistel + spiral pinch)
- [x] Applied to mac-tag / expected-mac blob + CFK (static CF/MAC not plaintext)
- [x] smoke-protect + golden-protect PASS
- [x] Soak 5×3 hostile PASS; one-line; no hi guys / i see you / EP_V2; tsc clean
- [x] `/workspace/eternal-protection-v2.zip` rebuilt (no node_modules)
