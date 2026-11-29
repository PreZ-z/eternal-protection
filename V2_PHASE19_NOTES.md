# V2 Phase 19 — Eternal Frost + CFG mirage + IR seasoning

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile.

## Goal

Ship ≥3 new Hostile anti-deobf / crypto mechanisms after Phase 18 Coil checkpoint. Size irrelevant.

## New Hostile mechanisms (shipped)

| # | Feature | Effect |
|---|---------|--------|
| 1 | **Eternal Frost** | Rime-cascade ARX (byte-pair glaze + crystal self-reflect). Distinct from Lattice/Weave/Tide/Prism/Shard/Coil. Applied to **upvalue descriptor tables** (`proto[7]={{isLocal,idx},…}`) so UV metadata is not plaintext. |
| 2 | **Anti-lifter CFG mirage** | Data-only fake JMP/FOR SoA regions + plausible handler stubs; wrong-key decode bait; referenced by traps; **never entered** on live VIP (negative-length / `if false` guards). Does not rewrite live JMP/FOR offsets. |
| 3 | **Build-unique IR seasoning** | When `uniqueHandlers` is on, MBA/structural variants extended beyond ADD/MOVE/LOADK/GETGLOBAL/CALL to **SUB / MUL / GETTABLE / SETTABLE / TEST**. |
| 4 | **Tide frag skin** (optional, shipped) | Second Tide/ARX skin on **nested handler fragments only** (outermost after Weave→Prism). Not a full double-envelope of the VIP body. |

## Eternal Frost placement

**File:** `src/vm/eternal-frost.ts`

### Build

```
proto UV list {isLocal, index}
  → frostEncryptUv(..., lane=frostTopBase(j)+i | nested base)
  → ciphertext pairs embedded in proto[7]
```

### Runtime

```
… → VIP field / Shard / Weave / SoA open
  → ★ Frost-open UV descriptors (recursive on protos)
  → Tide→Prism→Weave frag rehydrate → Coil CFK → AT → run
```

## CFG mirage placement

**File:** `src/vm/cfg-mirage.ts`

- Emits 2–3 mirage SoA tables (JMP/FOR-looking columns) + handler stubs that poison + poly-fail.
- Side tables kept live via `#tbl` touch; live VIP never indexes them.

## Layer stack (Hostile VIP) — Phase 19 delta

### Runtime decode (delta)

```
… → Shard(protos) → Weave → SoA → VIP field
  → ★ Eternal Frost open UV descriptors
  → ★ Tide → Prism → Weave frag rehydrate
  → Coil open CFK → AT → run
```

### Static / anti-lifter (delta)

```
decrypt traps (Phase 17)
  + ★ CFG mirage regions / fake JMP graphs (data-only)
```

## Verify

```bash
npm run build && npm run smoke-protect && npm run golden-protect
```

Hostile sample regenerated: `/workspace/ep-hi-guys-hostile.lua` (one-line; no plaintext `hi guys` / `EP_V2` / `i see you`).

## Files touched

- **New:** `src/vm/eternal-frost.ts`, `src/vm/cfg-mirage.ts`, `V2_PHASE19_NOTES.md`
- **Updated:** `src/vm/unique-vm.ts`, `src/vm/vip-soa-runtime.ts`, `src/vm/eternal-prism.ts`, `src/vm/reg-vm-v2.ts`, `CHANGELOG_V2.md`, `OWNER_BACKLOG.md`

## Success criteria

- [x] Eternal Frost distinct ARX/mix (rime cascade + crystal reflect)
- [x] Applied to upvalue descriptor tables (new surface)
- [x] CFG mirage data-only; live JMP/FOR untouched
- [x] Wider VIP MBA (SUB/MUL/GETTABLE/SETTABLE/TEST)
- [x] Tide outer skin on nested fragments
- [x] smoke-protect + golden-protect PASS
- [x] `/workspace/eternal-protection-v2.zip` rebuilt (no node_modules)
