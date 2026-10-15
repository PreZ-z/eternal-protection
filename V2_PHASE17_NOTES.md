# V2 Phase 17 — Hostile decrypt traps + Eternal Shard

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile.

## Goal

Anti-wrong-lifter depth: fake Lattice/Tide/Weave-looking decrypt entry points that poison state if invoked, plus a new named custom mixing layer on nested proto SoA serialization.

## New Hostile-only mechanisms (shipped)

| # | Feature | Effect |
|---|---------|--------|
| 1 | **Hostile decrypt traps** (≥3) | Fake Weave / Tide / Lattice openers (`_wvOpen*`, `_tdOpen*`, `_l4Open*`) with plausible keystream + column/K walks; scramble SoA/K/protos + polymorphic fail if invoked. Live path never calls them. |
| 2 | **Eternal Shard** | Shatter-fold SoA mixer (add-xor-rotate + oddMul-affine; distinct from Lattice/Weave/Tide/Prism). Applied to **nested VIP proto tables only** during serialization. |

## Trap paths (anti-wrong-lifter)

Emitted by `emitHostileDecryptTraps` (`src/vm/hostile-decrypt-traps.ts`):

| Trap | Looks like | If invoked |
|------|------------|------------|
| `_wvOpen` + `_wvks` | Weave SoA RXA-ish column decrypt | Wrong-direction garble of O/A/B/C → poison K/protos → polymorphic fail |
| `_tdOpen` + `_tdks` | Tide SRX-ish K byte-table decrypt | Encrypt-shaped walk over K tables → poison SoA/protos → fail |
| `_l4Open` + `_l4ks` | Lattice Speck-ish bulk K open | Pair walk + xor cascade on K → poison → fail |

- Side table `_dx*` holds function refs (lifter bait).
- Keep-touch `if #tbl < 0 then … end` never runs (no live call).
- **Real** Tide / Weave / Lattice emitters stay unmarked — no `real` / `true` / `primary` labels.
- Emitted Lua has no `trap` / `fake` / `decoy` / `poison` identifiers.

## Eternal Shard placement

**File:** `src/vm/eternal-shard.ts`

### Build (nested protos only)

```
field-protect → encodeSoaStreams → encodeWeaveSoa → encodeShardSoa → O-remap
```

Main-chunk SoA is **not** Shard-encoded (Shard is proto-table serialization only).

### Runtime (protos)

```
O-unmap(fp(K)) → emitShardSoaProtoDecryptLua → Weave inv → SoA stream inv → VIP field inv
```

Wired in `serializeVipProtos` + Hostile VIP body order in `reg-vm-v2.ts`.

## Layer stack (Hostile VIP) — Phase 17 delta

### Build encode (nested protos)

```
… → Weave → ★ Eternal Shard → O-remap(fp(K))
```

### Runtime decode

```
… → O-unmap → ★ Shard proto decrypt → Weave → SoA stream → VIP field → …
(+ trap decls present, never called)
```

## Verify

```bash
npm run build && npm run smoke-protect && npm run golden-protect
```

Hostile sample regenerated: `/workspace/ep-hi-guys-hostile.lua` (one-line; no plaintext `hi guys` / `EP_V2` / `i see you`).

## Files touched

- **New:** `src/vm/eternal-shard.ts`, `src/vm/hostile-decrypt-traps.ts`, `V2_PHASE17_NOTES.md`
- **Updated:** `src/vm/reg-vm-v2.ts`, `CHANGELOG_V2.md`, `OWNER_BACKLOG.md`

## Success criteria

- [x] ≥2 Hostile decrypt trap pipelines (shipped 3: Weave/Tide/Lattice-shaped)
- [x] Traps poison VIP/state if invoked; real path unmarked
- [x] Eternal Shard on proto table serialization (distinct from Prism/Tide/Weave)
- [x] smoke-protect + golden-protect PASS (incl. nested-proto goldens)
- [x] Hostile one-line; no plaintext secrets / hi guys / EP_V2 / i see you
- [x] `/workspace/eternal-protection-v2.zip` rebuilt (no node_modules)
