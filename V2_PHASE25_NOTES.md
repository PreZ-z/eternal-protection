# V2 Phase 25 — Eternal Glass + Tide length↔salt bind

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue.

## Goal

1. **Custom bitops** — VIP-sim / goldens still PASS; outer sample cleartext `bit32.` stays **0**.
2. **Hostile depth** without outer AT / plain `bit32.bxor`:
   - **Eternal Glass** on Luraph surface decoy method keys + polyNum constants, **and**
   - **Anti-format crypto bind**: envelope Tide salt mixes final base85 blob length at build + runtime (beyond the existing `#blob` frame-check).
3. Keep inner key-bound AT, custom bitops, one-line, Luau/Lua parse.

## A) Custom bitops (regression)

- Phase 24 façade unchanged; VIP body + envelope bootstrap still rewrite `bit32.*` → mangled locals.
- Hostile sample `seed=0xE7E2A101`: outer `bit32.` / `bit32.<op>` count → **0**.
- VIP-sim + golden corpus: **PASS** (`failed=0`).

## B) Eternal Glass (`src/vm/eternal-glass.ts`)

Shard-glaze mixer (pane-reflect byte-reverse + glaze rotate + oddMul fold). Distinct from Ember nibble-ash / Frost rime / Tide SRX / Coil Feistel / etc.

| Surface | Change |
|---------|--------|
| Decoy method keys | ~70% emit as `[string.char(glass-opaque bytes)]=function…` (no bare id) |
| `polyNum` | ~55% Glass-seasoned opaque `+/−` (lane/keystream baked; **no** outer `bit32`) |

Outer contract: Glass surface emits are **bit32-free** (arithmetic reconstitution only).

## C) Tide salt ↔ blob length (anti-format)

Phase 24 deferred “crypto-bind densify/format into salts”. Phase 25 binds **`#blob`** into envelope Tide salt:

### Build (`wrapHostileRuntimeEnvelope`)

1. Draw raw Tide salt + freeze ARX params (`drawArxParams`).
2. Iterate (≤8 + settle): `salt_eff = mixSaltWithBlobLen(raw, blobLen)` → Tide-encrypt VIP → ARX+base85 with fixed ARX → measure `blob.length` until fixed point (base85 `z` density can flip once).
3. Bootstrap gets **raw** salt + `tideBlobLenBind=true`.

### Runtime

1. Frame-check `#B == expected`.
2. Capture `lenId = #B` (outer-scope; survives morph blocks / `B=nil`).
3. Tide decrypt `saltExpr = mix(raw, lenId)` (bit32 in expr → custom-bitops rewrite).

Beautify / truncate / substitute a differently sized blob (even if the literal length check is patched) → wrong Tide salt → garbage VIP plaintext.

`mixSaltWithBlobLen`: `salt ^ rotl(len*0x9E3779B9, r) ^ (len<<16) ^ len` with `r=(len&31)||1`.

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `bit32.(bxor\|band\|bor)` / any `bit32.` | **0** |
| Build log `customBitops=1 glass=1 tideLenBind=1 antiFmt=1` | yes |
| `lua5.4` `loadfile` | **parse OK** |
| One-line (interior NL) | **0** |
| Glass decoy keys (`[string.char(` on surface) | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-glass.ts` (**new**)
- `src/vm/luraph-surface.ts`
- `src/vm/eternal-envelope.ts` (`mixSaltWithBlobLen`, `drawArxParams`, wrap bind, bootstrap saltExpr)
- `src/vm/reg-vm-v2.ts` (Phase25 log flags)
- `V2_PHASE25_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
