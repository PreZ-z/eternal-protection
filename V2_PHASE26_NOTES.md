# V2 Phase 26 — Custom string materialize (kill cleartext `string.char`)

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt.

## Goal

1. **Custom string materialize** — per-build mangled decoder binds `string.char` **once** via opaque `_G` decimal-escape keys; call sites use `_c(...)` / pool `_M(i)`.
2. Wire Hostile cleartext emitters off bare `string.char(` (bitops keys, poly loader, Glass keys, fail-emit, Tide finalize, envelope D85/ARX, surface).
3. Outer Hostile sample `string.char` count → **0**; `bit32.` still **0**; outer AT patterns still **0**.
4. Keep densify + one-line; prefer `[opaque]=fn` decoys; lua5.4 parse + smoke/golden PASS.

## A) `src/vm/custom-strings.ts`

| API | Role |
|-----|------|
| `createCustomStrings(rng, used?)` | Per-build façade |
| `emitPreamble()` | Opaque `_G["\115…"]["\099…"]` → mangled `_c` (never spells `string.char`) |
| `emitStr(plain)` | `_c(opaqueBytes…)` or encrypted mini-table → one concat |
| `emitStrPool(strings)` | Encrypted byte-table pool + `_M(i)` getter (ARX micro-pass) |
| `rewrite` / `rewriteStringChar` | `\bstring.char\b` → `_c` |

Pool encode: add-k → ROL3 → xor(k+salt8). Runtime decode mirrors with pure arithmetic + Lua `~` (no cleartext `bit32`).

## B) Hostile wiring

| Path | Change |
|------|--------|
| `eternal-envelope.ts` | `createCustomStrings` before bitops; poly loader modes use pool / `emitStr` / split-concat; all bootstrap pieces `strs.rewrite(bitops.rewrite(...))`; preamble first in `return(function(...)` |
| `luraph-surface.ts` | Façade before methods; Glass keys take `charRef`; wrap `return(function(...) preamble; return({…}):Entry(…) end)(…)`; rewrite remaining `string.char` |
| `eternal-glass.ts` | `emitGlassMethodKey(..., charRef?)` |
| `custom-bitops.ts` | `emitStringCharKey(name, charRef?)` — Hostile rewrite still strips residual |
| `reg-vm-v2.ts` | Belt-and-suspenders final rewrite if any `string.char` survives; log `customStrings=1` |
| smoke / golden | Assert poly-load without requiring `string.char`; fail if cleartext hits ≠ 0 |

Tide/Ember/ARX finalize loops still emit `string.char(_b)` at source; envelope/surface rewrite → mangled `_c(_b)`.

## C) Unreadable surface

- Densify + one-line retained.
- Decoy Glass opaque keys ~85% (`[expr]=fn`).
- Identifiers stay mangled; loader names via pool/`_c` only.

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer AT-ish (`gethook`/`getinfo`/…) | **0** |
| Interior newlines | **0** |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `customStrings=1 customBitops=1 glass=1 tideLenBind=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/custom-strings.ts` (**new**)
- `src/vm/eternal-envelope.ts`
- `src/vm/luraph-surface.ts`
- `src/vm/eternal-glass.ts`
- `src/vm/custom-bitops.ts`
- `src/vm/fail-emit.ts` (comment)
- `src/vm/reg-vm-v2.ts`
- `scripts/smoke-protect.mjs`
- `scripts/golden-protect.mjs`
- `V2_PHASE26_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
