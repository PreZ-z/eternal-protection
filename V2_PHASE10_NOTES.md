# V2 Phase 10 — Broader goldens + poly Hostile loader

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal ARX outer. No AES/ChaCha. No fixed fail strings. One-line Hostile.

## Goal

1. Expand golden corpus with realistic Luau/Roblox-ish snippets (fixtures under `tests/golden/`).
2. Hostile envelope: avoid obvious plaintext `loadstring` / bare `load` identifiers — fetch via polymorphic `string.char` / `table.concat` name construction + `_G[...]`.

## A) Golden corpus (Phase 10)

| Fixture | Intent | VIP-sim expect |
|---------|--------|----------------|
| `remote_eventish.lua` | RemoteEvent-style table + namecall `FireServer` | `Damage7` |
| `module_script.lua` | ModuleScript return-table + methods | `7`, `hi ep` |
| `metatable_index.lua` | `setmetatable` + `__index` table | `11` |
| `nested_factory.lua` | Nested closures / factory counter | `5`, `7` |
| `remotes_table.lua` | Nested remotes table + method | `42` |

Wired in `scripts/golden-protect.mjs` via `FIXTURE(name)`.

### Skipped / known gaps

- **Chained concat `a .. b .. c`:** ~~RegCompiler drops middle~~ — **fixed Phase 11** (actual bug was VIP SoA / vip-sim pairwise CONCAT; RegCompiler range emit was correct).
- **Metatable `__index` as function:** VIP-sim supports table `__index` only for goldens; function `__index` not required this phase.
- **Full Roblox APIs** (`game`, `Instance.new`, real `RemoteEvent`): not in RegCompiler env — table/namecall shapes only.
- **Junk islands / size-budget CI:** still backlog (not this phase).

`scripts/vip-sim.mjs`: added `setmetatable` + GETTABLE `__index` table fallback so `metatable_index` is semantic, not structural-only.

## B) Hostile poly loader

`eternal-envelope.ts` `emitPolyLoader`:

- Build `"loadstring"` / `"load"` via per-build `string.char` / `table.concat` / IIFE-concat modes
- `local g=_G; local L=g[nameLong] or g[nameShort]`
- No plaintext `loadstring` or bare `load` identifiers in shipped bootstrap
- Eternal ARX outer + one-line collapse unchanged

Smoke/golden assert: `local <id>=_G;` + `string.char(` present; `\bloadstring\b` absent.

## C) Kept invariants

- No stack VM product path
- No fixed fail strings (`fail-emit`)
- Hostile one-line + Eternal ARX only (no AES/ChaCha)
- Standard Lattice-2 unchanged (Phase 9)

## D) Verify

```bash
npm run build && npm run smoke-protect && npm run golden-protect
```

Sample: `/workspace/ep-hi-guys-hostile.lua` regenerated one-line, no plaintext `loadstring`.

## Files touched

- **New:** `V2_PHASE10_NOTES.md`; `tests/golden/{remote_eventish,module_script,metatable_index,nested_factory,remotes_table}.lua`
- **Updated:** `eternal-envelope.ts`, `vip-sim.mjs`, `golden-protect.mjs`, `smoke-protect.mjs`, `CHANGELOG_V2.md`, `OWNER_BACKLOG.md`, golden README

## Success criteria

- [x] 5 Roblox-ish goldens wired; tsc + smoke + golden PASS
- [x] Poly load/loadstring (no plaintext xref); Eternal ARX only
- [x] One-line Hostile; sample refreshed
- [x] Skipped/gaps documented (chained concat)
