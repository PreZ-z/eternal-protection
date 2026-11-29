# V2 Phase 27 — Opaque hot string.* + readability pass

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings char bind.

## Goal

1. Kill remaining low-quality outer tells: bind hot `string.byte` / `string.sub` / `string.gsub` / `string.rep` (+ `table.concat`) via custom-strings opaque import; rewrite envelope bootstrap cleartext.
2. One more anti-readability pass: aggressively mangle remaining decoy bootstrap locals; shard Glass decoy keys further; kill cleartext `z=string` on surface.
3. Assert sample: `string.char=0`, `bit32.=0`, `string.(byte|sub|gsub|rep)=0`, `table.concat=0` (as practical with opaque bind).
4. smoke+golden PASS; lua5.4 parse OK; refresh sample+zip; these notes.

## A) `custom-strings` — opaque string-lib façade

| API | Role |
|-----|------|
| `emitOpaqueStringLibBind` | One-shot `_G["\115…"]` string table + `char/byte/sub/gsub/rep` + `_G["\116…"]` `concat` |
| `emitPreamble()` | Declares mangled refs (never spells hot method names as `string.X`) |
| `rewrite(lua)` | `\bstring\.(char\|byte\|sub\|gsub\|rep)\b` + `\btable\.concat\b` → mangled refs |
| `stringLibRef` | Opaque string-table local for surface (`z=…`) |

Pool / `emitStr` now concat via `concatRef` (no cleartext `table.concat` in façade emitters).

Method sugar (`s:gsub`, `:rep`) is intentionally left — it is not a `string.gsub` / `string.rep` greppable token.

## B) Hostile wiring

| Path | Change |
|------|--------|
| `eternal-envelope.ts` | Decoy blob locals (`_dd/_da/_dv/ks/seed/…`) → `mangleBootId` length 2–3; `emitDecoyBlobBlock(..., strs)`; rewrite hot string.* + concat with façade |
| `luraph-surface.ts` | Glass opaque decoy keys ~**95%**; `z=${strs.stringLibRef}` (no `z=string`); rewrite includes byte/sub/concat |
| `eternal-glass.ts` | ~55% shard method keys into `(char(…)..char(…))` |
| `reg-vm-v2.ts` | Belt-and-suspenders covers hot string.* + `table.concat`; log `opaqueStrHot=1` |
| smoke / golden | Assert char/bit32/hot-string/concat cleartext hits = **0** |

## C) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer `string.(byte\|sub\|gsub\|rep)` | **0** |
| Outer `table.concat` | **0** |
| Outer `z=string` / `loadstring` | **0** |
| Outer AT-ish (`gethook`/`getinfo`/…) | **0** |
| Interior newlines | **0** |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `customStrings=1 opaqueStrHot=1 customBitops=1 glass=1 tideLenBind=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/custom-strings.ts`
- `src/vm/eternal-envelope.ts`
- `src/vm/luraph-surface.ts`
- `src/vm/eternal-glass.ts`
- `src/vm/reg-vm-v2.ts`
- `scripts/smoke-protect.mjs`
- `scripts/golden-protect.mjs`
- `V2_PHASE27_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
