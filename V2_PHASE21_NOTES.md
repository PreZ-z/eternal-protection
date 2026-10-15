# V2 Phase 21 — Hostile Luau parse: end-glue + string.pack

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant.

## Goal

Hostile output still failed Luau/executor parse:
`Expected identifier when parsing expression, got ')'`

Verified with `/tmp/luau-bin/luau`.

## Root causes

| Bug | Root cause |
|-----|------------|
| `end_gd` / `end_Uj` identifier glue | (1) `collapseLuaToOneLine` joined lines with **spaces** → `end\n_gd=...` became `end_gd=...`. (2) `emitTideStringDecryptLua` ended with bare `end` immediately followed by `${id.p}=${id.tide}` → `end_Uj=...` with no newline. |
| `string.pack(">I4",v)` | Roblox/Luau has no `string.pack`. Emitted in envelope D85 (main + decoy) and legacy `bootstrap-template.ts`. |
| Always-`;` join | Tried first; invalidates multi-line tables (`{;`). Rejected. |
| `0b`/`0B` | Already banned in Phase 20 `polyNum`; re-asserted absent outside ciphertext. |

## Fixes

1. **`collapseLuaToOneLine`** (`eternal-envelope.ts`) — space-join by default; insert `;` when previous line ends with `\b(end|else|then)` / `)` / `}` / `]` and next starts with identifier / `(` / `[` (skip `else`+`if` → keep `elseif`). Post-pass safety net: `/\bend([A-Za-z_])/g` → `end;$1` (end only — never else/then).
2. **`emitTideStringDecryptLua`** (`eternal-tide.ts`) — trailing `end;` so Tide reassign cannot glue to `end`.
3. **Base85 decode** — replace `string.pack(">I4",v)` with big-endian 4-byte `string.char(bit32.band(bit32.rshift(v,…),255),…)` in envelope decoy + main D85 and in `bootstrap-template.ts` (removed `nPack`/`string.pack` alias).

## Verify

- [x] `npm run build` PASS
- [x] `protect('print("hi guys")',{tier:'hostile',seed:0xE7E2A101})` → `/workspace/ep-hi-guys-hostile.lua`
- [x] `/tmp/luau-bin/luau-compile` (default/text) — **no SyntaxError** (disassembly OK). Note: this `luau-compile` build treats bare `binary` as a filename (`Error opening binary`); parse verified via text compile + analyze + runtime.
- [x] `/tmp/luau-bin/luau` runs without parse error (runtime may soft-fail on env)
- [x] `lua5.4 -e 'assert(loadfile(...))'` → **parse OK**
- [x] Assert no `end_gd` / `/\bend[A-Za-z_]/` in output
- [x] Assert no `string.pack` in output
- [x] Assert no `0b`/`0B` literals outside ciphertext
- [x] `npm run smoke-protect` PASS
- [x] `npm run golden-protect` PASS (`failed=0`)

## Files touched

- `src/vm/eternal-envelope.ts`
- `src/vm/eternal-tide.ts`
- `src/vm/bootstrap-template.ts`
- `V2_PHASE21_NOTES.md`
