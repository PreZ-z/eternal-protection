# V2 Phase 20 — Hostile syntax fix + stealth anti-tamper

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant.

## Goal

Fix two USER-CRITICAL Hostile bugs:
1. Obfuscated Hostile output had **syntax errors** (`0b`/`0B` literals, `continue`, fragile `[[blob]]` embedding).
2. Anti-tamper was **obviously visible** (`gethook`, `getinfo`, `context_type`, …) — REs find / strip / spoof.

## Root causes

| Bug | Root cause |
|-----|------------|
| `0B111110101001` / `0b10011111111` | `polyNum()` in `luraph-surface.ts` styles 2/3 emitted Lua binary literals — invalid on many Lua/Luau targets |
| `continue;` in surface state machine | `wrapLuraphSurface` entry FSM used Luau `continue`; not portable → syntax error on stock Lua |
| `]]` early-close risk | Base85 alphabet includes `]` / `=`; raw long-string embed can close early if level not safe |
| Visible AT islands | Outer plaintext layers (`luraph-surface` mChk, envelope `nlProbe`, dual-vm, hardening, anti-tamper/anti-debug) emitted cleartext `debug.gethook` / `"context_type"` / `"httplog"` |

## Fixes (A) Syntax

1. **`polyNum`** — banned `0b`/`0B`. Styles now: hex / mixed-case hex / `(n+a)-a` opaque decimal / `bit32.bxor` / digit-separator hex / decimal.
2. **Surface FSM** — removed Lua `continue`; `while true` re-evaluates after state update (same as dual-vm).
3. **`polymorphic-ir.ts`** — removed emitted `continue` from restore state machine.
4. **`embedBlobExpr`** in `eternal-envelope.ts` — always picks a verified long-string level via `longStringLevel`; pathological fallback = chunked `table.concat` / quoted escapes. Used for real + decoy blobs.

Validation: string-aware bracket balance on `protect('print(1)',{tier:'hostile',seed:0xE7E2A101})` → OK. Prefer lua/luau when available; balance checker ignores quotes/long strings.

## Fixes (B) Stealth anti-tamper

**Policy:** Prefer **semantic binding** (env fingerprint → key mix) over visible `if gethook then error` islands. Soft-fail / key-mismatch on wrong env. Do **not** add more visible AT.

| Surface | Change |
|---------|--------|
| `luraph-surface` mChk | Cleared debug API / `context_type` probes → bit32 semantic checks only |
| Envelope `nlProbe` | `info` / `getinfo` / `source` / `short_src` built via `string.char(...)` at runtime |
| `dual-vm-stage0` | Same semantic rewrite (no plaintext AT API names) |
| `hardening` | `emitAntiHook*` → stealth token path; `emitAntiDumperSuite` uses `string.char` names |
| `anti-tamper-gen` / `anti-debug-lib-gen` | Research probes / runner use `string.char` indexed field access |
| `env-fingerprint` | Strengthened with `lrotate(1,1)` + `type(pcall)=="function"` probes mixed into keys |

**Assert on Hostile output:** `rg` for `gethook|getinfo|context_type|sethook|httplog` → **zero** (ciphertext may accidentally contain substrings of base85; string-aware / word-boundary scan on `/workspace/ep-hi-guys-hostile.lua` is clean). No `0b`/`0B` literals outside ciphertext; no plaintext `continue`.

## Verify (C)

- [x] `npm run build` PASS
- [x] `npm run smoke-protect` PASS
- [x] `npm run golden-protect` PASS
- [x] Regenerated `/workspace/ep-hi-guys-hostile.lua`
- [x] Regenerated `/tmp/ep-syn-test.lua` via `protect('print(1)',{tier:'hostile',seed:0xE7E2A101})`
- [x] Bracket balance OK; forbidden plaintext AT / binary literals absent outside ciphertext
- [x] `/workspace/eternal-protection-v2.zip` rebuilt (no node_modules)

## Files touched

- `src/vm/luraph-surface.ts`
- `src/vm/polymorphic-ir.ts`
- `src/vm/eternal-envelope.ts`
- `src/vm/dual-vm-stage0.ts`
- `src/vm/hardening.ts`
- `src/vm/anti-tamper-gen.ts`
- `src/vm/anti-debug-lib-gen.ts`
- `src/vm/env-fingerprint.ts`
