# V2 Phase 8 — Hostile one-line + Eternal ARX runtime envelope

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal ARX outer. No AES/ChaCha. No fixed fail strings.

## Goal

Close static-analysis gaps on Hostile output: multi-line readable VIP bodies, `EP_V2_*` banners, and clear handler source. Prefer **runtime-only** recovery.

## A) One-line + strip markers

- `stripLuaComments` + `collapseLuaToOneLine` in `eternal-envelope.ts`
- `generateHostileVipSoa` strips all comments and collapses before wrap; final ship form always one-lined
- Removed Phase debug banners (`EP_V2_VIP_SOA live Phase7…`) from shipped output (stderr build logs remain)

## B) Runtime-only envelope (Hostile default)

- New module: `src/vm/eternal-envelope.ts` — **Eternal ARX stream + base85** (renamed away from `lzma` narrative)
- `lzma.ts` kept as thin re-export shim (+ unused zlib helpers, not part of Hostile crypto story)
- Hostile `outerBlob` default **true** — VIP IIFE encrypted, dense bootstrap decrypts at runtime then `load`/`loadstring`
- If `load`/`loadstring` unavailable → polymorphic fail (`fail-emit`), not a fixed string
- Opt-out: `outerBlob: false` or `EP_NO_BLOB=1` (still one-lined native VIP)

## C) Anti-beautify

Emitted in the Eternal ARX bootstrap:

| Check | Behavior |
|-------|----------|
| Ciphertext framing | `#_B == expected`; reject if `string.char(10/13)` found inside blob |
| Debug source newlines | When `debug.info` / `debug.getinfo` exists (pcall), count `\n`; fail if `> maxNewlines` (default 1) |
| Dense packing | No pretty indentation; Hostile always collapsed |

**Limits:** Roblox Luau without usable `debug` library skips the source-newline probe (framing length check still applies). Beautifiers that only reindent *without* changing the long-string blob may still pass framing; the debug probe catches reformat when source is visible.

## D) Custom crypto clarity

- Docs / comments: Eternal Lattice (inner K) + Eternal ARX (outer envelope) + encodeSoaStreams (SoA columns)
- Do not add AES/crypto libraries

## E) Verify

- `npm run build && npm run smoke-protect && npm run golden-protect`
- Sample `/workspace/ep-hi-guys-hostile.lua`: `newlines <= 1`, no `EP_V2`, no `hi guys`, no `i see you`, looks like `return({...})` + encrypted blob / dense bootstrap

## Files touched

- **New:** `src/vm/eternal-envelope.ts`, `V2_PHASE8_NOTES.md`
- **Updated:** `reg-vm-v2.ts`, `lzma.ts` (shim), `ProtectionProfile.ts`, `reg-vm-gen.ts` import, `eternal-cipher.ts` comment, smoke/golden scripts, README, ARCHITECTURE_V2, CHANGELOG_V2

## Success criteria

- [x] Hostile one-line (trailing NL optional)
- [x] No `EP_V2` / Phase banners in ship file
- [x] Eternal ARX envelope default + anti-beautify probes
- [x] No stack VM; no fixed fail / brand strings
- [x] Build + smoke + golden PASS
