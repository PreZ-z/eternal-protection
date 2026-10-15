# V2 Phase 24 — Custom bitop façade + anti-format

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no string.pack; no end-glue.

## Goal

1. **Custom bitop façade** — Hostile cleartext outer must not expose `bit32.bxor` / `bit32.band` / `bit32.bor` as the visible op surface.
2. **Anti-format** — denser one-line packing; beautifiers that re-space/re-indent diverge from blob frame checks.

## A) Custom bitops (`src/vm/custom-bitops.ts`)

Per-build façade:

- Mangled locals for `band/bor/bxor/bnot/lshift/rshift/lrotate/rrotate`.
- **One-time opaque import** of `bit32` via `_G[string.char(...)]` (and optional split `table.concat` keys) — never spells `bit32` as an identifier in bootstrap/VIP cleartext.
- Methods bound as `local _xYZ = _tbl[string.char(...)]` (or key locals).
- **Mix per build:** ~40% MBA `bxor` via `(a+b)-2*band(a,b)` (varargs, u32-masked); ~15% MBA `bor` via De Morgan with custom `bnot`/`band`; else thin opaque binds (preferred Luau correctness/speed).
- `rewrite(lua)` maps every `bit32.<op>` token → mangled local.
- `emitOpaqueBit32MethodBind` for Luraph surface table fields (IIFE / `_G[char]` — no `L=bit32.bxor`).

### Wire-in

| Surface | Change |
|---------|--------|
| Envelope bootstrap ARX/D85 + decoys + Tide string decrypt | `createCustomBitops` preamble after poly-load; rewrite all cleartext bitops |
| `obfU32` | Uses façade `band` when provided |
| Luraph surface | Opaque method/table binds; `polyNum` style-3 no longer emits `bit32.bxor` |
| `fail-emit` | Opaque add/sub instead of `bit32.bxor` / `bit32.band` |
| Hostile VIP body (`reg-vm-v2`) | Preamble + rewrite of full VIP plaintext before envelope (handlers, salts, IAT, env-fp, Lattice/Tide/Weave emits) |

**Result:** `rg 'bit32\.(bxor|band|bor)'` on Hostile **outer** cleartext → **0**. Ciphertext VIP may still contain the ASCII only if a nested loadstring frag was encrypted before rewrite of its *source* — live VIP chunk itself is rewritten; outer bootstrap has none.

## B) Anti-format

- Keep **one-line** Hostile (`collapseLuaToOneLine`).
- Existing **blob exact-length** + NL/CR `find` frame check retained (tamper → fail).
- New **`densifyLuaOneLine`**: strip spaces adjacent to operators/punctuation outside string/long-string literals; prefer `;` after `)`/`]`/`}` before identifiers; `end` glue safety net.
- Applied on envelope bootstrap return + final Hostile surface output.

### Limits (documented)

| Approach | Feasible? | Why |
|----------|-----------|-----|
| Hash bootstrap substring into Tide/Weave salt after `load` | **No** | After `load`/`loadstring`, source text is gone; salt must be available *during* envelope Tide decrypt (before VIP runs). |
| Crypto-bind format into salts *inside* VIP | Possible later | Would need a side channel (e.g. embed expected densify length constant at encrypt time); not done this phase — blob `#` frame-check already gates reformatted long-strings. |
| Invisible Unicode between tokens | Risky | Easy to break Luau lex; skipped. Densify + frame-check is the anti-beautify. |
| Beautifier resistance | Partial | Re-indent/re-space changes `#blob` / long-string content checks and one-line contract; does not stop a careful RE who rebuilds an equivalent chunk. |

## C) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `bit32.(bxor\|band\|bor)` count | **0** |
| Outer any `bit32.<op>` | **0** |
| `lua5.4` `loadfile` | **parse OK** |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Build log `customBitops=1 antiFmt=1` | yes |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/custom-bitops.ts` (**new**)
- `src/vm/eternal-envelope.ts`
- `src/vm/luraph-surface.ts`
- `src/vm/fail-emit.ts`
- `src/vm/reg-vm-v2.ts`
- `V2_PHASE24_NOTES.md`
- `CHANGELOG_V2.md`
