# V2 Syntax Fix — Luau-safe string-pool XOR (no bitwise `~`)

**Date:** 2026-09-09 13:43 Europe/Istanbul  
**Constraint:** Syntax-only fix. No new crypto layer. No stack VM. No stock AES. Hostile one-line densify preserved. Phase 50 continuous harden remains aborted.

## Problem

Hostile one-line samples failed Luau parse:

```
Expected ')' (to close '(' ...), got '~'
```

Root cause: `src/vm/custom-strings.ts` emitted Lua 5.4 bitwise XOR `a~b` in string-pool / long-string decode:

```lua
_e=(_e~((_k+salt8)%256))%256;
```

Luau does **not** support `~` / `&` / `|` / `<<` / `>>` as operators (unlike Lua 5.3/5.4). A comment incorrectly claimed Luau supports `~`. Encrypt side (`encByte` JS `^`) was already correct.

## Fix

In `createCustomStrings`:

1. Emit a per-build **mangled** local 8-bit XOR helper (via `mangleId`) in `emitPreamble`, using **only** arithmetic + `~=` inequality (no `bit32`, no bitwise `~`):

```lua
local function <mangled>(a,b)
  local r,p=0,1;a=a%256;b=b%256
  for _=1,8 do
    local x,y=a%2,b%2
    if x~=y then r=r+p end
    a=(a-x)/2;b=(b-y)/2;p=p*2
  end
  return r
end
```

2. Replace both decode sites (`emitDecodeByte` ~line 278, `emitStrPool` ~line 319) with:

```lua
_e=<mangled>(_e,(_k+salt8)%256)
```

3. Corrected the misleading Luau/`~` comment.

Scan of other Hostile early-boot emitters under `src/vm/`: no other outer/early bitwise `a~b` / unary `~x` / `<<` / `>>` ops found outside strings (only `~=` and TS `>>>`). Left `bit32` façade paths alone; did not reintroduce outer plaintext `bit32.` xrefs.

## Verify

| Check | Result |
|-------|--------|
| `npm run build` | PASS |
| Regenerate Hostile `print("hi guys")` seed `0xE7E2A101` → `/workspace/ep-hi-guys-hostile.lua` | 163015 chars, one-line (`nl=0`) |
| `/tmp/luau-bin/luau-compile --text …` | **exit 0** (no SyntaxError) |
| `lua5.4` `loadfile` | OK |
| Stripped-of-strings source: `~` that aren't `~=` | **0** |
| Outer `string.char` / `bit32.` | **0 / 0** |
| `npm run smoke-protect` | PASS |
| `npm run golden-protect` | PASS (`failed=0`) |
| luau / lua5.4 **exec** | Runtime AT/bitops env fail (not syntax): luau `attempt to index nil with 'bnot'`; lua5.4 `attempt to index a nil value (local 't')`. Syntax path clean. |

## Artifacts

| Path | Size |
|------|------|
| `/workspace/ep-hi-guys-hostile.lua` | 163015 bytes |
| `/workspace/eternal-protection-v2.zip` (excl. `node_modules`) | 1288980 bytes |
| Notes | `V2_SYNTAX_LUAU_BXOR_FIX.md` |
