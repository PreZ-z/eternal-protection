# Luau / executor `char` crash — fix

**Symptom (Roblox executor):** `attempt to index nil with 'char'`
**Symptom (Luau CLI, old):** `attempt to index nil with 'bnot'`
**Symptom (Luau):** `invalid argument #1 to 'char' (invalid value)`

## Causes

1. Hostile bootstrap bound `string` / `table` / `bit32` **only through `_G[...]`**.
   On Roblox, standard libraries live in the **chunk environment**, not in `_G`.
   `_G["string"]` is nil → indexing it for `"char"` throws.

2. `emitOpaqueBit32Table` mode 2 emitted `_G[_bT894]` **without** `local _bT894=...`.
   `_bT894` was nil → `attempt to index nil with 'bnot'`.

3. Morph-1 state machine declared `local blob=...` **inside** an `if` branch.
   Luau block scope made the blob nil on the next stage → `#nil`.

4. `string.char` on Luau requires an integer in `0..255`. Unmasked ARX leftovers throw.

## Fix

- Bind `string or (_G and _G["\115…"])` (same for `table`, `bit32`).
- Never emit dangling `_bT*` keys; always inline `(bit32 or _G[key])`.
- Hoist envelope locals (`B/raw/p/ok/fn/tide`) outside the morph-1 `while`.
- Wrap the char façade: `%256`, floor, then call the real `char`.

## Verify

| Env | lite `print("hi")` | standard | hostile |
|---|---|---|---|
| Luau CLI | prints `hi` | prints `hi` | past char (inner AT may fail-close off-Roblox) |
| Roblox-like empty `_G.string` | prints `hi` | prints `hi` | past char |
