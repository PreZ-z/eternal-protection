# Phase 57 — Owner AT completeness + Braid-3 K

Both owner anti-tamper scripts ship in full on every obfuscation.

## AT (every tier)

16 crypto-bound families (Phase 56) plus remaining owner probes folded in:

| Family | Added this phase |
|---|---|
| 1 meta | `newproxy(true)` + locked `__metatable` |
| 2 stack | mustC `rawget` / `rawset` |
| 3 physics | Folder construct + `FindFirstChild` must not error |
| 5 envlog | `RenderStepped` is `RBXScriptSignal` |
| 7 stdlib | `utf8.len("hello")==5` |
| 15 extras | `getscripts` empty, `HttpService:UrlEncode` |

Deferred (spawned, not lattice-folded): `task.wait(0.2)`, `Heartbeat:Wait`, `Heartbeat:Connect` 10-frame count.

Still **not** copied: Kick, `while true` freeze, TEST_MODE prints, 12×45000 timing loop (false-positives on slow devices).

Dump mill / extra-at / poly-at remain **off**. Geom 8-law + physics + anti-hook **on**.

## String mill

Encrypt: Braid-3 → Helix even/odd → Lattice (2 or 4).
Decrypt: Lattice⁻¹ → Helix⁻¹ → Braid⁻¹.

Unique salt: `k0 ⊕ imul(slot, golden) ⊕ imul(len+1, 0x85ebca6b) ⊕ imul(slot×(len+1), 0xc2b2ae3d) & 0xff`.

One leaked plaintext does not open another slot.

## Ship form

`return setmetatable({}):Invoke()` — bit32-free / string.char-free / table.concat-free on the wrapper.

Engine **0.7.0**.
