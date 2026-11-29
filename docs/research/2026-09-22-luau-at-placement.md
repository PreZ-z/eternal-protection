# How Luau obfuscators place anti-tamper (and what 0.41 copies)

Three schools. Radium L3 / env-loggers peel the first. The other two do not
ship AT as a program.

## 1. Prometheus — AT as the first AST statement (do not copy)

`src/prometheus/steps/AntiTamper.lua` injects:

```lua
do
  local valid = true
  -- sethook line-count, getinfo.what ~= "C", dump(pcall), traceback
  if not valid then while true do end / error("Tamper Detected!") end
end
-- rest of script
```

This is a **peelable init layer**. An env-logger dumps the first `do` block
and has the whole AT checklist. Binding `valid=false` is a one-line bypass
unless something else keys off it — Prometheus does not.

0.41 never emits a first-statement `valid` block, never `sethook` as AT,
never `error("Tamper Detected!")`.

## 2. IronBrew 2 — no AT program (copy the doctrine)

IB2's cost is the VM lift: shuffled opcodes, super-operators, string
encryption, control-flow. There is no separate anti-tamper step in
`ObfuscationSettings`. Tamper resistance = you cannot cheaply rewrite the
interpreter. Captures `_G` / env **once** at VM start; subsequent stdlib
lookups go through that local. `_ENV or _G` is not cloned onto every ident.

0.41: one `local BIND=_ENV`, lock rewrites every other `_ENV`/`_G` onto it.

## 3. Luraph v15 — `LPH_PRECHECK` keys the bytecode (copy this)

Docs: `LPH_PRECHECK(fn, expectedKey)` inlines `fn` into the loader and
**encrypts the main bytecode with `fn`'s return value**. Decryption only
succeeds if `fn` returns the expected integers. v14 W5 only poisoned a
variable `D` (header length 5→20) — a one-line bypass. v15 converted that
into a cryptographic bind.

Lesson (luraph-deobf README):

> Bind any integrity check into the decode key so tampering corrupts the
> payload *cryptographically*, not via a patchable `if`.

0.41 `compileCipherSeal` / `emitCipherSealLua`: mill keystream(1, sealKey)
plus a fold of live C15 tape/S/P cells is **added into iat**. iat already
mixes Weave/Tide salts, live-at opcode masks, K2. Patch mill or C15 → iat
diverges → salts wrong → payload is garbage. Looks like mill housekeeping,
not an AT table. Skip the add (iat stays at bakedAt) and decrypt still
fails because compile mixed the seal in.

This is the protection that protects every other protection.

## What 0.41 does **not** do

- Fused handler prefixes (`type and 0`, `(_ENV or _G) and 0`) — a layer.
- Prometheus `do local valid=true` at init.
- Intern of AT API names (`Players`, `GetService`, `debug`).
- `error()`, Kick, Heartbeat, `load`/`loadstring` on Roblox.
- Greppable `(_ENV or _G)` on the ship.
