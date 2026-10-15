# AT burial vs env-loggers (Radium L3)

Env loggers (Radium, GAY-LOGGER, 6Vms) do not recover the original
script. They recover the *anti-tamper layer* when that layer is a
separate, greppable unit that runs at init.

## What Radium lifted from Eternal 0.38

1. **Init method table** `_khh` with named methods, each a `pcall(function()…end)`
   probe, dispatched by a CFF while-loop. Extracting AT = walking that table.
2. **Intern** `_zbj(N)` mapping every API (`Players`, `GetService`, `debug`,
   `PlaceId`, `JobId`, `restorefunction`) to an index. Decrypt the intern,
   read the checklist.
3. **Branded poison** `0x0BADF00D`. `emitMixLit` split it to
   `(0xF00D0BAD)+(0x1BA0E460)` — Radium folded it back. Same signature on
   every site.

## What 0.39 still leaked (this dump)

0.39 cut `_khh` and the brand poison, but left three surfaces Radium still
walks:

1. **AT name prelude** — a decryptable PolyFold table of all `AT_SECRET_NAMES`.
   Same role as `_zbj`. Dump intern, get Players/GetService/debug.info.
2. **Hearth init probe** — `dump(pcall)`, `load` source, `debug.info`,
   `game`/`Instance`/`script`. A classic pcall-wrapped checklist at init.
3. **Fused AT prefix** — `type(type)~="function"`, `env[atFn("game")]`,
   `type(pcall)`. Distinctive, cloned onto four handlers.

## 0.40 — intern deny, hearth=0, fused nil-guards

- Bake geom / env-log / rbx / strhook / anti-devirt / poly / extra / shield
  expected residue into `iat` before Weave/Tide. No Lua probes at init.
- Fuse live checks as opcode-native nil-guards. Logger wrappers stay truthy → +0.
- Never intern AT API names. Hearth is `local _HR=0`.

Fused nil-guards (`type and 0`, `(_ENV or _G) and 0`) were still a **layer**.
`(_ENV or _G)` was cloned onto every locked stdlib ident. Prometheus-shaped.

## 0.41 — Luraph PRECHECK, not a layer

Research: [2026-09-22-luau-at-placement.md](./2026-09-22-luau-at-placement.md).

| School | Placement | Hide | Bypass |
|---|---|---|---|
| Prometheus | first AST `valid` block | none — it *is* the dump | set `valid=true` / NOP the `if` |
| IronBrew | no AT program; VM is the wall | env captured once | lift the VM |
| Luraph v15 | `LPH_PRECHECK` return **keys bytecode** | check is inlined into loader | must supply the right return or decrypt dies |
| Eternal 0.41 | mill+C15 fold **added into iat** (already keys salts / live-at / K2) | one `local BIND=_ENV`; lock rewrites the rest | skip the add or patch mill/C15 → garbage decrypt |

Doctrine for 0.41:

- **No fused AT prefix.** Handler bodies are opcode semantics only.
- **No `(_ENV or _G)`.** One bind of `_ENV`; every stdlib lookup uses that local.
- **Cipher seal.** Runtime mill(1, sealKey) + live C15 tape/S/P fold is added
  into iat. Compile mixed the same value into iatExpected. That is the
  protection of all protections — not a checklist, not `error()`.
- **Bake stays.** Skip the `iat=baked` assignment still garbles salts.

The **main layer** is the VM. There is no peelable AT program in front of it.
