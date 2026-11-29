# Phase 54 — Env-logger AT + Invoke wrapper

Env loggers (Lua `print` wrappers, `_ENV` `__index` stubs, httplog2 spy tables, log-only metatables) used to pass because inner-AT treated `type(print)=="function"` as healthy.

## Unspoofable probes (crypto-bound)

| Probe | Clean | Logger |
|---|---|---|
| Ghost global (seed bytes `\1\2…`) | nil | stub fn / spy table |
| `getmetatable(_ENV).__index` is function | no | every `_ENV` logger |
| `debug.getinfo/info(print)` linedefined>0 / what len 3 / source not `[C]` | C print | Lua wrapper |
| `debug.getupvalue(print,1)` is a string | no upvalues | captured `oldPrint` |
| `iscclosure(print)~=iscclosure(type)` or `iscclosure(function()end)==true` | match / absent | Lua wrap / spoofed isc |
| Hashed markers PEAK_OK, httplog2, EnvLogger, ED_DUMPER | nil | httplog2 / env2 |
| Ghost `#==4321` | error or other | httplog2 spy |
| `islclosure(print)==true` | false / absent | Lua wrap |

Hostile: lattice-fold into IAT expected (Weave/Tide/mac). Lite/Standard: same probes inside the Invoke wrapper; mismatch `error()`s before the VM runs.

Spoofing a stub-everything `__index` requires returning nil for unknown names (then it is not stub-everything). Spoofing a print wrapper requires a C closure with no upvalues and `[C]` debug info (then it is not a Lua logger).

## Wrapper

```lua
return setmetatable({},{__index=…}):Invoke(...)
```

Empty table. Invoke comes from function-`__index` or table-`__index` (per-build). `__metatable` locked. On every tier.

## Files

- `src/vm/eternal-envlog-at.ts`
- `src/vm/invoke-wrapper.ts`
- Wired in `reg-vm-v2.ts` (IAT + `generateRegVMV2` outermost wrap)
