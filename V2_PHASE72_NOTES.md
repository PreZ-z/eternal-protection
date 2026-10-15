# Phase 72 — Parametric ARX mill

Twelve named mixers (Weave / Tide / Prism / Shard / Coil / Frost / Spark /
Drift / Ash / Ember / Glass / Pulse) were the same ARX family with different
lane counts. Each emitted its own Lua mill → Hostile size bloat (~248KB on
`print(1+2)`).

## Cut

- `eternal-mill.ts` — one mixer, `MillStyle` 0–5 (BitKernelStyle pattern).
- Wrappers keep domain APIs (SoA columns, K bytes, mac hide, UV, pool, …)
  but keystream / XOR / byte stream go through mill.
- VIP body bakes `_mill` once (`emitMillFnLua`). Decrypt sites call it.
- Keys: `millKeyFromKsa(style, ksaSeed, domain, tag?)`.
  Ash tag `0xa541` on domain `mac` so Coil then Ash is not involution-cancel.
- Glass is baked at wrap (bit32-free outer); same mill style, KSA domain `outer`.
- Ember remains a mill wrapper; Pulse owns the string pool (ember emit is a stub).
- Knot / Aegis / hard-mba / Feistel not this change.

## Log

`mill=1 millStyle=[0-5]` — no weave=1 / tide=1 / … counters.
Move C onion zeros stay: `vein=0 crest=0 plume=0`.
