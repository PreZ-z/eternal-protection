# Golden tests (Phase 3 + Phase 10 + Phase 11)

Run from repo root after `npm run build`:

```bash
npm run golden-protect
npm run smoke-protect
```

- Structural: `protect()` for lite/standard/hostile.
- Semantic: `scripts/vip-sim.mjs` interprets RegOp VIP semantics (closures/upvalues/metatable `__index` table).
- Phase 10 fixtures (Roblox-ish): `remote_eventish.lua`, `module_script.lua`, `metatable_index.lua`, `nested_factory.lua`, `remotes_table.lua`.
- Phase 11: `concat_chain.lua` — chained `a..b..c` / `a..b..c..d` (VIP CONCAT range B..C fixed).
- Artifacts land under `/tmp/ep-golden/` and `results.json` here.
