# V2 Phase 7 — VIP dispatch polymorphism + seed hygiene

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA.

## Goal

Raise Hostile deobfuscation cost with **per-build VIP dispatch shape** and **stronger polymorphic seeds**, without fixed fail/brand strings and without breaking goldens/smoke.

## 1. Dispatch polymorphism (Hostile / uniqueHandlers)

Per-build selection among three VIP SoA dispatch shapes:

| Mode | Behavior | When |
|------|----------|------|
| **binary-tree** | Sorted wire-opcode binary tree (O(log n)) | `seed % 3 == 0` |
| **dual-bank** | H0/H1 tables; bank = `(vip+salt)&1`; decoy slots | `seed % 3 == 1` |
| **xor-masked** | `mop = bit32.bxor(op, mask)` then binary-tree on masked keys | `seed % 3 == 2` |

**Documented default:** `binary-tree` (`VIP_DISPATCH_DEFAULT` / `seed % 3 == 0`).

API: `pickHostileVipDispatch(seed)` in `vip-soa-runtime.ts`.  
`emitVipSoaRuntime` accepts `dispatch: VipDispatchKind`.  
`generateHostileVipSoa` picks when `profile.uniqueHandlers` (Hostile default).

Lite/Standard VIP-unused paths keep `table` / non-poly prefs on `ResolvedProfile.vipDispatch`.

## 2. Anti-lifter SoA junk islands — DEFERRED

**Not shipped in Phase 7.**

Inserting dead VIP islands (`JMP` over fake O/A/B/C that decode under stream but never execute) requires rewriting every relative branch (`JMP` / `FORPREP` / `FORLOOP` / `TEST*` / `EQ*` offsets) after island insertion, under **argPerm + VIP field protect + SoA stream**. A missed rewrite breaks `VIP+=1` semantics and live handlers.

Phase 6 already marked "no junk islands on VIP live path" for correctness. Phase 7 keeps that stance: **dispatch polymorphism landed solidly; junk islands deferred** until a dedicated offset-rewrite pass + VIP-sim coverage exists.

## 3. Seed hygiene

`protect()` now mixes source into the profile seed:

- `hashSource(source)` — FNV-1a-ish over bytes + length
- `mixPolymorphicSeed(seed, source)` — `seed ^ srcHash ^ imul(...)`
- Auto seeds in `resolveProfile` still use time ^ random ^ hrtime, then **protect folds source** so the effective polymorphic seed is never Date.now()-only
- Same `(source, seed)` → same effective seed (goldens with fixed seed remain deterministic per case)

## 4. Files touched

- **Updated:** `vip-soa-runtime.ts`, `reg-vm-v2.ts`, `ProtectionProfile.ts`, `protect.ts`, smoke/golden scripts, `CHANGELOG_V2.md`
- **New:** `V2_PHASE7_NOTES.md`
- **Sample:** `/workspace/ep-hi-guys-hostile.lua` regenerated

## Success criteria

- [x] Per-build VIP dispatch among binary-tree / dual-bank / xor-masked; default documented as binary-tree
- [x] Junk islands deferred with correctness note (not silently half-implemented)
- [x] `protect()` seed mixes source hash
- [x] No stack VM; no fixed fail / eternal brand strings
- [x] `npm run build && npm run smoke-protect && npm run golden-protect` PASS

## Next harden backlog

| Item | Notes |
|------|-------|
| Dead VIP junk islands | Needs JMP-offset rewrite + sim; explicit JMP offsets only |
| Lazy per-const decrypt on VIP K | Still bulk Lattice at init |
| Native Luau exec in CI | Still VIP-sim + structural |
| ESB 8-bit on VIP | Still deferred (RK width) |
