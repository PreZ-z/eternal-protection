# V2 Phase 28 — Anti-dump / Eternal Pulse / poly amplify

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant. Keep inner key-bound AT; no outer AT islands; no plain outer `bit32.*`; no string.pack; no end-glue. Keep Luau collapse/pack fixes, custom bitops façade, Glass, Tide len↔salt, custom-strings opaque hot bind.

## Goal

1. Anti-dumper / env-logger: after LOADK/string materialize wipe temps; Pulse-seal string pool; aggressive envelope plaintext wipe; key-bound `string.dump` / `getfenv` inner-AT sites.
2. Full polymorphic amplify + **new dimension**: randomized VIP register naming scheme + shuffled SoA/K decl order + shuffled envelope helper decl order.
3. New custom micro-layer **Eternal Pulse** on string-pool side table.
4. Keep: outer `string.char`/`bit32.` = 0, inner key-bound AT, one-line, Luau parse, smoke+golden PASS.
5. Regenerate sample + zip + these notes.

## A) Anti-dump measures (concrete)

| Measure | Where | Effect |
|---------|-------|--------|
| Lattice finalize wipe | `emitVipLatticeBootstrap` `_ELf` | After `table.concat` materialize, nil concat parts + zero byte-table slots (`_0o`/`_0v`) |
| Pulse-sealed string pool | `emitPulseStringPoolLua` | K strings → hash keys; `_SP` holds Pulse-encrypted blobs (not plaintext); `__index` opens on demand |
| Poison `__pairs`/`__ipairs` | Pulse pool proxy | Env dump / naive `pairs(K)` yields nothing useful |
| LOADK temp wipe | `vipLoadkVariants` + default/frag LOADK | Copy via `_k` then `_k=nil` (K intact for RK; no unsafe K-nil) |
| Envelope raw wipe | `decryptAssign` | Zero-fill D85 raw buffer before nil |
| Tide buffer wipe | `tideStep` | After `p=tide`, zero-fill + nil Tide plaintext local |
| Envelope post-load wipe | `loadStep` | Zero-fill VIP source `p`, nil `p`/`raw`/`B`, drop `D85`/`ARX`/`V` helpers (less plaintext in env/upvalues) |
| Inner AT `string.dump` | site 5 | Absent/normal → good contrib; hooked dump returning non-string → poison keys |
| Inner AT `getfenv` | site 6 | Absent/normal fn → good; weird type / bad env shape → poison |

No outer AT islands (Phase 22). Dump/getfenv probes are key-bound XOR/ADD into Weave/Tide/VIP-mac salts only.

## B) Eternal Pulse

| Item | Detail |
|------|--------|
| File | `src/vm/eternal-pulse.ts` |
| Mixer | Heartbeat: diastolic rotl + systolic byte rot + beat-period amplitude × oddMul thump |
| Distinct from | Tide SRX / Ember nibble-ash / Glass pane-reflect / Frost rime / Coil Feistel / … |
| Surface | Hostile string-pool side table (post-Lattice materialize) |
| Flag | `pulse=1` in Hostile build log |

## C) Polymorphic deltas (Phase 28)

| Dimension | Prior | Phase 28 |
|-----------|-------|----------|
| VIP dispatch | binary-tree / dual-bank / xor-masked | unchanged (still seed-picked) |
| Handler MBA | unique-vm hot variants | LOADK variants now temp-wipe |
| Bitop names | custom-bitops mangled | unchanged |
| String façade | custom-strings | unchanged |
| Envelope morph | 4 shapes | + **shuffled D85/ARX/verify helper decl order** |
| Glass keys | per-build | unchanged |
| **NEW: VIP naming scheme** | letter-only `rn` | `pickVipNamingScheme(seed)` → 0 letter / 1 `_stem` / 2 `x`+hex / 3 `__stem` (`nameScheme=N`) |
| **NEW: SoA decl shuffle** | fixed K,O,A,B,C,protos order | Fisher–Yates shuffle of independent VIP body decls |

## D) Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `string.char` | **0** |
| Outer `bit32.` | **0** |
| Outer AT-ish islands | **0** (inner dump/getfenv only) |
| Interior newlines | **0** |
| `lua5.4` `loadfile` | **parse OK** |
| Build log `pulse=1 antiDump=1 nameScheme=* innerAT=1` | yes |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |
| Pulse byte roundtrip | **true** |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/eternal-pulse.ts` **(new)**
- `src/vm/inner-at.ts`
- `src/vm/vip-soa-runtime.ts`
- `src/vm/unique-vm.ts`
- `src/vm/eternal-envelope.ts`
- `src/vm/reg-vm-v2.ts`
- `scripts/smoke-protect.mjs`
- `V2_PHASE28_NOTES.md`
- `CHANGELOG_V2.md`
- `OWNER_BACKLOG.md`
