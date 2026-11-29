# V2 Phase 23 — Inner AT (crypto-bound, anti-spoof)

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant.

## Goal

Anti-tamper **must exist**, must **not** be outer cleartext, must live **inside** the decrypted VIP body, and must be **not spoofable** by NOPing an `if bad then error` island.

## Why XOR-into-key beats if-error AT

Classic AT looks like:

```lua
if bit32.bxor(0xAA,0x55)~=255 then while true do end end
```

An RE finds the island, NOPs the test / forces the branch, and the rest of the script runs with correct keys.

Phase 23 binds probes into the **key schedule**:

1. Probes accumulate a u32 `_IAT` (starts at **0**, never pre-loaded with the expected value).
2. Build encrypts Weave/Tide with `salt ^ envFp ^ iatExpected`, and computes VIP mac expect with `seed/salt ^ iatExpected`.
3. Runtime salt exprs are `bit32.bxor(raw,_EFP,_IAT)`; after Coil opens mac tags, `_pmSeed/_pmSalt` are XOR’d with `_IAT`.
4. Skipping a site or substituting a wrong contribution → wrong salts → garbage Tide/Weave decrypt and/or VIP mac fail.

Spoofing requires **reproducing the real env probe results**, not deleting a gate. A NOP without the correct contribution is a decrypt/mac failure by construction.

## Design

### `src/vm/inner-at.ts`

- `createInnerAtPlan(rng)` — build-unique mix constants + accumulator name (not `antiTamper`).
- `emitInnerAtInit` — `local <name>=0` (critical: not expected).
- `emitInnerAtSites` — **4** small distributed `do … end` blocks:
  1. bit32 behavioral contribution
  2. pcall/type shape contribution
  3. optional debug API via `string.char` only (weird hooks poison; missing/normal share good path)
  4. clock monotonic soft (reverse clock poisons; absent/ok share good path)
- `computeInnerAtExpected` mirrors site math for encrypt-side salts/mac.

### Wire-in (`reg-vm-v2` / `vip-soa-runtime` / `vip-mac`)

- Sites emit **after envelope opens**, interleaved in VIP body **before** Tide/Weave open.
- Env-fp still runs; effective salt mix = `envFp ^ iat`.
- VIP mac: Coil stores **unmixed** seed/salt; runtime folds `_IAT` after Coil open.
- Phase 22 preserved: outer surface stays clean (`outerAT=0`). Log: `innerAT=1`.

## Spoof resistance (summary)

| Attack | Result |
|--------|--------|
| NOP entire IAT sites | `_IAT` stays 0 → wrong Weave/Tide/mac |
| Force `_IAT=expected` without env | Need the build-unique expected; still must match bit32/shape probes if sites partially remain |
| Patch bit32 to lie | Contribution ≠ expected → garbage keys |
| Outer cleartext AT search | No islands (Phase 22); probes only in ciphertext VIP body |

## Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| Outer `gethook\|getinfo\|sethook\|context_type\|httplog\|sandbox\|0xAA,0x55\|type\(type\)\|type\(pcall\)` | **0** |
| Outer `debug` identifier | **0** (inner uses string.char + encrypted body) |
| `innerAT=1` / `outerAT=0` in build log | yes |
| `lua5.4` `loadfile` | **parse OK** |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |

Artifacts refreshed:

- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Files touched

- `src/vm/inner-at.ts` (new)
- `src/vm/reg-vm-v2.ts`
- `src/vm/vip-mac.ts`
- `src/vm/vip-soa-runtime.ts`
- `V2_PHASE23_NOTES.md`
- `CHANGELOG_V2.md`
