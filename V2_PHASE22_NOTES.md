# V2 Phase 22 — Invisible outer AT (crypto-only integrity)

**Date:** 2026-09-09 (Europe/Istanbul)  
**Constraint:** NEVER use stack VM. Hostile live path = VIP+=1 SoA + Eternal crypto only. No AES/ChaCha. No fixed fail strings. One-line Hostile. Size irrelevant.

## Goal

Anti-tamper must be **unreachable / unfindable / invisible**. REs must not see AT islands they can NOP/spoof on the outer cleartext surface.

**Strategy:** Delete outer cleartext AT probes entirely. Protection = wrong env → wrong keys → garbage decrypt / VIP mac fail (env-fingerprint → Weave/Tide salts). No outer `Wf=` bit32 probe blocks, no `type(type)`/`type(pcall)` gates in surface FSM, no `nlProbe` (debug.getinfo newline budget), no `debug` global in outer bootstrap, no obvious `while true do end` AT islands on the **outer** surface (poly fail inside encrypted VIP body remains OK).

## Changes

### 1. `luraph-surface.ts`
- Removed stealth/semantic AT function body (`bit32.bxor(0xAA,0x55)` sequential self-tests, `type(type)~="function"`).
- Surface Entry is **dispatch-only**: `i:mRun(...)` — no FSM AT stages, no opaquePred gates.
- `mChk` is an inert `return true` decoy (not a probe suite).
- Decoy poison prefers **silent** fail (`do return end`); removed dedicated `while true do end` decoy kind.

### 2. `eternal-envelope.ts`
- **Gutted `nlProbe`** (string.char-built getinfo/info + `local d=debug` newline budget) from all morph shapes.
- Kept blob **frameCheck** (length / CR-LF) — wrong length still fails decrypt path, not a separate AT speech.
- `maxNewlines` / `nl` boot id deprecated / removed from emission.

### 3. `hardening.ts` / Hostile path
- Documented: Hostile VIP live path **must not** prepend `emitAntiHook*` / `emitAntiDumper*` into outer cleartext.
- `generateHostileVipSoa` already never called those emitters for the outer wrap (legacy / `EP_AT=1` reg-vm-gen only).

### 4. `reg-vm-v2` / opaqueAt
- `opaqueAt` one-shot gates (`emitOpaqueGateSecret` + loop opaque) stay **inside encrypted VIP body** only (envelope ciphertext).
- Log marker: `opaqueAt=vip-enc-only … outerAT=0`.

### 5. Env-fingerprint = sole outer integrity
- Strengthened docs on `env-fingerprint.ts`: fingerprint → Weave/Tide salts is the **only** outer AT by design. Wrong env → garbage keys → decrypt/mac fail. No cleartext islands to NOP.

## Verify (Hostile sample `seed=0xE7E2A101`)

| Assert | Result |
|--------|--------|
| `rg` `gethook\|getinfo\|sethook\|context_type\|httplog\|sandbox\|0xAA,0x55\|type\(type\)\|type\(pcall\)` | **0** |
| `debug` as identifier in outer cleartext | **0** |
| `bit32.bxor(0xAA,0x55)` probe | **0** |
| `Wf=function` bit32 probe pattern | **0** (random `Wf=` identity decoy OK) |
| `string.pack` / `end[A-Za-z_]` glue / outer `0b` | absent (Phase 21) |
| `lua5.4` `loadfile` | **parse OK** |
| `luau-compile --text` | **parse OK** |
| `npm run smoke-protect` | **PASS** |
| `npm run golden-protect` | **PASS** (`failed=0`) |

Artifacts refreshed:
- `/workspace/ep-hi-guys-hostile.lua`
- `/workspace/eternal-protection-v2.zip`

## Success criterion

Outer script has **no AT islands**; only crypto binding (env-fingerprint → key schedule → decrypt/mac). AT is invisible by design.

## Files touched

- `src/vm/luraph-surface.ts`
- `src/vm/eternal-envelope.ts`
- `src/vm/hardening.ts`
- `src/vm/env-fingerprint.ts`
- `src/vm/reg-vm-v2.ts`
- `V2_PHASE22_NOTES.md`
