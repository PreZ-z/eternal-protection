# Eternal Protection — Architecture V2 (locked)

**Owner:** Skid (lead architect)  
**Date:** 2026-09-09  
**Status:** LOCKED — implement against this; do not re-open without evidence

## Goal

Professional Luau protection: **high protection × low runtime overhead × small output × high stability**.  
Deobfuscation should be *practically intractable* at product scale (not “mathematically impossible”).

## Non-goals

- Feature count / research museum
- Matching README marketing that code never shipped
- Dual stack+register product lines
- Cosmetic SoA that rematerializes to AoS

## Product spine (single)

```
Luau source
  → Lexer → Parser → AST
  → Passes: renameLocals (always)
  → RegCompiler → RegOp bytecode [op,A,B,C] + K + protos
  → Protect pipeline (profile-driven)
  → Self-contained Luau output
```

**Stack VM (`Compiler.ts` / `vm-gen.ts`) = BANNED for product.** User hard constraint 2026-09-09: never ship or default to stack VM. Quarantine under `src/legacy/stack-vm/` then delete from protect path. Only custom **register** ISA and/or a **special high-level bytecode** custom VM (ESB + VIP SoA). Continuous research feeds this ISA/runtime — do not freeze on first design.

## Custom ISA (ours — keep & harden)

- **RegOp** remains the semantic ISA (not Lua 5.1 opcodes).
- Fusion superops stay (only-used handlers).
- **Max encoding = ESB** (`elite-isa.ts`): build-unique field layout, opcode never in low 8 bits, delta-XOR chain.
- Lite/Standard may use shuffled flat words + IP-ROT only (cheaper).

## VIP SoA runtime (max default — REAL)

Interpreter model:
- Parallel arrays `O[], A[], B[], C[]` (and optional aux)
- `vip` program counter; handlers read `O[vip]` etc.
- **No rematerialize-to-flat** before the main loop
- Dispatch on Hostile/Standard-max: **binary-tree over used opcodes** (IronBrew-class)
- Unique-VM body variants: opt-in on Hostile only (size cost)

Wire `luraph-class-vm.ts` (or successor `src/vm/vip-soa-runtime.ts`) as the real max runner. Delete expand-to-flat path from max.

## Encryption layers (ordered, earn their keep)

| # | Layer | Lite | Standard | Hostile |
|---|-------|------|----------|---------|
| 1 | Opcode shuffle + argPerm | ✓ | ✓ | ✓ |
| 2 | IP-keyed ROT on fields | ✓ | ✓ | ✓ |
| 3 | ESB pack | — | — | ✓ |
| 4 | Constants: XOR | ✓ | — | — |
| 4b | Constants: Lattice 2-layer | — | ✓ | — |
| 4c | Constants: Lattice 4-layer | — | — | ✓ |
| 5 | Outer blob (ARX+base85)+bootstrap | — | — | opt |
| 6 | Thin method-table surface | — | — (no wrap) | thin (~20 decoys) |

Default Hostile = **Eternal ARX runtime envelope** (decrypt → load/loadstring) + one-line anti-beautify ship form (Phase 8). Opt out with `outerBlob: false` / `EP_NO_BLOB=1` for native VIP source (still one-lined). Inner VIP uses Lattice-4 + encodeSoaStreams; outer is Eternal ARX only (no AES/ChaCha).

## Control flow

- **Do not** run AST ControlFlowScrambler on VM path (weak opaques, size blowup).
- Bytecode CFF: Standard optional; Hostile off by default (stability) unless profile `cff: true`.
- Handler opaque gates: Hostile only, measured.

## Anti-tamper / anti-analysis

**Always-on (cheap, high signal):** isC on print/type/tostring, httplog2/sandbox source names, bit32 existence, soft timing extreme reversal — fail-closed.

**Hostile optional:** curated AT subset (not “200 templates”); no false-positive checksum vs shuffled code unless integrity model is redesigned.

**Cut from default:** 84KB anti-debug library prefix, 90 Luraph decoys, unused emitAntiHookSuite/DumperSuite duplicates.

## ProtectionProfile (API product)

```ts
type ProtectionTier = "lite" | "standard" | "hostile";

interface ProtectionProfile {
  tier: ProtectionTier;
  seed?: number;
  outerBlob?: boolean;      // Hostile only (default true — Eternal ARX envelope)
  cff?: boolean;            // default false
  uniqueHandlers?: boolean; // Hostile default true
  decoyCount?: number;      // default: lite 0, standard 0, hostile 20
}
```

Env `EP_*` = engineering overrides only; not customer API.

## Mutation / poly IR

- Self-mod (`doMut`) belongs on **Hostile**, designed with restore — not on Standard/normal.
- `EP_POLY` research stays behind flag until golden tests pass with mutation.

## Entry points (unified)

- Package export: `protect(source, profile)` → string
- CLI: `eternal protect input.lua -o out.lua --tier hostile`
- API server defaults: `register` spine, `standard` tier (safe default); Hostile explicit
- Drop dual defaults between server/api-entry

## Testing (non-negotiable)

Golden roundtrips for each tier: arith, locals, tables, closures/upvalues, pcall, numeric for, generic for, strings, vararg, namecall.  
CI size budget: Standard output ≤ N× source (Phase 13: N=549; see `scripts/size-budget.mjs`).

## Migration

1. Land V2 modules beside old; `protect()` uses V2.
2. Move stack path to `legacy/`.
3. Delete dead imports; rename `lzma.ts` → `blob-cipher.ts`.
4. Rewrite README to match shipped behavior only.

## Success metric

A skilled reverse engineer with a generic Luau deobfuscator cannot recover readable control flow + string table from Hostile output without a dedicated Eternal lifter — and that lifter must break on per-build ESB layout + VIP SoA + Lattice without re-analysis per build.


## Research mandate

Continuously study (and fold into V2 when evidence beats current design):
- Luraph / IronBrew2 / Prometheus / Synapse VM public reverse notes
- Custom virtual ISA + diversified encoding (VIP/SoA, handler tables, binary-tree dispatch)
- Luau/`bit32` constraints for crypto and MBA
- Anti-devirtualization: per-build layout, opaque predicates that survive constant folding, anti-lifter decoys that earn their size
Log findings in `docs/research/` with date + decision impact (adopt / defer / reject).
