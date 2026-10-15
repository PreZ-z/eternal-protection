# Eternal Protection

Luau register-VM protection toolkit (TypeScript). Custom **RegOp** ISA → self-contained Luau output. Stack VM is **not** a product path.

[![TypeScript](https://img.shields.io/badge/TypeScript-5.3+-3178C6?style=flat-square&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Node.js](https://img.shields.io/badge/Node.js-18+-339933?style=flat-square&logo=node.js&logoColor=white)](https://nodejs.org/)
[![License](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](./LICENSE)

## Pipeline

```
Luau source → Lexer → Parser → AST
  → renameLocals
  → RegCompiler → RegOp bytecode [op,A,B,C] + K + protos
  → Protect pipeline (tier profile)
  → Self-contained Luau
```

- **Product spine:** custom register ISA only (`RegCompiler` / `reg-vm-v2`).
- **Stack VM** (`Compiler.ts` / `vm-gen.ts`) — quarantined under `src/legacy/stack-vm/`; rejected by CLI/API/UI.
- **Hostile max:** VIP SoA interpreter (`vip+=1` over parallel `O/A/B/C` arrays; no rematerialize-to-flat before dispatch).

See `ARCHITECTURE_V2.md` for the locked design.

## Tiers

| Tier | Interpreter | Constants | Encoding |
|------|-------------|-----------|----------|
| **lite** | Flat RegVM | XOR | Opcode shuffle + IP-keyed field ROT |
| **standard** | Flat RegVM (+ fusion) | **Lattice-2** (ARX + affine) | Shuffle + ROT; no Luraph wrap (Phase 13 slim) |
| **hostile** | **VIP SoA** (binary-tree dispatch) | **Lattice-4** on K strings | VIP field protect + **SoA stream** (`encodeSoaStreams`); optional outer blob |

Hostile crypto is honest: Lattice-4 for string constants, full-int SoA column streams (not 8-bit packed ESB, which would truncate RK). Outer Eternal ARX runtime envelope (`outerBlob`, default **true** on Hostile) + one-line anti-beautify ship form. Phase 10: bootstrap fetches load/loadstring via polymorphic string.char/table.concat + _G (no plaintext xref). No AES/ChaCha.

**Phase 51 (Hostile VIP):** execution-chained per-row ARX (no extract-then-decrypt of the SoA), product-automaton opcode xor (3×8 FSM → 512 slots), data-driven JMP/FOR targets, semantic-drift ADD (4 MBA shapes), distance-split handler fragments, 8-var polynomial MBA, plus 5.x geom/extra inner-AT residues bound into Weave/Tide/mac. See `docs/research/2026-09-16-semantic-reconstruction-resistance.md`.

## Install

```bash
npm install
npm run build
```

## CLI

```bash
# Protect (product entry)
npm run protect -- --tier lite|standard|hostile [-o out.lua] input.lua

# Default tier is standard
npm run protect -- input.lua -o out.lua
npm run protect -- --tier hostile input.lua -o out.lua
```

Legacy helpers: `npm run lex`, `npm run parse`, `npm run obfuscate` (AST / diagnostics; obfuscate rejects `--vm` stack).

## Programmatic API

```typescript
import { protect, type ProtectionProfile } from "eternal-protection";

const out = protect(source, { tier: "hostile", seed: 42 });
// or: protect(source, "standard")
```

```ts
type ProtectionTier = "lite" | "standard" | "hostile";

interface ProtectionProfile {
  tier: ProtectionTier;
  seed?: number;
  outerBlob?: boolean;      // Hostile only (default true — Eternal ARX envelope)
  cff?: boolean;            // default false
  uniqueHandlers?: boolean; // Hostile default true
  decoyCount?: number;      // lite 0 / standard 0 / hostile 20
}
```

## Web UI / HTTP API

```bash
node dist/server.js   # http://localhost:3000
```

UI uses **protect tiers** only (no stack VM).

### `POST /api/obfuscate`

```json
{
  "code": "print(1+2)",
  "options": { "tier": "standard", "seed": 1 }
}
```

| Option | Default | Notes |
|--------|---------|--------|
| `tier` | `"standard"` | `"lite"` \| `"standard"` \| `"hostile"` → `protect()` |
| `seed` | random | Optional reproducibility |
| `vmType` | — | `"stack"` **rejected**; `"none"` = AST rename/print only |

### `POST /api/validate`

```json
{ "code": "local x = 1" }
```

## Project layout

```
src/
  core/          protect() + ProtectionProfile
  vm/            RegCompiler, reg-vm-v2, vip-soa-runtime, elite-isa
  legacy/stack-vm/   quarantined (do not ship)
  cli/protect.ts
  server.ts / api-entry.ts
public/          tier-based UI
scripts/         smoke-protect, golden-protect, size-budget, vip-sim
```

## Testing

```bash
npm run smoke-protect
npm run golden-protect
npm run size-budget
```

Goldens cover arith, locals, tables, closures/upvalues, pcall, numeric/generic for, strings, namecall across tiers. Hostile semantic checks use VIP-sim (no Luau binary required in CI).

`size-budget` fails if **Standard** output exceeds **549×** source length on the golden corpus (Phase 13; Hostile exempt).

## Docs

| Doc | Purpose |
|-----|---------|
| `ARCHITECTURE_V2.md` | Locked product architecture |
| `CHANGELOG_V2.md` | Phases 1–4 summary |
| `V2_PHASE*_NOTES.md` | Per-phase engineering notes |

## License

[MIT](./LICENSE)
