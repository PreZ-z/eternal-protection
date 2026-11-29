# Eternal Protection V2 — core

- `ProtectionProfile.ts` — tiers + `resolveProfile`
- `protect.ts` — unified `protect(source, profile)` entry (RegOp only)

Stack VM (`Compiler.ts` / `vm-gen.ts`) is quarantined under `src/legacy/stack-vm/` and is **not** used by `protect()` or the V2 CLI.
