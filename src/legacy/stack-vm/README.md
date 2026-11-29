# Legacy Stack VM (quarantined)

**BANNED from product path.** Do not import from `protect()`, V2 CLI, or default API.

Moved from `src/vm/` in Phase 2 (2026-09-09). Stack ISA (`Op`) still lives in `src/vm/bytecode.ts` alongside RegOp for type compatibility — only these emitters/runners are quarantined:

- `Compiler.ts` — AST → stack bytecode
- `vm-gen.ts` — stack VM Luau emitter
- `vm-runner.ts` — Node stack interpreter (tests)

Use `protect()` / `generateRegVMV2` / RegCompiler instead.
