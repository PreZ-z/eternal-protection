# Wraithbyte Research 01 — Luau / Lua VM Internals

**Date:** 2026-11-28
**Phase:** 0 (Research only — no implementation)
**Scope:** Luau compiler + VM internals, bytecode format, Lua 5.1/5.4/Luau differences, sandbox constraints relevant to a custom protection VM.

> Sourcing note: `luau.org` and its GitHub-pages mirror were unreachable from this session's network sandbox (ENOTFOUND — hosts must be added to the session's allowed network domains). The authoritative `Bytecode.h` header was read directly from `raw.githubusercontent.com`; compatibility details are corroborated from Luau docs surfaced in search snippets, Roblox Creator Docs, and the Lua reference manuals. Points that could not be fetched from a primary page are flagged **[verify]**.

---

## 1. Luau Compiler Architecture

Luau is Roblox's Lua dialect, derived from **Lua 5.1** but with an entirely rewritten compiler, VM, and a gradual type checker. The runtime toolchain is a classic multi-stage pipeline:

```
source (.luau) → Lexer → Parser → AST → [type checking / analysis] → Compiler (bytecode backend) → Luau bytecode → VM (luau_load → interpret)
```

Key architectural facts:

- **Multi-pass, not single-pass.** Unlike reference Lua (whose `lparser.c` emits bytecode directly during parsing in one pass) and unlike LuaJIT, Luau parses the full source into an AST first, then runs analysis/optimization passes over that tree before a separate backend emits bytecode. This separation is what enables its optimizer.
- **Optimization levels.** `-O0/-O1/-O2`. `-O2` enables more aggressive passes (constant folding, inlining of small functions, builtin-call fast paths via `FASTCALL`, import hoisting via `GETIMPORT`, loop unrolling). Optimizations are mostly intra-procedural / per-module; interprocedural work is limited to a single module.
- **Type info is advisory for codegen.** Type annotations are **stripped of semantic enforcement at runtime** (no runtime type errors from annotations) but type information can be serialized into the bytecode (the `typeinfo` stream) and is used to (a) drive optimizations and (b) feed the native code generator (JIT/"Native Code Gen" on supported platforms). The VM itself is dynamically typed.
- **Deployment model.** Roblox compiles Luau to bytecode server-side / at build time and ships **bytecode** to clients (clients do not generally recompile source). This is a community-reported deployment detail, not a formal spec claim **[verify]**, but it matters: the attacker's starting artifact is often bytecode, not source.
- **Open source.** The compiler, VM, type checker, and CLI (`luau`, `luau-compile`, `luau-analyze`) live in the `luau-lang/luau` repo (CMake build). `luau-compile --binary`/disassembly options exist for inspecting output.

**Contrast with reference Lua / LuaJIT:**
- Reference Lua 5.x: single-pass compiler, register VM, 32-bit instructions.
- LuaJIT: tracing JIT with its own bytecode + IR.
- Luau: AST → optimizing bytecode compiler → register VM + optional native codegen; its own bytecode format **incompatible** with stock `luac` output.

---

## 2. VM Model (register-based)

Luau, like Lua 5.x, is a **register-based** VM (not stack-based like the JVM/CPython). "Registers" are slots in the current function's stack frame window:

- Each call frame exposes a contiguous window of registers `R0..R(n-1)`. Instruction operand `A` is almost always the destination register.
- Registers hold `TValue`s (tagged values). Function arguments arrive in the first registers; locals and temporaries are allocated to registers by the compiler.
- **Constants** are not registers — they live in a per-function constant table `K[]` and are referenced by index (e.g. `LOADK`, `GETIMPORT`, `*KS` opcodes).
- **Upvalues** are a separate indexed space per closure (`GETUPVAL`/`SETUPVAL`), captured from an enclosing frame's registers or upvalues.
- **Globals** are sugar over the environment table, accessed via `GETGLOBAL`/`SETGLOBAL`/`GETIMPORT`.

Per-function limits (Luau, from `Bytecode.h`):
- Registers: **0–254** (`R255` reserved; 255 = "no register" sentinel).
- Upvalues: **0–199** (200 total; raised from 60 in Lua 5.1).
- Constants: **0 .. 2^23−1** per proto.
- Child protos (nested closures): **0 .. 2^15−1**.
- Jump range: **−2^23 .. 2^23** in instruction-word units.

---

## 3. Bytecode / Instruction Encoding

Source of truth: `Common/include/Luau/Bytecode.h` (version TARGET = 14).

### 3.1 Instruction word layout
Each instruction is one or more **32-bit words**. The **opcode is the least-significant byte** of the first word. Encoding length is **static per opcode**, so an instruction's size is known from its opcode alone.

Three operand forms for the first word:

| Form | Layout | Typical use |
|------|--------|-------------|
| **ABC** | op[0:8], A[8:16], B[16:24], C[24:32] — three 8-bit operands | register ops, arithmetic, CALL, table ops |
| **AD**  | op[0:8], A[8:16], D[16:32] signed 16-bit | load-constant, jumps (D = const index or jump offset) |
| **E**   | op[0:8], E[8:32] signed 24-bit | long jumps, coverage counters |

- **AUX word:** many opcodes append a second fixed 32-bit word (`AUX`) carrying an extra index/count. Length is still static per opcode (the compiler/VM know whether an op has AUX). `NEWCLOSURE` is the stated exception where the trailing length is not fixed (followed by a variable number of `CAPTURE` ops).
- For AUX-bearing jump ops, the AUX word counts toward the jump offset accounting.

### 3.2 Opcode set (by form)
Representative opcodes (the full set is larger; this covers what a custom ISA must map):

**Loads / moves (AD / ABC):** `LOADNIL`, `LOADB` (bool, with optional skip), `LOADN` (small int immediate in D), `LOADK` (K via D, 0..32767), `LOADKX` (K via AUX for large tables), `MOVE`.

**Globals / imports (ABC+AUX / AD+AUX):** `GETGLOBAL`, `SETGLOBAL`, `GETIMPORT` (resolves a dotted import path cached as a constant — e.g. `game.Workspace`), `GETVARARGS`, `PREPVARARGS`.

**Table ops (ABC / ABC+AUX):**
- `GETTABLE` — `R[A] = R[B][R[C]]` (key in register C).
- `SETTABLE` — `R[B][R[C]] = R[A]`.
- `GETTABLEN`/`SETTABLEN` — integer key, C = index−1 for keys 1..256.
- `GETTABLEKS`/`SETTABLEKS` — string key from constant (AUX = const index; AUX also carries an inline-cache slot in high bits).
- `NEWTABLE` (AUX = array size hint), `DUPTABLE` (template table constant), `SETLIST` (bulk array init).
- `NAMECALL` — method-call lookup `obj:method(...)` (AUX = method name const), feeding directly into a following `CALL`.

**Upvalues / closures (ABC / AD):**
- `GETUPVAL`, `SETUPVAL`, `CLOSEUPVALS` (close upvalues at/above register A).
- `NEWCLOSURE` (child proto by index), `DUPCLOSURE` (closure from a constant), each followed by one `CAPTURE` per upvalue.
- `CAPTURE` — A selects `VAL` / `REF` / `UPVAL`; B = source register or upvalue index. Valid **only** immediately after NEW/DUP closure.

**Calls (ABC / ABC+AUX):**
- `CALL` — A = function register (args follow in A+1..). B = argcount+1 (0 = MULTRET/varargs). C = nresults+1 (0 = MULTRET).
- `RETURN` — A = first result register, B = count+1 (0 = MULTRET).
- `FASTCALL`/`FASTCALL1`/`FASTCALL2`/`FASTCALL2K`/`FASTCALL3` — builtin fast paths. `FASTCALL` must be followed by `GETIMPORT`/`MOVE`/`GETUPVAL` then `CALL`; if the inlined builtin succeeds, the VM skips those and the CALL.

**Arithmetic / logic (ABC):** `ADD SUB MUL DIV MOD POW` and K-variants (`ADDK`…`POWK`), `IDIV`/`IDIVK` (floor division `//`), `SUBRK`/`DIVRK` (reversed-operand K forms), `AND OR ANDK ORK`, `CONCAT`, unary `NOT MINUS LENGTH`. K-form constant indices for these are limited to **0..255**.

**Branches / comparisons (AD / AD+AUX / E):**
- `JUMP`, `JUMPBACK`, `JUMPX` (24-bit, E form), `JUMPIF`, `JUMPIFNOT`.
- `JUMPIFEQ/LE/LT` + `NOT`-variants: compare R[A] with a register named in AUX. **Quirk:** D offset of 1 means "next instruction" for these (other jumps use 0).
- `JUMPXEQKNIL/KB/KN/KS`: compare R[A] against a constant (bool in AUX bit0; number/string = const index in low 24 bits; high bit of AUX is a NOT flag).

**Loops (AD / AD+AUX):**
- Numeric for: `FORNPREP` / `FORNLOOP`. Register layout `[limit, step, index, variable]`; limit & step immutable, index hidden from user code. `FORNPREP` skips the loop when the first iteration shouldn't run. D = branch offset.
- Generic for: `FORGPREP` (+ `FORGPREP_NEXT` / `FORGPREP_INEXT` specializations for `next`/`ipairs`). Register layout `[generator, state, index, vars...]`. `FORGLOOP` calls `generator(state, index)`; AUX low byte = variable count (1..255), high bit selects ipairs-style fast path.

**Misc:** `NOP`, `BREAK` (debugger breakpoint), `COVERAGE` (E, saturating 24-bit hit counter), `CMPPROTO`, plus experimental class ops (`NEWCLASS`, `CONSTRUCT`, `FINCONSTRUCT`, `GETPRIVATEFIELD`, `SETPRIVATEFIELD`, userdata `GETUDATAKS`/`SETUDATAKS`/`NAMECALLUDATA`) that only appear under experimental bytecode version 100.

### 3.3 Bytecode container (proto / constants)
- **Versioning:** runtime accepts bytecode versions **3..14**; compiler targets **14**. Type-info stream versions 1..3 (target 3). Experimental "classes" = version 100.
- **Constant tags:** `NIL(0)`, `BOOLEAN`, `NUMBER`, `STRING`, `IMPORT`, `TABLE`, `CLOSURE`, `VECTOR`, `TABLE_WITH_CONSTANTS`, `INTEGER_DEPRECATED`, `CLASS_SHAPE`, `VECTORD`. Note `VECTOR` is a first-class constant tag — Luau has a native 3/4-wide float vector type absent from stock Lua.
- **Proto (function prototype) fields** (partial, from header comments): `linedefined`, `flags` (`LPF_*` bitmask: native module, native cold, inlinable, uses-export…), code array, constant table `K[]`, child-proto table, upvalue count, `typeinfo`, debug line/local tables, and a serialized per-proto "cost" model (size-prefixed, added in bytecode v12).
- **Module layout (`luau_load` input):** header = version byte (+ types-version byte in modern versions), a **string table** (all interned strings for the module), then the proto array, then the index of the main proto. Protos reference strings/child-protos by index. (Exact field order per version is in `lvmload.cpp`; summarized here **[verify against lvmload.cpp for a given version]**.)

---

## 4. Lua 5.1 vs Lua 5.4 vs Luau

Luau's baseline is **Lua 5.1 semantics** plus selected later features, minus things rejected for sandboxing or design reasons. It is explicitly **not a superset** of 5.2/5.3/5.4.

### 4.1 Numbers / arithmetic
- **Lua 5.1:** single `number` type = IEEE-754 **double**. No integer subtype. No `//`. Bit ops only via external libs.
- **Lua 5.3/5.4:** dual number subtype — **64-bit integer** and double; integer/float distinction is observable; `//` floor div, `%`, bitwise operators `& | ~ << >>` on integers; `math.type`, `math.maxinteger`.
- **Luau:** **single `number` type = double** (no 64-bit integer subtype), by deliberate design (performance + consistency). Integers exact up to **2^53**. Has `//` floor division (opcodes `IDIV`/`IDIVK`) returning a double. Does **not** adopt Lua 5.3 integer bitwise *operators*; uses the **`bit32`** library instead (see §5). Also adds a native **vector** number-like type.

### 4.2 Syntax features
| Feature | Lua 5.1 | Lua 5.4 | Luau |
|---|---|---|---|
| `continue` | no | no (uses `goto`) | **yes** (compiler-level, no goto) |
| `goto`/labels | no | yes | **no** (rejected: unstructured control flow) |
| Compound assignment `+= -= *= /= //= %= ^= ..=` | no | no | **yes** |
| String interpolation `` `...{x}...` `` | no | no | **yes** |
| Type annotations / generics | no | no | **yes** (stripped at runtime) |
| Bitwise operators `& \| ~ << >>` | no | yes (5.3+) | **no** (use `bit32`) |
| Integer division `//` | no | yes | **yes** |
| `<const>` / `<close>` attributes | no | yes | no **[verify]** |
| `_ENV` first-class environment | no | yes (5.2+) | **no** (keeps 5.1 `getfenv`/`setfenv` model, both deprecated) |

### 4.3 Standard library deltas
- **Kept/added from later Lua:** `string.pack` / `string.unpack` / `string.packsize` (from 5.3, implemented in Luau with portability tweaks), full **`utf8`** library, `table.move`, `table.pack`/`unpack`, `select('#', ...)`, `bit32`.
- **Rejected/removed:** `goto`, `_ENV`, `string.dump` (removed — bytecode exfiltration / sandbox), the `io` library (removed entirely — file access), the `package`/`require`-of-native-modules machinery (removed — native loading; Roblox provides its own `require` by instance), `os.execute`/`os.exit` and most of `os` (see §5).

---

## 5. Sandbox & Runtime Constraints (Roblox / Luau)

These bound what a custom protection VM can rely on at runtime.

### 5.1 Code loading
- **`loadstring` / `load`:** Disabled by default in the Roblox sandbox. `loadstring` can be re-enabled via a server setting (`ServerScriptService.LoadStringEnabled`) but Roblox strongly discourages it and it is unavailable on the client by default. **Implication:** a VM that depends on `loadstring` to materialize a payload is fragile/unavailable in the common case — a custom interpreter must run as ordinary Luau functions/closures, not by eval'ing source at runtime.
- **`string.dump`:** removed — cannot serialize a function back to bytecode at runtime.

### 5.2 Libraries present vs absent
- **Absent:** `io` (removed), `package`/native module loading (removed), `os.execute`/`os.exit`/`os.getenv`/`os.remove`/`os.tmpname` (not available).
- **Present (restricted):** `os` keeps time-only functions — `os.time`, `os.clock`, `os.date`, `os.difftime` **[verify exact set in Roblox docs]**. `math`, `string`, `table`, `coroutine`, `utf8`, `bit32`, `string.pack/unpack` are available.
- **`getfenv`/`setfenv`:** still present but **deprecated**; Luau docs note they hinder isolation and defeat some optimizations (their mere presence in a script can force the compiler into a slower, deoptimized path for that function). **Implication:** environment-manipulation tricks are available but costly and discouraged, and may be removed/penalized.
- **Roblox capability system:** scripts run under a capabilities model; certain APIs gated by context (server/client/plugin/command-bar).

### 5.3 `bit32` semantics (critical for obfuscation)
- `bit32` operates on **unsigned 32-bit integers**. Inputs are truncated to 32 bits; results are normalized to `[0, 2^32−1]`.
- Functions: `band bor bxor bnot lshift rshift arshift lrotate rrotate btest extract replace countlz countrz`.
- Shifts by ≥32 yield 0 (logical); `arshift` is arithmetic (sign-filling) for the shift semantics; rotates are modulo 32.
- Because the underlying storage is a **double**, all bit32 math is exact (values < 2^32 fit in 53-bit mantissa) — but any intermediate that must exceed 2^32 **cannot** be represented as a native integer; you must stay within 32-bit lanes or decompose into hi/lo words.
- **Implication for a custom ISA:** 32-bit word arithmetic (XOR/rotate/mask opcode encryption, VM instruction decoding) is fast and exact via `bit32`. But there is **no 64-bit integer** — 64-bit operations (hashing, wide constants) must be emulated with paired 32-bit words. Avoid relying on integer wraparound semantics that Lua 5.3 would give; Luau numbers are doubles.

### 5.4 Number precision
- All numeric values are doubles → exact integers to **2^53**, 53-bit mantissa. Beyond 2^53, integer identity breaks (adjacent integers become unrepresentable). A custom VM's "integers" (PCs, register indices, opcodes) are safely exact; cryptographic-width constants are not.
- Floor division `//` and `%` follow Lua float semantics (result sign follows divisor for `%`).

---

## 6. Implications for Wraithbyte (custom protection VM design)

- **Target bytecode, not source.** The protectable artifact in Roblox is typically compiled Luau bytecode (string table + protos + constants). A lifter must parse the versioned container (`luau_load` format, versions 3–14) — plan for **version drift**; pin a supported range and detect the header version byte.
- **Map a register ISA, not a stack ISA.** Any custom VM/IR should model Luau's register-window + constant-table + upvalue-space layout. The ABC/AD/E encoding (opcode in low byte, static per-op length, optional AUX word) is a clean template for a custom instruction format and is cheap to decode with `bit32`.
- **Opcode coverage checklist.** A faithful interpreter/devirtualizer must handle: loads (`LOADK/LOADN/LOADB/LOADNIL`), moves, globals/imports (`GETIMPORT` resolves dotted paths — a useful semantic anchor), all table forms incl. `GETTABLEKS`/`NAMECALL` (method dispatch), closures+`CAPTURE` semantics, `CALL`/`RETURN` MULTRET conventions, `FASTCALL*` builtin fast-paths, both loop families (`FORNPREP/LOOP`, `FORGPREP*/FORGLOOP`), and the jump/compare family (mind the "+1 offset" quirk on `JUMPIF*EQ` AUX compares).
- **Use `bit32` as the arithmetic substrate.** Instruction decryption, handler-dispatch scrambling, constant-pool XOR, and VIP (virtual instruction pointer) math should live in 32-bit lanes. It is exact and the fastest integer-ish path available. **Never assume 64-bit integers** — emulate wide values as hi/lo 32-bit pairs.
- **Do not depend on `loadstring`/`load`/`string.dump`.** The obfuscated payload must execute as native Luau closures/data, not runtime-eval'd source. This is the single biggest sandbox constraint: the VM interpreter itself must be shippable as ordinary (ideally itself-obfuscated) Luau.
- **Mind `getfenv`/`setfenv` deoptimization.** They work but (a) are deprecated and (b) force the compiler to deoptimize any function that references them. Prefer explicit upvalue capture / closure tables for environment hiding over `*fenv`.
- **Exploit Luau-only surface where helpful, cautiously.** Native `vector` constants, `string.pack`/`unpack` (compact constant blobs / serialization), and the import-cache mechanism are Luau-specific levers. But experimental opcodes (class ops, bytecode v100) are unstable — do not emit or require them.
- **Account for Native Code Gen.** On platforms with native codegen, proto `flags` and `typeinfo` influence compilation. A protection layer that rewrites bytecode should either strip/normalize typeinfo or keep it consistent to avoid breaking native compilation or tripping validation.
- **No integer wrap tricks.** Protection schemes ported from Lua 5.3/5.4 (integer overflow, `~`/`<<` operators, `math.maxinteger`) will not behave the same; rebuild them on `bit32` + double semantics.

---

## 7. Open Questions / Gaps (to close in later phases)

- Exact `luau_load` container field order per bytecode version (read `lvmload.cpp` / `BytecodeBuilder.cpp` directly). **[verify]**
- Precise current Roblox-available subset of `os.*` and any additional gated globals under the capabilities system. **[verify in create.roblox.com]**
- Whether `<const>`/`<close>` attributes or any `_ENV` affordance exist in current Luau. **[verify on live luau.org/compatibility — blocked this session]**
- Native Code Gen (`@native`) interaction with rewritten/obfuscated bytecode and typeinfo requirements.
- Client vs server bytecode delivery specifics (community-reported, not formally sourced here).

---

## Sources

Primary / authoritative:
- Luau bytecode header (opcodes, encodings, limits, versions): https://raw.githubusercontent.com/luau-lang/luau/master/Common/include/Luau/Bytecode.h
- Luau project & source (compiler/VM/typechecker): https://github.com/luau-lang/luau
- Luau "How we make Luau fast" (pipeline, optimizer, register VM): https://luau.org/performance *(unreachable this session; cited from search snippets)*
- Luau "Why Luau" (multi-pass compiler rationale): https://luau.org/why *(unreachable this session)*
- Luau compatibility (features kept/rejected, numbers, bit32, string.pack, utf8, goto): https://luau.org/compatibility *(unreachable this session; corroborated via search snippets)*
- Luau sandbox doc (io/package removed, getfenv/setfenv isolation issues): https://luau.org/sandbox *(unreachable this session)*
- Luau RFC — string.pack/unpack/packsize: https://rfcs.luau.org/function-string-pack-unpack.html
- Roblox Creator Docs — Lua globals (loadstring disabled by default): https://create.roblox.com/docs/reference/engine/globals/LuaGlobals
- Roblox Creator Docs — Script capabilities: https://create.roblox.com/docs/en-us/scripting/capabilities
- Lua 5.3 bytecode reference (background, encoding contrast): https://the-ravi-programming-language.readthedocs.io/en/latest/lua_bytecode_reference.html
- Lua 5.3 `lopcodes.c` (reference encoding): https://lua.org/source/5.3/lopcodes.c.html

Secondary / community (context, treat as unverified):
- Roblox DevForum — "Luau Bytecode EXPLAINED": https://devforum.roblox.com/t/luau-bytecode-explained-how-to-read-debug-and-optimize-like-a-hacker/3941941
- Roblox DevForum — "Luau Internals 101": https://devforum.roblox.com/t/luau-internals-101/3244837/1
- Roblox corp newsroom — "Optimizing Lua C interoperability" (register VM): https://corp.roblox.com/newsroom/2017/05/optimizing-lua-c-interoperability
- Luau origins and evolution: https://luau.org/news/2022-11-04-luau-origins-and-evolution/
- `rilua` comparison notes (limits deltas vs Lua 5.1): https://docs.rs/crate/rilua/0.1.21/source/docs/src/comparison.md
