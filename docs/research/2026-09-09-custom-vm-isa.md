# Custom VM ISA & Hard-to-Devirtualize Protection

**Date:** 2026-09-09 (Europe/Istanbul)  
**Audience:** Eternal Protection V2 (ESB + VIP SoA + RegOp)  
**Scope:** Public technical sources only — birk.blog, ferib.dev, IronBrew2 public docs/concepts, Prometheus Vmify, academic VM obfuscation. **No private Luraph source.**  
**Decision log:** adopt / defer / reject for V2 spine

---

## Sources (cited)

| ID | Source | URL |
|----|--------|-----|
| B1 | birk.blog — Lua Virtualization Part 1 (Lua VM internals) | https://birk.blog/lua_virtualization_part_1/ |
| B2 | birk.blog — Part 2 (obfuscation techniques) | https://birk.blog/lua_virtualization_part_2/ |
| B3 | birk.blog — Part 3 (Luraph structure, VIP loop, SoA fields) | https://birk.blog/lua_virtualization_part_3/ |
| B4 | birk.blog — Part 4 (Deserialization VM, REG_* SoA, register shuffle) | https://birk.blog/lua_virtualization_part_4/ |
| B5 | birk.blog — Part 5 (polymorphic IR, intercept Real VM) | https://birk.blog/lua_virtualization_part_5/ |
| F1 | ferib.dev — Lua Devirtualization Part 1 | https://ferib.dev/blog/lua-devirtualization-part-1-introduction/ |
| F3 | ferib.dev — Part 3 (Luraph unpack + lift; 1:1 Lua ISA weakness) | https://ferib.dev/blog/lua-devirtualization-part-3-devirtualizing-luraph/ |
| IB-VM | IronBrew 2 — VM Architecture (public docs) | https://www.mintlify.com/pw4k/ironbrew-2/concepts/vm-architecture |
| IB-OB | IronBrew 2 — Obfuscation Techniques | https://www.mintlify.com/pw4k/ironbrew-2/concepts/obfuscation-techniques |
| IB-GEN | IronBrew 2 — Generator API (superops pipeline) | https://www.mintlify.com/pw4k/ironbrew-2/api/generator |
| PM | Prometheus Vmify (DeepWiki) | https://deepwiki.com/prometheus-lua/Prometheus/6.1-vmify |
| PM-STEPS | Prometheus Steps docs | https://levno-710.gitbook.io/prometheus/steps |
| SC | Scrappey Q&A — Lua bytecode virtualization | https://scrappey.com/qa/reverse-engineering/what-is-lua-bytecode-virtualization |
| ACAD | Inspecting VM Diversification Inside Virtualization Obfuscation (SoK) | https://par.nsf.gov/servlets/purl/10624119 |
| REG | The Case for Virtual Register Machines (Ertl/Gregg lineage) | https://mural.maynoothuniversity.ie/id/eprint/10191/1/KC-Case-2003.pdf |
| ROLLES | Unpacking Virtualization Obfuscators (Rolles, WOOT’09) | https://www.usenix.org/legacy/event/woot09/tech/full_papers/rolles.pdf |
| BLAZ | Writing Disassemblers for VM-based Obfuscators (Blazytko) | https://synthesis.to/2021/10/21/vm_based_obfuscation.html |
| PUSHAN | Pushan: Trace-Free Deobfuscation of Virtualization-Obfuscated Binaries | https://jhu066.github.io/files/pushan.pdf |
| XVMP | xVMP: An LLVM-based Code Virtualization Obfuscator | https://yikunh.github.io/publication/xiao-2023-xvmp/xiao-2023-xvmp.pdf |
| OBIO | obfuscator.io — Register-Based VM option | https://obfuscator.io/docs/vm-obfuscation/register-based |

---

## 1. Why register VMs beat stack VMs for obfuscation products

### Semantic density and dispatch cost

- Stock Lua/Luau are **register machines**. A high-level op like `ADD R(A), RK(B), RK(C)` is one dispatch; a stack VM needs push/push/add/store — **more dispatches per original statement** [B1][REG][OBIO].
- Academic/engineering consensus: register format cuts executed instruction count (~35% in classic JVM→register studies) while growing bytecode size; interpreters win because **dispatch (indirect branch) dominates** over extra operand loads [REG][OBIO].
- Product implication: fewer VIP iterations → lower Luau runtime tax for the same protected logic. Matches V2 goal **high protection × low overhead**.

### Analysis hardness (not just speed)

- Stack handlers have **implicit operands** (always TOS±k). Lifters pattern-match “pop,pop,binop,push” cheaply [ACAD].
- Register handlers must name **which virtual registers** are read/written. Operand addressing becomes part of the private encoding surface (permutation, SoA columns, mutations) [ACAD][IB-OB][B4].
- Diversification SoK notes register-based VMs are preferred when analysis difficulty matters; stack designs (e.g. classic VMProtect-style) are simpler to lift by stack-effect reconstruction [ACAD].

### Alignment with host language

- Emulating a register ISA in Luau mirrors native Lua semantics (locals ≈ registers, RK bit, closures/upvalues) [B1][SC]. Stack→register expansion at protect-time is wasted work and a **second IR** attackers can recover by normalizing stack traffic.
- V2 already bans stack product path (`ARCHITECTURE_V2.md`). Public evidence supports that lock: register is both **faster** and **harder to generic-lift**.

### Caveat

- Register bytecode is slightly larger per instruction (explicit A/B/C) [REG][OBIO]. Mitigate with **superops** (fewer words) and **only-used handlers** [IB-VM][IB-OB] — not by reverting to stack.

**Verdict for Eternal:** Register / RegOp is correct product spine. Stack VM = reject for shipping.

---

## 2. Special / high-level bytecode tricks

### 2.1 Superops (fused handlers)

**What:** Collapse a straight-line sequence of virtual ops into **one** handler / one Enum [IB-OB][IB-GEN].

- IronBrew2: **mini** (~5–10) and **mega** (~60–80) super operators; fold into bytecode; skip after JMP/TEST/FOR boundaries [IB-OB].
- Effect: destroys 1:1 map from VIP steps → Lua opcodes; reduces dispatch count (performance *and* reverse cost).
- Deobfuscators that assume “each Enum = one Lua op” fail; they must split fused bodies [F3 weakness of 1:1 Luraph-era ISA].

**Cost:** Handler table / tree size grows with unique sequences; mega superops can bloat output if overused [IB-OB performance notes].

**Eternal:** Keep **fusion superops + only-used handlers** (already in V2). Prefer mini/medium fusion by default; mega only on Hostile with size budget.

### 2.2 SoA vs AoS instruction layout

**AoS (array of structs):** `Inst[vip] = {op, A, B, C}` or packed word — classic IronBrew deserializer shape [IB-VM][F1][F3].

**SoA (structure of arrays):** parallel `Insts[]`, `REG_A[]`, `REG_B[]`, `REG_C[]` indexed by VIP — observed in modern Luraph Real VM dumps [B3][B4][B5].

Why SoA raises cost:

1. **No single “instruction object”** to dump; lifter must reassemble columns [B4][B5].
2. Columns can be **encrypted / keyed differently**, or patched independently (polymorphic IR patches `Insts[i]` and `REG_C[i]` separately) [B5].
3. Handlers read `Stk[REG_B[VIP]] = …` — field names become magic table indices that **change per build** [F1][B4].
4. Rematerializing SoA→AoS before the loop (Eternal’s current max default per arch report) **cancels** most of this gain — cosmetic only.

**Eternal V2 lock:** VIP SoA with **no rematerialize-to-flat** before main loop — confirmed by public Luraph analysis as the real layout attackers fight [B4][B5].

### 2.3 VIP loops

Central pattern across products:

```text
repeat / while true
  Enum = O[VIP]          -- or Inst[VIP][opField]
  -- dispatch Enum → handler
  VIP = VIP + 1          -- or absolute set on JMP
until false
```

[B3][F1][F3][IB-VM]

Hardening variants seen publicly:

- **Nested relational trees** on Enum (`if Enum < x` / `~=` / `not (Enum < y)`) instead of `==` — slows static CFG recovery [F1][B3].
- **Self-modifying / polymorphic IR:** early VIP range patches later opcodes/operands before they execute [B5].
- **Dual VM:** Deserialization VM decrypts → Real VM executes; intercept between them is the practical attack [B3][B4][B5][F3].
- **Non-nested closure dispatch:** Luraph-style exit via `pcall` return codes instead of recursive VM frames [B4].

### 2.4 Private ISA vs shuffled Lua opcodes

| Approach | Example | Deobfuscation cost |
|----------|---------|-------------------|
| **Shuffle only** | IronBrew VOpcode map / early Luraph 1:1 Lua ops [F3][IB-VM] | Medium — once handlers identified, lift to `luac` and unluac [F3] |
| **Private / redesigned ISA** | Prometheus Vmify custom bytecode [PM]; Eternal RegOp; commercial “no public decompiler” claims | High — no stock semantics; must reverse *handlers* as ground truth [SC][PM][XVMP] |
| **Shuffle + private + fusion + mutation** | IB2 mutations + superops [IB-OB] | Highest among public Lua VMs |

Ferib’s key finding: **if the virtual ISA is isomorphic to Lua 5.1, automated lifting wins** after handler ID [F3]. Scrappey/birk: true virtualization means opcodes may **not exist as single Lua ops at all** [SC][B2].

**Eternal:** RegOp as semantic ISA (not Lua opcodes) is correct. Opcode shuffle alone is insufficient — treat it as layer 1 of many [ARCHITECTURE_V2].

### 2.5 Other high-value tricks (public)

- **Register / field permutation per mutation:** IB2 generates 35–50 register-order variants per opcode [IB-OB]; Luraph swaps A/B relative to docs on MUL [B4].
- **Metatable-driven side effects:** arithmetic/`__index` on prototypes triggers hidden VM work [B4] — high complexity, high false-positive risk in Luau sandboxes → use sparingly.
- **Nested / compound VMs:** Deserialization VM + Real VM [B3][B5]; IB nesting in skid forks [B2]; Prometheus Strong = double Vmify [PM].
- **RISC-like explosion vs CISC/superops:** Rolles notes RISC templates turn one host insn into many virtual ones [ROLLES]; for Lua protectors, **CISC/superops** usually better (fewer dispatches in interpreted Luau).

---

## 3. Encoding: field permutation, delta chains, opcode never in byte0

### Field permutation / argPerm

- Per-build shuffle of which word/column holds A vs B vs C [IB-OB mutations][ARCHITECTURE_V2].
- Chunk-step shuffle (order of params / code / constants / protos) and constant-type ID remap [IB-VM][IB-OB].
- Random table keys for opcode/register fields in AoS instruction tables [F1].

**Raises cost:** generic signature scanners and fixed-offset dumpers break per build.  
**Does not raise cost alone:** once the deserializer is symbolically executed or the VIP loop is instrumented, permutation is a one-time map [F3][B5].

### Delta chains / keyed streams

- Eternal ESB: **delta-XOR chain** across instruction words (each word depends on previous) — forces sequential decode; random access / parallel dump without keystream state fails.
- IB2: XOR of bytecode with random primary key [IB-VM]; string XOR tables [IB-OB].
- IP-keyed ROT on fields (Eternal Lite/Standard): cheap; stops naive `string.byte` greps; weak against VIP-trace dumping.

**Raises cost when chained with SoA + private ISA** (must recover key schedule *and* layout).  
**Size-only when:** outer compression (LZW/base36) [IB-OB] — shrinks blob, trivial after unpack breakpoint [F3].

### Opcode never in byte0 / low 8 bits

- Stock Lua packs `POS_OP = 0` (opcode in low 6 bits) [B1][SC]. Every tutorial and tool assumes this.
- Putting Enum in a **middle/high field**, or only in a **separate SoA column `O[vip]`** with operands elsewhere, defeats “first byte = opcode” heuristics and simple frequency analysis on byte0 [XVMP frequency note][ARCHITECTURE_V2 ESB].
- Combine with **affine/permutation of the 32-bit word** so static bit-slicing without the build’s field map yields garbage.

**Eternal ESB:** adopt and keep as Hostile max encoding — this is one of the few encoding choices that specifically targets automated ISA recovery, not just “looks encrypted.”

### Encoding that mostly adds size

- Huge decoy method tables (~90 entries) without semantic binding [arch report].
- Encrypting *all* strings with unique decryptors when a shared Lattice pool suffices [IB-OB modes].
- Double outer blob / redundant nest levels that unpack in one breakpoint [F3][B5].

---

## 4. Dispatch: binary tree vs handler tables vs computed-goto analogues in Luau

### Binary search / relational tree

IronBrew2 generates nested `if Enum <= mid then … else …` — O(log n) and **no dense jump table** in source [IB-VM]. Luraph Real VM uses the same relational-tree style [B3][F1].

Pros for obfuscation:

- Opaque CFG (many predicates, `~=`, `not (Enum < x)`) [F1].
- Harder to rebuild a clean `handlers[op] = fn` map by eye.
- No single table that dumps all handler function refs.

Cons:

- Predictable shape once recognized (“IB2 dispatcher signature”) [B2 notes IB JMP fingerprints].
- Depth grows with opcode cardinality — fusion helps by reducing distinct Enums in hot paths? (actually fusion *adds* Enums; only-used still bounds size).

### Handler tables

```lua
handlers[Enum](Stk, A, B, C)
-- or dual-bank: bank[key][Enum]
```

Pros: simple, fast in Luau (table index).  
Cons: **one table.get** reveals the entire ISA surface to a dumper; dual-bank / unique-VM variants mitigate but still centralize [Eternal unique-vm.ts concept].

Academic note: jump-table / threaded dispatch is a diversification axis [ACAD]; in Luau you approximate threading by **tail-calling next handler** or encoding next Enum inside handler (direct threading analogue) — rare in public Lua protectors, more common in native VMs [PUSHAN].

### Computed-goto analogues in Luau

Luau/Lua have **no computed goto**. Practical analogues:

| Analogue | Mechanism | Notes |
|----------|-----------|-------|
| Relational binary tree | nested if on Enum | IB2 / Luraph default [IB-VM][B3] |
| Table of closures | `H[Enum]()` | fastest; easiest to dump |
| String/namecall dispatch | `obj[name]()` | obscures; still table |
| State-machine CFF around handlers | mini FSM per handler | Eternal `control-flow-elite`; size cost |
| Dual-bank keyed select | `banks[k][Enum]` | unique-vm; Hostile opt |

**V2 choice:** binary-tree over **used** opcodes on Hostile/Standard-max — matches IB-class public art and avoids the “one table dump = full ISA” failure mode. Keep thin method-table **surface** (API wrap) separate from **inner** VIP dispatch [ARCHITECTURE_V2].

---

## 5. What actually raises deobfuscation cost vs what only raises size

### Raises real reverse-engineering cost (priority)

| Technique | Why it hurts attackers | Evidence |
|-----------|------------------------|----------|
| **Private ISA ≠ Lua opcodes** | Cannot lift to unluac; must reverse handlers | [F3][PM][SC] |
| **Superops / fusion** | Breaks 1-op↔1-handler assumption | [IB-OB][IB-GEN] |
| **True VIP SoA (no flatten)** | Multi-array IR; polymorphic patches per column | [B4][B5] |
| **Per-build encoding (ESB / field map / delta chain)** | Lifter must re-derive layout every build | [IB-VM][XVMP][ARCHITECTURE_V2] |
| **Opcode not in low byte + argPerm** | Breaks stock bit layouts & greps | [B1] vs ESB |
| **Handler mutations (register shuffle)** | Pattern match on `Stack[A]=Stack[B]+Stack[C]` fails | [IB-OB][B4] |
| **Intercept-resistant staging** | Dual-VM helps, but if IR is plaintext between stages, one hook wins [B5][F3] — **encrypt Real IR until use / self-mod** | [B5] |
| **Only-used handlers** | Smaller, less fingerprintable ISA subset | [IB-VM] |
| **Constant pool not sitting next to Insts in cleartext** | v14.7-style empty constants in dump | [B5] |

### Mostly size / theater (cut or demote)

| Technique | Why weak | Evidence |
|-----------|----------|----------|
| MBA / `#{…}` constants without VM | Compiler folds or one eval reveals | [B2] |
| `load("\\xxx")` string packing | Trivial | [B2] |
| Massive junk / dead branches | Parsers skip; humans annoyed only | [B2][B3] |
| AST ControlFlowScrambler on VM path | Weak opaques + size; V2 already bans | [ARCHITECTURE_V2] |
| 90+ decoy method names | Surface only; inner VIP untouched | arch report |
| LZW/compress alone | One unpack step | [IB-OB][F3] |
| XOR bytecode with single byte key | Breakpoint after decrypt | [F3][IB-VM] |
| Cosmetic SoA→AoS rematerialize | **Pays size, loses SoA benefit** | V2 non-goal |
| Nested VM that yields clear IR at boundary | Intercept = game over | [B5][F3] |
| Mega anti-debug library prefix | FP risk, size; low ISA cost | V2 cut list |

### Blazytko / Pushan lesson (native VMs, applies to strategy)

Attackers win by: locate VIP → dump handlers → symbolize semantics → disassemble [BLAZ][PUSHAN].  
Defense that matters: **diversify handlers + encoding per build**, avoid stable semantic anchors, make VIP-sensitive CFG reconstruction expensive. Defense that doesn’t: more wrapper bytes around the same liftable IR.

---

## 6. Concrete recommendations for Eternal Protection V2

Context: locked spine = **RegOp + ESB + VIP SoA**; profiles Lite / Standard / Hostile [ARCHITECTURE_V2.md].

### ADOPT (do now — evidence-backed)

1. **Ship real VIP SoA runner (no flatten)** — Wire `vip-soa-runtime.ts` / `luraph-class-vm.ts` as Hostile/max default; delete expand-to-flat on max. Public Luraph work shows SoA columns + VIP are what reverse engineers actually reverse [B4][B5]. Cosmetic SoA is explicitly a V2 non-goal.

2. **ESB as Hostile max encoding** — Build-unique field layout, opcode never in low 8 bits, delta-XOR chain. Directly counters stock Lua bit layout assumptions [B1][SC] and per-build lifters [XVMP]. Keep Lite/Standard on cheaper shuffle + IP-ROT.

3. **RegOp private ISA + fusion superops + only-used handlers** — Ferib: 1:1 Lua ISA loses [F3]. Prometheus/IB2: custom + fusion wins [PM][IB-OB]. Cap mega fusion with a size budget.

4. **Binary-tree dispatch over used opcodes (Hostile / Standard-max)** — IB2-class; avoid single dumpable handler table as inner dispatch [IB-VM][B3]. Table dispatch OK only behind Hostile unique-bank if measured faster *and* keyed.

5. **Constants not recoverable from a single IR intercept** — Lattice multi-layer on Hostile; avoid clear `decrypted_constants` sibling arrays at the Deserialization→Real boundary pattern [B5]. Prefer lazy decode in handlers or VIP-keyed materialization.

### ADOPT (secondary, still high value)

6. **Instruction mutations (register/arg field shuffle variants)** — IB2 35–50 variants model [IB-OB]; bound count for size. Fold only used mutations.

7. **Per-build chunk / constant-type ordering shuffle** — Zero runtime cost [IB-VM].

8. **Self-mod / poly IR on Hostile only** — Luraph polymorphic patches raise static dump cost [B5]; gate behind golden tests (`EP_POLY` → profile `uniqueHandlers` / Hostile). Always pair with restore discipline.

### DEFER

| Item | Rationale |
|------|-----------|
| Full dual-VM (deserialize VM + real VM) | High eng cost; public attackers skip unpack via intercept [B5][F3]. Only worth it if Real IR stays encrypted / self-mod until execute. |
| Metatable-hidden dispatch (`__mod` / proto `__index`) | Effective in Luraph [B4] but fragile under Luau sandbox / type strictness; FP risk. |
| Threaded-code / handler-chaining dispatch | Strong vs central VIP loop detectors [PUSHAN][ACAD]; Luau tailcall limits & readability of generator — research spike first. |
| Mega superops (60–80) | IB supports them [IB-OB]; defer until size budgets measured on real Roblox/executor scripts. |
| Outer ARX+base85 blob as default | Opt-in only (V2); many hosts disallow `load`; doesn’t raise ISA cost if disabled. |
| Nested Vmify (Prometheus Strong) | Double compile = huge size/slow; revisit only if single RegOp layer is being auto-lifted in the wild. |

### REJECT

| Item | Rationale |
|------|-----------|
| **Stack VM product line** | Worse overhead + easier stack-effect lifting [REG][ACAD][OBIO]; user/V2 hard ban. |
| **Shuffled Lua-opcodes-only ISA** | Ferib showed lift-to-luac path [F3]. |
| **AST ControlFlowScrambler on VM path** | Size blowup, weak opaques [ARCHITECTURE_V2][B2]. |
| **Cosmetic SoA rematerialize-to-AoS** | Pays complexity, loses protection [V2 non-goal][B4]. |
| **Mass decoy method tables / 84KB AD prefix as default** | Size theater [V2 cut list]. |
| **Relying on XOR+compress as “encryption”** | Skipped by breakpoint after unpack [F3]. |
| **Pirating / cloning private Luraph source** | Legal/ethical out of scope; learn from *public* reverse writeups only. |

---

## Mapping to V2 modules (implementation checklist)

| V2 piece | Research backing | Action |
|----------|------------------|--------|
| `RegCompiler` / RegOp | Private ISA [PM][F3] | Keep; harden semantics ≠ Lua |
| Fusion pass | Superops [IB-OB] | Keep; profile caps |
| `elite-isa.ts` ESB | Field perm + delta + op placement | Default on Hostile |
| `vip-soa-runtime.ts` | Luraph SoA VIP [B4][B5] | Make real max runner |
| Binary-tree emit | IB2 dispatcher [IB-VM] | Hostile/Standard-max |
| Lattice constants | Avoid clear const dump [B5] | Hostile 4-layer |
| `polymorphic-ir.ts` | Poly IR [B5] | Hostile + tests |
| Stack `vm-gen.ts` | — | Quarantine/delete from protect path |
| Flatten SoA→AoS | Anti-pattern | Delete on max |

---

## Top 5 adopt recommendations (executive)

1. **Real VIP SoA interpreter — never flatten before dispatch.**  
2. **ESB encoding on Hostile (unique layout, opcode ≠ byte0, delta-XOR).**  
3. **Keep RegOp + fusion superops + only-used handlers (private ISA).**  
4. **Binary-tree dispatch over used opcodes for max tiers.**  
5. **Hard constant isolation (Lattice / lazy decode) so IR intercept ≠ plaintext strings.**

---

## Appendix — Threat model reminder

Good obfuscation resists **automation** and raises expert time, not mathematical impossibility [B2]. Success metric remains: generic Luau deobfuscators fail; a dedicated Eternal lifter must be rebuilt per ESB layout + VIP SoA + Lattice [ARCHITECTURE_V2].
