# Wraithbyte — Protection Techniques (Phase 0 Research)

**Date:** 2026-11-28
**Status:** Research only. No implementation. Defensive / IP-protection framing.
**Scope:** Luau code-protection techniques, the public RE record on existing obfuscators, and the deobfuscation threat model that must inform our design.

> Reliability note: the public record on Luau obfuscators is a mix of (a) peer-reviewed / arXiv academic work, (b) a handful of real open-source RE projects (devirtualizers, Prometheus), and (c) a large volume of marketing pages and AI-generated "tutorial" sites (codepal.ai, abacktools.com, vendor blogs) with no verifiable technical accuracy. Throughout, **[V]** marks a claim corroborated by academic or source-available evidence; **[M]** marks a vendor/marketing or low-reliability claim repeated for awareness only.

---

## 1. VM-based (virtualization) obfuscation

### 1.1 What a bytecode interpreter actually protects
Virtualization replaces the original program's control flow with a custom interpreter: the protected code is compiled to a **proprietary bytecode / custom ISA**, and the only control flow visible to an analyst is the interpreter's own fetch-decode-dispatch loop, not the program's logic **[V]**. Stock tooling (`luac -l`, `unluac`, `luadec`) parses the standard Lua/Luau instruction format; once opcodes are renumbered and the stream is encoded, those tools fail outright, so an attacker must first reverse-engineer the VM before any decompiler is useful **[V]**.

The protection value is **indirection + diversity**, not secrecy of an algorithm:
- The semantics of the original program are split across many small handlers; recovering them requires reconstructing the handler table, the operand encoding, and the dispatch order.
- Per-build randomization (below) means an unpacker written for build N does not work on build N+1 — this is the single most-cited reason generic Luraph unpackers are hard to write **[V]/[M]**.

### 1.2 Register VM vs stack VM tradeoffs
- **Register VM** (Lua's native model is register-based): fewer instructions per operation, operands reference virtual registers (slots in a frame array). IronBrew2 / MoonSec-family protectors use a register VM with a permuted opcode→handler table and an embedded constant pool **[V]** (corroborated by a published IronBrew2 2.7.0 devirtualizer that recovers exactly these structures). Fewer instructions = smaller trace for an attacker, but each instruction does more, making individual handlers more informative once isolated.
- **Stack VM**: simpler handlers, each does less; produces *longer* instruction traces for the same program. Longer traces are a double-edged sword — more noise for a human, but more uniform/repetitive patterns for an automated lifter to pattern-match.
- For Luau specifically, mapping onto a **register model aligns with the host VM** (Luau values, upvalues, tables) and avoids a stack-shuffling layer, which reduces handler count and runtime overhead. Overhead is the dominant practical constraint on Roblox (per-frame script budgets), so handler economy matters more than it would on native binaries.

### 1.3 Custom ISA / per-build instruction diversification
Documented diversification axes (from the RE record on Luraph/IronBrew2) **[V] where a devirtualizer confirms it, [M] for Luraph marketing**:
- **Opcode renumbering / permutation** — the encoded→canonical opcode map is randomized per build; the IronBrew2 devirtualizer recovers it by parsing the bootstrap's dispatch chain.
- **Operand encoding / XOR keying** of the instruction stream and constant pool, with the key embedded in the bootstrap.
- **Handler shuffling** — physical order of handler code decoupled from opcode number.
- **Per-run ISA randomization** — Luraph marketing claims the VM instruction set changes every obfuscation so that no static unpacker generalizes **[M]**; this is plausible and consistent with how the IronBrew2 devirtualizer must re-derive the permutation per sample, but Luraph's internals are not source-available.
- **Dual-VM / nested virtualization** — hardened builds stack two interpreters: a *deserialization VM* decrypts the instruction stream, and a *second VM* executes the decrypted bytecode, with anti-tamper interleaved **[V]** (practitioner write-ups; forces the analyst to map two opcode sets, e.g. a custom XOR handler, before lifting).

---

## 2. Public RE record on Luau/Lua obfuscators

| Tool | Model | Publicly documented techniques | Evidence |
|---|---|---|---|
| **Luraph** | Custom register VM | Per-build randomized ISA, opcode permutation, constant encryption, bootstrap decryptor, anti-tamper; closed source | Mostly [M] (vendor/blog); no source-available devirtualizer found |
| **IronBrew2** | Register VM | Permuted opcode→handler table, XOR-keyed constant pool, bootstrap dispatch chain | **[V]** — source-available devirtualizer for 2.7.0 recovers permutation + XOR key, decodes constant pool, lifts to runnable Lua, validated against real execution |
| **MoonSec (v3)** | Register VM, dual-VM in hardened mode | Similar to IronBrew2 lineage; stronger anti-tamper; recovery noted as "pending a real sample" in the IB2 devirt project | Partly [V], mostly community claims |
| **Prometheus** | Open-source Lua obfuscator | Source-available: control-flow transforms, constant/string encoding, VM step; handlers directly inspectable | **[V]** — open source; several Roblox projects are built on it |
| **ObscuraVM** | VM-based (claimed) | Not found in reputable sources during this pass | **Gap** — no technical RE material surfaced |

Key observations:
- The **only rigorously reversed target** in the public record is IronBrew2 (and by lineage, MoonSec), via a dispatch-chain-parsing devirtualizer. Its method generalizes conceptually: find the bootstrap, recover the opcode permutation and XOR key, decode constants, lift.
- **Prometheus being open source** means its exact handler layouts, constant-encoding routines and control-flow passes are fully studyable by adversaries — anything we borrow in spirit from Prometheus should be treated as already-known to attackers.
- An academic contribution, **"interpreter semantics testing"** (NSF/par.nsf.gov 10540556), recovers the opcode→handler mapping of a customized Lua interpreter by *mutating unknown opcode values and observing interpreter behavior* — i.e. it defeats pure opcode-renumbering without needing to read the bootstrap. This is the most rigorous public attack and directly constrains how much protection renumbering alone can buy.

---

## 3. Classic obfuscation transforms

- **Control-flow flattening (CFF):** decompose a function into basic blocks, route all execution through a central dispatcher (a `while` + state-variable `switch`), so the original CFG is destroyed and downstream data-flow analysis that relies on graph structure breaks **[V]** (Wang et al.; formalized by Cappaert & Preneel). This is effectively a lightweight cousin of virtualization and composes well under it.
- **Opaque predicates:** branches whose outcome is fixed but hard to resolve statically; used to inject plausible-looking unreachable paths. Strength depends entirely on predicate hardness; the design goal is that *breaking a predicate costs far more than constructing it* **[V]**. MBA-backed predicates raise the SMT-solver cost.
- **Dead-code / junk insertion:** semantically inert instructions to inflate traces and dilute signal. Cheap but low-resistance — automated analyses (and LLMs, §6) rank "bogus control flow" as the *least* resistant transform **[V]**.
- **Mixed Boolean-Arithmetic (MBA):** rewrite simple ops (e.g. `x + y`) as equivalent tangled boolean+arithmetic expressions. Classed as an advanced transform, but an active deobfuscation literature exists: automated MBA simplifiers and SMT-based solvers defeat many patterns, including MBA-powered opaque predicates **[V]**. Treat MBA as *raising cost*, not as a hard barrier.
- **Constant unfolding / expression inflation:** replace literal constants with computed expressions (inverse of constant folding). Directly targeted by constant-folding lifters (§6).
- **Name renaming:** rename locals/globals to opaque identifiers. Mandatory hygiene but near-zero standalone strength; trivially normalized.

**Layering is the actual thesis of the literature [V]:** a 2026 study finds embedding opaque predicates inside control-flow flattening yields obfuscation "significantly more complex than either method alone." Single transforms are brittle; composed transforms under a VM are the defensible configuration.

---

## 4. Constant / string protection under Luau constraints

- **The 32-bit `bit32` constraint:** Luau's `bit32` library operates on 32-bit unsigned integers. Any bit-level encoding (XOR, rotates, affine mixing) must be expressed over 32-bit lanes; 64-bit or wide-block ciphers require manual lane-splitting, which is slow in interpreted Luau.
- **Keyed XOR** (`bit32.bxor` over bytes, running/per-session key): the common baseline **[V]** (forum posts, CTF writeups). **Weakness:** susceptible to frequency analysis and brute force; once the routine and key table are extracted (trivial under dynamic analysis), plaintext falls out immediately. A CTF writeup demonstrates a recovered XOR routine with its constant table, showing how readable these become post-extraction **[V]**.
- **Affine / multi-layer encoding:** chaining XOR with affine transforms (`a*x + b mod 2^k`) and position-dependent keys raises the bar over plain XOR, but remains linear/invertible — a symbolic lifter recovers it mechanically. Value is in *volume and diversity*, not cryptographic strength.
- **Why AES / ChaCha are heavy for Luau [V, reasoned]:** full block/stream ciphers in pure Luau cost many `bit32` ops per byte (S-box lookups, rounds), ballooning both script size and per-frame CPU on Roblox. More importantly, **the key must live in the script** (no external key server at decode time), so a strong cipher provides no real confidentiality against an attacker who can dump memory — it only adds runtime cost. The correct framing: constant/string encoding is **anti-casual-inspection and anti-static-grep**, defeated by any analyst who runs the code; strength comes from binding decryption to VM state and anti-tamper, not from the cipher.

**Design implication:** prefer cheap, diverse, VM-state-dependent encodings (key derived from PC / handler state) over expensive standalone ciphers; make the decode step *require having run the VM correctly* so that static extraction of a key table is insufficient.

---

## 5. Anti-analysis / anti-tamper / anti-debug

- **Integrity checks / self-defending probes:** hash or checksum the script/bytecode at runtime and branch on tampering; "self-defending integrity probes detect patched files" is the generic claim **[M]**. Stability tradeoff: false positives on legitimate platform updates break customer code — integrity checks must tolerate the host's own transforms.
- **Anti-beautify:** structure code so that pretty-printers / reformatters break semantics or balloon output (deeply nested expressions, reliance on exact token layout). Low cost, modest value.
- **Anti-debug:** polymorphic probes for attached debuggers / tracing hooks **[M]**. **Luau-specific reality [V]:** the Luau sandbox removes most classic hooks — no `loadfile`, `dofile`, `os.exit`, restricted/absent `debug.*`. One Luau obfuscator explicitly notes its anti-tamper "only [checks] functions available in Luau." So Roblox anti-debug is far weaker than native anti-debug; there is little debugger surface to detect, and detections that do exist are easily stubbed by an executor.
- **Environment / sandbox detection:** fingerprint the host (expected globals, metatable behavior, remotes) to detect execution outside the intended Roblox context. Tradeoff: brittle across Roblox engine updates; aggressive checks cause customer-facing breakage.
- **General stability principle:** every anti-tamper check is a potential crash source on a platform you do not control. On Roblox, the obfuscator ships into an environment that updates independently, so anti-tamper must fail *safe* (degrade, not brick) and be conservative. The dominant real-world failure mode of Luau protectors is breaking legitimate scripts, not being reversed.

---

## 6. Known deobfuscation attacks (the adversary)

This section defines what *breaks weak schemes* and therefore what Wraithbyte must survive.

- **Generic Luau/Lua devirtualizers [V]:** the IronBrew2 2.7.0 devirtualizer is the canonical example — parse bootstrap dispatch chain → recover opcode permutation + XOR key → decode constant pool → lift bytecode to runnable Lua → validate against real execution. **Breaks:** pure opcode renumbering + XOR constants with a single static key and a readable bootstrap.
- **Interpreter semantics testing [V]** (NSF 10540556): recovers opcode→handler mapping by mutating unknown opcode values and observing behavior — no need to read the bootstrap at all. **Breaks:** schemes whose only diversity is renumbering.
- **Dynamic analysis / memory dumping [V, practitioner]:** hook the VM entry, run it, dump decrypted bytecode and constants from memory. **Breaks:** any scheme where decrypted state is fully materialized at one point in time — the whole rationale for keeping constants VM-state-bound and decrypting lazily.
- **Symbolic / constraint-based lifters:**
  - **PUSHAN** (arXiv 2603.18355, Mar 2026): trace-free, constraint-free symbolic emulation that tracks *both* the interpreter PC and the VM bytecode pointer to recover control flow; evaluated on 1000+ binaries incl. Tigress and commercial VM obfuscators. **Breaks:** VM obfuscation whose dispatch is recoverable by dual-pointer emulation; argues prior dynamic-symbolic tools scale poorly, implying the newer class scales better.
  - MBA simplifiers + SMT solvers **[V]:** defeat MBA-based opaque predicates and linear encodings.
- **AI-assisted deobfuscation:**
  - Tkachenko (arXiv 2505.19887, May 2025): general-purpose LLMs deobfuscate assembly *without fine-tuning*; proposes a **resistance ranking** — bogus control flow is **least** resistant, advanced/virtualization transforms more resistant **[V]**.
  - Feng & Saha (arXiv 2511.19130, Nov 2025): LLMs fine-tuned on symbolic-execution artifacts (SMT constraints, test inputs, paths) can deobfuscate; critically, **LLM output can look plausible while being semantically wrong [V]** — relevant both as attacker capability and as a reason attackers still need verification.
  - arXiv 2605.09961: LLMs to identify VM dispatchers/handlers and reconstruct control flow; notes virtualized code often **exceeds LLM context windows** — so *sheer size + diversity* remains a practical friction against AI attacks.
  - CoT control-flow deobfuscation (arXiv 2604.15390): reasoning-model approaches to CFF specifically.

---

## 7. Threat model / adversary capabilities

**Assumed adversary (Roblox/Luau executor ecosystem):**
1. **Full dynamic access** — can run the protected script in an instrumented executor, hook functions, and dump memory. ⇒ *No in-script secret (key, constant table, decrypted bytecode) is confidential once materialized.*
2. **Stock static tooling** — `unluac`, `luadec`, `luac -l`; defeated by any real virtualization, so this is the floor, not the threat.
3. **Scheme-specific devirtualizers** — will be written if Wraithbyte becomes popular and its ISA is static across builds. Per-build diversification is the direct countermeasure.
4. **Semantics-testing opcode recovery** — defeats renumbering-only diversity without reading the bootstrap.
5. **Symbolic/constraint lifters (PUSHAN-class)** — recover control flow via dual-PC emulation; scale to thousands of samples.
6. **MBA/SMT simplifiers** — collapse linear constant encodings and opaque predicates.
7. **AI-assisted analysis** — handler/dispatcher identification and partial lifting; limited by context window on large, diverse VMs; prone to plausible-but-wrong output (so attackers still need an execution oracle to trust results).
8. **Platform constraint on the adversary *and* us:** Luau sandbox (no `debug.*`/`loadfile`/`os.*`), 32-bit `bit32`, per-frame CPU budget, independent engine updates.

**What this rules out as a primary defense:** cryptographic strength of in-script ciphers; static opcode renumbering alone; anti-debug (little surface in Luau); junk/bogus control flow as a standalone layer.

**What remains defensible:** per-build ISA diversification; VM-state-bound lazy decryption (nothing fully materialized at one point); nested/dual VM to raise lifting cost; layered CFF+opaque-predicates *under* virtualization; scale+diversity to frustrate AI context windows and generic unpackers; fail-safe anti-tamper tuned for stability.

---

## 8. Implications for Wraithbyte

- **Virtualize with a register VM** aligned to Luau's native model to minimize handler count and per-frame overhead; stack VM's longer traces are not worth the CPU cost on Roblox.
- **Per-build diversification is non-optional** — randomize opcode numbering, handler order, operand/constant keying every build. Assume a static ISA will be devirtualized (IronBrew2 precedent).
- **Renumbering alone is insufficient** — "interpreter semantics testing" recovers it behaviorally. Diversity must extend to handler *semantics*/encoding, not just opcode numbers.
- **Bind decryption to VM state and decrypt lazily** — never materialize the full decrypted bytecode/constant pool at a single point; memory dumping defeats any scheme that does. Derive constant/string keys from runtime VM state (PC/handler), not a static table.
- **Treat constant/string encoding as anti-static-grep only** — use cheap, diverse, `bit32`-friendly XOR/affine/position-dependent encodings; **do not** pay for AES/ChaCha (heavy in Luau, key is in-script anyway, no confidentiality gain).
- **Layer classic transforms *under* the VM** — CFF + MBA-backed opaque predicates raise lifting and SMT cost; but do not rely on junk/bogus control flow (lowest adversary resistance, LLM-trivial).
- **Consider nested/dual-VM for a "hardened" tier** — decrypt-VM + execute-VM forces attackers to lift two opcode sets; reserve for high-value builds due to added overhead.
- **Lean on scale + diversity vs AI attacks** — large, non-repetitive VMs exceed LLM context windows and resist pattern-matching; uniformity is the enemy.
- **Anti-tamper must fail safe** — Luau sandbox limits anti-debug value; the real risk is breaking legitimate customer scripts across Roblox updates. Conservative integrity checks, no hard bricks.
- **Design assuming a scheme-specific devirtualizer will eventually exist** — security is in raising per-build cost and forcing re-derivation each release, not in any single unbreakable trick.
- **Benchmark against the public attack set** — validate builds against: stock decompilers (must fully fail), the IronBrew2-style dispatch-recovery method, semantics-testing opcode recovery, a PUSHAN-class symbolic lifter, and an off-the-shelf LLM deobfuscation pass. Tigress can serve as a transform/benchmark harness (per the 2025 Checkmate study).

---

## 9. Gaps / open items for later phases

- **ObscuraVM:** no credible technical RE material surfaced; needs dedicated sourcing (its own docs or a sample) before we can position against it.
- **Luraph internals:** entirely vendor-claim-based in the public record; no source-available devirtualizer found to confirm specifics.
- **Constant-encoding specifics** under `bit32`: forum-level only; no measured resistance data — candidate for our own micro-benchmarks in a later phase.
- **PUSHAN / AI-attack applicability to Luau specifically:** the symbolic/LLM papers target native/assembly binaries; their transfer to interpreted Luau bytecode is plausible but unverified — worth a focused evaluation.
- **No independent validation** was performed on any single-project README (incl. the IronBrew2 devirtualizer) or marketing claim.

---

## Sources

Academic / source-available (higher reliability):
- Interpreter semantics testing (Lua obfuscated bytecode) — https://par.nsf.gov/servlets/purl/10540556
- PUSHAN: Trace-Free Deobfuscation of Virtualization-Obfuscated Binaries — https://arxiv.org/html/2603.18355v1 · https://www.alphaxiv.org/abs/2603.18355.md
- Can LLMs Recover Program Semantics? A Systematic Evaluation with Symbolic Execution (Feng & Saha) — https://arxiv.org/html/2511.19130v1
- LLM assembly-level deobfuscation / resistance ranking (Tkachenko) — https://arxiv.org/html/2505.19887v1
- Towards LLM-Based Analysis of Virtualization-Obfuscated Code — https://arxiv.org/pdf/2605.09961
- Analyzing Chain-of-Thought in Control-Flow Deobfuscation — https://arxiv.org/pdf/2604.15390
- On Secure and Usable Program Obfuscation: A Survey — https://arxiv.org/pdf/1710.01139
- Deobfuscating control-flow flattening (unflatten) — https://ulp.cs.arizona.edu/solar/papers/unflatten.pdf
- 2025 Checkmate (Tigress-based obfuscation-strength study) — https://iris.univr.it/retrieve/a4f2693a-b235-4393-837c-b78b4a753d92/2025-Checkmate.pdf
- XuanJia: Virtualization-Based Code Obfuscator — https://arxiv.org/pdf/2601.10261

RE projects / practitioner (medium reliability):
- IronBrew2 2.7.0 devirtualizer (dispatch-chain recovery, constant decode, lifting) — https://github.com/1-3-7/disrobe (wiki: https://github-wiki-see.page/m/1-3-7/disrobe/wiki/lua)
- Prometheus (open-source Lua obfuscator) — referenced via Roblox DevForum builds
- Hercules obfuscator — https://github.com/zeusssz/hercules-obfuscator
- Scrappey: "What is Lua bytecode virtualization" / "Dual-VM Lua obfuscation" — https://scrappey.com/qa/reverse-engineering/what-is-lua-bytecode-virtualization · https://scrappey.com/qa/reverse-engineering/what-is-dual-vm-lua-obfuscation
- XOR string encryption discussion / CTF writeup — https://devforum.roblox.com/t/string-encryption/3550535 · https://ctftime.org/writeup/37329
- The guide for Obfuscation (DevForum) — https://devforum.roblox.com/t/the-guide-for-obfuscation/614643

Vendor / marketing / low-reliability (claims only, flagged [M]):
- "Best Roblox Lua obfuscators 2026" (abacktools) — https://abacktools.com/blog/best-roblox-lua-obfuscators-2026
- codepal.ai AI-generated obfuscation/deobfuscation pages — various (treated as non-authoritative)
