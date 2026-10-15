# Research digest — Pushan VPC-CFG & anti-devirtualization deltas

**Date:** 2026-09-09 (Europe/Istanbul)  
**Routine:** Eternal VM research digest  
**Against:** `ARCHITECTURE_V2.md` (RegOp + ESB + VIP SoA; stack banned)  
**Prior same-day note:** `2026-09-09-custom-vm-isa.md` (spine confirmed)  
**Scope:** Public sources only; no private Luraph source; never recommend stack VM.

---

## Sources (new / deepened today)

| ID | Source | URL |
|----|--------|-----|
| PSH | Pushan: Trace-Free Deobfuscation of Virtualization-Obfuscated Binaries (2026) | https://arxiv.org/abs/2603.18355 |
| YAPS | NoAddr/yaps — Pushan-style VPC-sensitive CFG prototype | https://github.com/NoAddr/yaps |
| SOK25 | Inspecting VM Diversification Inside Virtualization Obfuscation (IEEE S&P 2025) | https://doi.org/10.1109/sp61157.2025.00071 |
| POLY | Scrappey — Polymorphic Bytecode (2026-04-21) | https://scrappey.com/qa/reverse-engineering/what-is-polymorphic-bytecode |
| B5 | birk.blog Part 5 — polymorphic IR / intercept | https://birk.blog/lua_virtualization_part_5/ |
| IB-VM | IronBrew 2 VM architecture (binary-tree, only-used) | https://www.mintlify.com/pw4k/ironbrew-2/concepts/vm-architecture |
| IB-GEN | IronBrew 2 Generator (mutations, superops) | https://www.mintlify.com/pw4k/ironbrew-2/api/generator |

Morning note sources (B1–B5, F1/F3, PM, ACAD, REG, …) still stand; not repeated.

---

## 1. What changed in the threat model (vs morning note)

### Pushan / VPC-sensitive CFG [PSH][YAPS]

Pushan recovers a **complete CFG without an execution trace** by treating the **virtual PC (VPC/VIP)** as a second sensitivity axis alongside the native PC. Block identity ≈ `(handler_pc, vip)`. Constraint-free symbolic emulation of handlers then simplifies to original-ish CFG / C pseudocode. Public prototype `yaps` confirms the shape for Tigress-style VMs.

**Implication for Eternal (Luau interpreted VIP):** attackers do not need Roblox/executor traces if they can:

1. Locate the VIP loop and SoA columns,
2. Treat `vip` as a dense address into bytecode,
3. Emulate each handler’s transfer function on `(R, vip)`.

Morning note already said “locate VIP → dump handlers → symbolize.” Pushan upgrades that from *trace-bound* to *static VIP-CFG* when VIP is a clean linear PC. Eternal Hostile live path today is explicitly **`VIP+=1` SoA** (`vip-soa-runtime.ts`, phase notes). That is the residual weakness.

**What still protects us (already V2):** private RegOp ≠ Lua ISA, ESB/O-remap, Weave/Lattice so dumped columns are not plaintext semantics, binary-tree dispatch, per-build handler order. Pushan-class tools still need correct handler semantics and a stable VIP→row map.

### Polymorphic IR mutation-replay [POLY][B5]

Public Luraph analysis (and Scrappey restatement, 2026-04-21): dual-VM **intercept** beats reversing the outer VM; then **replay only patch/mutation opcodes** resolves the decoy stream without running program logic. Later Luraph moves constants out of intercepted IR — instructions lift, strings need a second solve.

**Implication:** Hostile `doMut` / poly IR (V2: Hostile-only, behind goldens) must **not** be a separable cleartext patch prefix on SoA columns. Patches that write plaintext `Insts[i]` / `REG_*[i]` are replayable. Patches that write **Lattice/Weave-keyed ciphertext** (or that need runtime AT/MAC salts already in V2) raise cost.

### Diversification taxonomy [SOK25]

S&P 2025 buckets commercial VM diversity into: **interpretation style**, **bytecode organization**, **handler permutation/relocation**. Eternal already covers interpretation (binary-tree, unique banks) and handler order; **bytecode organization** (non-linear VIP→row mapping) is the under-invested axis relative to Pushan.

IronBrew2 public docs still reinforce only-used handlers + binary-tree + mutations + superops [IB-VM][IB-GEN] — already ADOPT in morning note / V2. No new IB technique that beats RegOp+ESB+SoA.

---

## 2. Decision log vs ARCHITECTURE_V2

### ADOPT (concrete — next harden phase)

1. **VIP index permutation / next-chain (anti VPC-CFG)**  
   - Build-key permutation: logical program order ≠ SoA row index; VIP walks `next[vip]` or indexes via `perm[vip]`.  
   - Breaks Pushan assumption that VPC is a dense bytecode address [PSH][YAPS][SOK25 bytecode organization].  
   - Size: one u32/table lane of length `#inst` (or fold next into an existing SoA column). Runtime: one extra load per dispatch — acceptable on Hostile.  
   - Keep RegOp semantics; **do not** switch to stack.  
   - Compatibility: JMP/TEST offsets must be rewritten in logical space at compile time.

2. **Poly / self-mod only through keyed SoA writes** (when `EP_POLY` / Hostile poly lands)  
   - Mutation handlers must patch **encrypted** columns (Lattice/Weave/O-remap domain), not clear IR [POLY][B5].  
   - Prefer binding patch salts to existing VIP-mac / inner AT (already Phase 23+) so replay without env fingerprint fails.  
   - Still gate behind goldens (V2 mutation rule).

### DEFER (unchanged or reinforced)

| Item | Why |
|------|-----|
| Dual deserialize+real VM | Intercept still wins unless Real IR stays keyed until use [POLY][B5]; eng cost high. Prefer single VIP SoA + keyed columns. |
| Metatable-hidden dispatch | Fragile under Luau sandboxes (morning DEFER). |
| Threaded / handler-chaining dispatch | Strong vs central-loop detectors; Luau tailcall/generator risk — spike after VIP permutation. |
| Mega superops 60–80 | Size; mini/medium fusion enough until measured. |
| Nested Vmify | Size/slow; revisit only if RegOp is auto-lifted in the wild. |

### REJECT (reconfirmed)

| Item | Why |
|------|-----|
| **Stack VM** | Easier stack-effect lift + more dispatches; user/V2 hard ban. |
| Lua-isomorphic shuffled opcodes only | Ferib lift-to-luac path. |
| Cosmetic SoA→AoS flatten | Cancels SoA; V2 non-goal. |
| Clear dual-VM boundary IR | One hook = game over [POLY]. |
| Mass decoy / AD library theater | Size without ISA cost. |

### Already covered — no spine change

RegOp private ISA, ESB, real VIP SoA (no flatten), binary-tree over used ops, Lattice isolation, only-used + fusion, O-remap/Weave — still correct. **Nothing found today that beats that product spine.**

---

## 3. Mapping to implementation

| Change | Module hint | Profile |
|--------|-------------|---------|
| VIP perm / next-chain | `vip-soa-runtime.ts` + RegCompiler emit of next/perm lane | Hostile default; Standard opt |
| Keyed poly patches | `polymorphic-ir.ts` + Lattice/Weave | Hostile + goldens |
| Document threat | this note + optional ARCHITECTURE_V2 research bullet | — |

Success check: a Pushan-style VIP-CFG pass on Hostile output must either (a) recover a scrambled CFG that is not original control flow without the perm key, or (b) fail to treat SoA indices as VPC without re-deriving the build map.

---

## 4. Executive

- Spine (RegOp + ESB + VIP SoA) **unchanged** — still best public-backed design; stack still reject.  
- **New adopt:** non-linear VIP→SoA mapping (permutation / next-chain) specifically against 2026 Pushan-class VPC-sensitive CFG.  
- **Poly caveat:** mutation-replay is a solved public attack on clear patch streams — keyed column writes only.
