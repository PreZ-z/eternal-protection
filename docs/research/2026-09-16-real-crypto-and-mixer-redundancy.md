# Research note — Real crypto vs mixer redundancy (Hostile spine)

**Date:** 2026-09-16 (Europe/Istanbul)  
**Audience:** Lead Developer (Eternal Protection)  
**Against:** `ARCHITECTURE_V2.md` (RegOp → Protect → VIP SoA + ESB Hostile; stack banned)  
**Priors:** `2026-09-09-custom-vm-isa.md`, `2026-09-09-pushan-vpc-anti-devirt.md`  
**Scope:** Public sources + in-tree code only. No exploit PoCs. Custom Eternal crypto only (no stock AES/ChaCha).

---

## Sources

| ID | Source | URL / path |
|----|--------|------------|
| IB-OB | IronBrew 2 — Obfuscation Techniques | https://www.mintlify.com/pw4k/ironbrew-2/concepts/obfuscation-techniques |
| IB-VM | IronBrew 2 — VM Architecture | https://www.mintlify.com/pw4k/ironbrew-2/concepts/vm-architecture |
| IB-CTX | IronBrew 2 — ObfuscationContext (XOR keys) | https://mintlify.wiki/pw4k/ironbrew-2/api/obfuscation-context |
| B3–B5 | birk.blog Lua virtualization Parts 3–5 (Luraph public RE) | https://birk.blog/lua_virtualization_part_3/ … `_part_5/` |
| F3 | ferib.dev — Devirtualizing Luraph | https://ferib.dev/blog/lua-devirtualization-part-3-devirtualizing-luraph/ |
| PM | Prometheus Vmify / Steps (ConstantArray, EncryptStrings, AntiTamper) | https://levno-710.gitbook.io/prometheus/steps |
| SOK25 | Inspecting VM Diversification (IEEE S&P 2025) | https://doi.org/10.1109/sp61157.2025.00071 |
| PSH | Pushan VPC-CFG (arxiv) | https://arxiv.org/abs/2603.18355 |
| V2 | Architecture lock | `ARCHITECTURE_V2.md` |
| CODE | Hostile layers | `src/vm/eternal-*.ts`, `vip-mac.ts`, `env-fingerprint.ts`, `elite-isa.ts`, `eternal-envelope.ts`, `reg-vm-v2.ts` |

---

## 1. Modern Luau/Lua VM protectors — real crypto worth adopting

### Evidence (public)

**IronBrew2 [IB-OB][IB-CTX][IB-VM]:** Per-build byte XOR (`PrimaryXorKey`, `IXorKey1/2`), optional string XOR-table decryptors, LZW+base36 packing, mutations, superops, chunk-step / constant-type shuffle. Crypto hardness is thin: static XOR after unpack is a solved RE step [F3]. Value is in **VM diversity** (mutations, only-used, binary-tree), not cipher strength.

**Luraph public RE [B3–B5][F3]:** Real VIP SoA; dual-VM intercept if IR is clear between stages; later builds empty/move constants so IR lift ≠ string dump. Implication: **encrypt IR until use**, isolate constants, avoid clear patch streams.

**Prometheus [PM]:** AST steps — ConstantArray, EncryptStrings, AntiTamper, Vmify. Useful as baseline obfuscation; not competitive with Eternal Lattice-4 + Weave on Hostile.

**Academia [SOK25][PSH]:** Diversification axes = interpretation style, **bytecode organization**, handler perm. Pushan recovers CFG when VIP is a dense linear PC. Eternal already covers interpretation/handler axes; **bytecode org (non-linear VIP→row)** is the residual gap (see Pushan note — ADOPT).

**In-tree load-bearing crypto (already ahead of IB2 XOR):**

| Primitive | File | Role |
|-----------|------|------|
| Lattice-4 / Lattice-2 | `eternal-cipher.ts` | ARX+affine+wave on K; build-unique rotates / odd muls |
| SoA stream | `elite-isa.ts` `encodeSoaStreams` | Rolling stream on O/A/B/C |
| Weave | `eternal-weave.ts` | Dual-word RXA + cross-column mix; salt ⊕ env |
| Tide | `eternal-tide.ts` | SRX on K tables + outer VIP body |
| Envelope ARX | `eternal-envelope.ts` | Outer decrypt→load; blobLen↔Tide salt bind |
| Prism | `eternal-prism.ts` | Handler-fragment ciphertext (+ mini-VM round key) |
| Shard | `eternal-shard.ts` | Nested-proto SoA only |
| Coil | `eternal-coil.ts` | Helical Feistel hide of VIP-mac / CFK words |
| Frost / Ember / Pulse / Drift | respective `eternal-*.ts` | UV meta, pool keys, sealed `_SP`, SoA salt hide |
| VIP mac | `vip-mac.ts` | Running keyed checksum vs build expect |
| Env→key | `env-fingerprint.ts` | Behavioral fp into Weave/Tide salts (invisible AT) |

### Opinion (tagged)

| Recommendation | Tag vs V2 | Rationale |
|----------------|-----------|-----------|
| Keep Lattice / Weave / Tide / envelope ARX / Prism / Shard as Hostile data-path ciphers | **ADOPT (keep)** | Independent targets + distinct expands; already beats IB2 XOR [IB-CTX] and Prometheus string XOR [PM]. |
| Non-linear VIP→SoA map (`next[]` / `perm[]`) | **ADOPT** | Already decided in Pushan note [PSH][SOK25]; still `VIP+=1` linear in `vip-soa-runtime.ts`. Highest RE-cost / runtime-tax ratio left. |
| AEAD-style single tag binding ciphertext columns + layout + env (+ blobLen) | **ADOPT (harden)** | Today: VIP mac is over **plaintext** SoA post-shuffle (`macSoaColumns`); env only mixes salts. Not one integrity object — RE can patch ciphertext if they re-mac plaintext after open, or spoof soft env fallback. Bind expect to post-encrypt digest ⊕ `_EFP` ⊕ layout id ⊕ blobLen. |
| Stronger key schedule (domain-separated expands per target: K / SoA / frags / outer) | **ADOPT (incremental)** | Lattice/Weave/Tide already distinct; formalize “one expand family ≠ another” in emit so keys cannot be copy-pasted across layers. Reject stock Speck/AES constants (already policy). |
| IB2-style byte XOR / per-string XOR tables as upgrade | **REJECT** | Strictly weaker than Lattice-4; RE skips post-unpack [F3][IB-OB]. |
| More micro-ARX seal layers on the same MAC words | **REJECT** | See §2 — vanity, not hardness. |
| Dual deserialize+real VM for crypto | **DEFER** | Intercept wins unless Real IR stays keyed [B5]; eng cost high. Prefer keyed SoA + VIP perm. |
| Table-heavy AEAD (GHASH-like) under Luau/`bit32` | **DEFER** | Size + no native GF; prefer ARX MAC already in `vip-mac.ts` with better AAD binding. |

**Anti-dump patterns that raise RE cost (evidence → keep, don’t stack):** Pulse sealed pool + wipe (`eternal-pulse.ts`); Drift salt hide; lazy K materialize; env-bound salts so dumps on wrong env garbage. Mass decoy / AD library theater remains REJECT per V2.

---

## 2. Which stacked mixers are redundant (crypto-engineering view)

Hostile apply order (Phases 14–16 core, then 17–50 seals) from phase notes + module headers:

```
field-protect → encodeSoaStreams → Weave → (Shard on protos) → O-remap(fp(K))
K: Lattice-4 → Tide(salt⊕env)
frags: Weave → Prism(+mini-VM)
outer: Tide → envelope ARX(+blobLen↔salt)
integrity: VIP mac (plaintext SoA) ; env fp → salts
mac/CFK hide: Coil → Spark/Ash → Vein→…→Crest (fused open chain)
```

### Load-bearing (independent hardness or distinct asset)

| Layer | File | Class | Why it earns keep |
|-------|------|-------|-------------------|
| Lattice | `eternal-cipher.ts` | confidentiality (K) | Multi-group ARX; intercept ≠ strings [B5] |
| SoA stream | `elite-isa.ts` | confidentiality (bytecode) | Column stream before Weave |
| Weave | `eternal-weave.ts` | confidentiality (bytecode) | Cross-column + env-mixed salt |
| Tide | `eternal-tide.ts` | confidentiality (K + outer body) | Distinct SRX expand |
| Envelope | `eternal-envelope.ts` | confidentiality (ship form) | Runtime-only open; len-bound salt |
| Prism | `eternal-prism.ts` | confidentiality (handlers) | Different target than SoA |
| Shard | `eternal-shard.ts` | confidentiality (nested SoA) | Protos only — orthogonal |
| Coil | `eternal-coil.ts` | integrity-material hide | Base hide of mac/CFK (needed) |
| Frost | `eternal-frost.ts` | confidentiality (UV meta) | Distinct asset |
| Ember | `eternal-ember.ts` | confidentiality (pool keys) | Distinct asset |
| Pulse | `eternal-pulse.ts` | anti-dump | Sealed `_SP` — dump ≠ plaintext |
| Drift | `eternal-drift.ts` | key-material hide | SoA salts not static |
| VIP mac | `vip-mac.ts` | integrity | Mid-run patch detect |
| Env fp | `env-fingerprint.ts` | key schedule / AT | Invisible AT into crypto |
| Glass | `eternal-glass.ts` | obfuscation surface | Decy keys/polyNum — not crypto hardness; thin OK |

### Vanity / redundant (same asset, permute ARX order)

**Fuse chain sealing Coil ciphertext of `{seed, oddMul, salt, expect, CFK}` only:**

`Spark` + `Ash` → `Vein` → `Mist` → `Thorn` → `Flint` → `Crag` → `Ridge` → `Spur` → `Fang` → `Claw` → `Horn` → `Tusk` → `Ivory` → `Pearl` → `Coral` → `Shell` → `Scale` → `Quill` → `Plume` → `Crest`

Files: `eternal-{spark,ash,vein,mist,thorn,flint,crag,ridge,spur,fang,claw,horn,tusk,ivory,pearl,coral,shell,scale,quill,plume,crest}.ts` (~19 modules, ~6.8k LOC of near-isomorphic ADD/XOR/rot cascades + `*IdxStyle` lane remaps).

| Finding | Detail |
|---------|--------|
| Same plaintext target | All seal the **same five words** already Coil-hidden — not SoA, not K, not frags. |
| No independent hardness | Once RE recovers one open order (or dumps locals after fused open), the chain peels; nested ARX of known structure ≠ new key schedule. |
| Surface poly ≠ crypto | `macFoldStyle`, `laneOrderStyle`, `tuskIdxStyle`…`crestIdxStyle` change Lua shape / lane indices, preserve values — useful polymorphism, **not** extra cipher strength. |
| Fuses earlier primitive | Vein+ explicitly “fuse Ash+Spark”; every later layer is outer onion over prior ciphertext of the **same** blob. |
| Runtime tax | Hostile pays a **long fused open prelude** every run before VIP mac works — cost grows with vanity depth, RE cost plateaus after ~1 outer seal. |

**Ranking (cut priority, highest redundancy first):** Crest → Plume → Quill → Scale → Shell → Coral → Pearl → Ivory → Tusk → Horn → Claw → Fang → Spur → Ridge → Crag → Flint → Thorn → Mist → Vein. Keep **Coil**; optionally keep **one** of Spark|Ash as single outer seal. **Drift** stays (different asset: SoA salts).

### Vanity vs load-bearing summary

| Class | Modules | Verdict |
|-------|---------|---------|
| Data-path ciphers | Lattice, stream, Weave, Tide, envelope, Prism, Shard | **Keep** |
| Integrity / env bind | vip-mac, env-fingerprint, Coil, Drift | **Keep; harden mac AAD** |
| Anti-dump / UV / pool | Pulse, Frost, Ember | **Keep** |
| Surface poly | Glass, idx/lane/fold styles | **Keep thin**; stop growing seal onions |
| MAC-seal onion | Vein…Crest (+Spark/Ash stack) | **Consolidate / cut** |

---

## 3. Next 2–3 architecture moves

### Move A — Non-linear VIP→row map (anti VPC-CFG)

- **Change:** Emit SoA in permuted row order; VIP walks `next[vip]` or `row = perm[vip]` (`vip-soa-runtime.ts` + RegCompiler JMP/TEST rewrite in logical space). Hostile default.
- **Why beats status quo:** Breaks Pushan-class assumption that VPC is dense bytecode address [PSH][YAPS][SOK25]; current live path is still linear `return vip+1`.
- **Cost:** +1 table load/dispatch; +1 u32 lane / `#inst` (or fold into existing column). Size modest.
- **Risk:** Branch-offset bugs; must golden all JMP/FOR/closure edges. No stack VM.

### Move B — AEAD-style bind (ciphertext + layout + env)

- **Change:** Replace plaintext-only `macSoaColumns` expect with a tag over: (Weave/stream ciphertext digest **or** post-decrypt SoA) ⊕ layout-id (perm seed) ⊕ `_EFP` ⊕ envelope `blobLen` (already in Tide salt). Fail-closed on mismatch; scrub soft env fallback on Hostile ship (keep soft only for goldens via profile flag).
- **Why:** Today integrity and confidentiality are split — env in salts, mac on clear SoA. One tag forces RE to get layout+env+cipher right together (AEAD AAD idea without AES).
- **Cost:** One extra ARX fold at build + periodic verify (already have period 8..32). Negligible vs Crest onion.
- **Risk:** Golden/env mismatch if soft fallback removed carelessly — gate with `tier===hostile && !EP_SOFT_ENV`.

### Move C — Cut MAC-seal onion to Coil (+ optional 1 outer)

- **Change:** Default Hostile open path: `Coil-open` only (or `Spark|Ash → Coil`). Disable emit of Vein→Crest fused chain; keep modules behind flag or delete from protect path. Retain idx/lane poly **on the single remaining seal** if surface diversity still wanted.
- **Why:** ~6.8k LOC / 19 layers add serial RE work once, then zero; they **inflate** prelude and maintenance without new assets. Frees eng time for Moves A–B.
- **Cost:** **Negative** runtime/size (shorter prelude). 
- **Risk:** Owner backlog momentum toward “more layers”; need explicit Lead decision that **depth on distinct assets > onion on same words**.

---

## Decision table

| Item | Decision | Notes |
|------|----------|-------|
| Lattice / Weave / Tide / envelope / Prism / Shard | **ADOPT (keep)** | Load-bearing data path |
| VIP mac + env→salt | **ADOPT (keep + harden AAD)** | Move B |
| Coil (+ ≤1 outer seal) | **ADOPT (keep)** | Hide mac/CFK |
| Pulse / Frost / Ember / Drift | **ADOPT (keep)** | Distinct assets / anti-dump |
| Non-linear VIP→row | **ADOPT** | Move A; Pushan residual |
| Domain-separated expands (document/enforce) | **ADOPT** | Incremental |
| Vein…Crest MAC onion | **REJECT (default Hostile)** | Vanity; Move C |
| Further Crest-like seal phases | **REJECT** | Same asset |
| IB2 / Prometheus XOR as upgrade | **REJECT** | Weaker than Lattice |
| Dual-VM for crypto | **DEFER** | Prefer keyed SoA + VIP perm |
| GF/table AEAD under bit32 | **DEFER** | Prefer ARX MAC + AAD |
| Glass / fold/idx surface poly | **DEFER growth** | Keep existing; don’t add seal layers for poly |

**Executive:** Spine unchanged. Real RE-cost left is **bytecode organization (VIP perm)** + **single integrity object over cipher∥layout∥env**, not another Eternal-\* onion on Coil words. Cut redundant mixers; spend the budget on A and B.
