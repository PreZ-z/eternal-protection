# Research note — AI deobfuscators vs Hostile Luau one-liners

**Date:** 2026-09-16 (Europe/Istanbul)  
**Audience:** Eternal Protection Lead  
**Scope:** Public evidence only. Defensive architecture — no PoCs.  
**Against:** `ARCHITECTURE_V2.md`; priors `2026-09-16-real-crypto-and-mixer-redundancy.md` (Moves A/B/C), `2026-09-16-crypto-design-target-feistel-sponge-ksa.md`, `2026-09-09-pushan-vpc-anti-devirt.md`.  
**No sprawl:** do not reopen vanity Eternal-* mixers; keep Feistel/sponge/KSA post-P0 target consistent.

---

## Sources

| ID | Kind | URL |
|----|------|-----|
| ELAS | Evidence — Claude Opus 4.6 vs Tigress + LLM-targeted obfuscation | https://www.elastic.co/security-labs/threat-command/llm-reversing-vs-llm-obfuscation |
| CODEB | Evidence — LLM deobfuscation declines with complexity; literal encrypt hardest | https://arxiv.org/html/2504.10557 |
| ARX25 | Evidence — LLM asm deobfuscation; CFF+MBA cost; hallucination patterns | https://arxiv.org/pdf/2505.19887 |
| AGENT | Evidence — agentic RE: context/tokenization + obfuscation limit static agents | https://arxiv.org/html/2604.14317v1 |
| EXO | Vendor claim — ExoENV agentic Luau sandbox+devirt (not independent eval) | https://exoliner.wtf/exoenv |
| B5/F3 | Evidence — Luraph RE: intercept/unpack beats static; constants need 2nd solve | https://birk.blog/lua_virtualization_part_5/ · https://ferib.dev/blog/lua-devirtualization-part-3-devirtualizing-luraph/ |
| MS-R | Community anecdote — ChatGPT rewrites *after* specialized MoonSec dump | https://www.reddit.com/r/robloxhackers/comments/1ozb8hs/moonsec_v3_deobfuscator/ |
| DOCSB | Opinion/marketing — ChatGPT “Luraph deobfuscate” system prompts | https://docsbot.ai/prompts/technical/luraph-lua-deobfuscation |
| ASTRA | Branding — “GPT-6 Astra” = Roblox Studio coding assistant, not proven deobfuscator | https://ropilot.ai/ |
| CODE | In-tree Hostile | `reg-vm-v2.ts`, `eternal-envelope.ts`, `vip-soa-runtime.ts`, Lattice/Weave, traps |

---

## 1. What these tools recover today (VM + envelope Lua/Luau)

### Evidence

| Asset | Paste LLM (Claude/ChatGPT) | Agentic + tools (ExoENV-class) | Classic lifter (IB2/Luraph notes) |
|-------|----------------------------|-------------------------------|-----------------------------------|
| **Strings / K** | Weak on *encrypted* literals [CODEB]; clear/`loadstring` blobs often summarized | Vendor: string-builder rebuild + sandbox dump [EXO] | Unpack/intercept → dump; later VMs move constants out of IR [B5][F3] |
| **Control flow** | Single CFF/MBA often solved; layered VM+data → cost explode, phase-3 Tigress **0%** autonomous success in Elastic run [ELAS] | Claims CFG + hit counts from instrumented run [EXO] | Handler symbolize / VIP-CFG if VIP linear [Pushan prior] |
| **VIP / handler semantics** | Recovers *small* VM handlers when ISA ≈ known Lua and body fits context [ELAS virt successes]; private RegOp + keyed SoA not shown recovered by paste alone | Claims shuffled-ISA recover + write a devirtualizer [EXO] — **unverified** on Eternal | Dedicated deobf for known brands (IB2/Luraph versions); not generic [F3] |
| **Outer decrypt bootstrap** | Identifies “decrypt then load” *shape*; serial/keyed chains burn budget [ELAS Matryoshka] | Sandbox can *run* bootstrap and dump post-open state [EXO] | Dynamic breakpoint after unpack is the solved path [F3] |
| **Constant tables** | Hallucinated/partial tables common when encrypted [ARX25][CODEB] | Snapshot of live tables post-decrypt [EXO] | Dump after open; encrypt-until-use forces 2nd solve [B5] |

**Astra-class:** treat as **frontier agentic RE** (Claude/ChatGPT + tools), not the Ropilot “Astra” coding brand [ASTRA]. No public third-party paper that Eternal Hostile one-liners are fully recovered by paste-only LLMs.

### Opinion (tagged)

- Paste-into-ChatGPT is a **beautify + summarize** threat, not a VM lifter. Community “ChatGPT deobfuscated Luraph” usually means *post-dump rewrite* [MS-R][DOCSB], not envelope+VIP lift.  
- Real Hostile risk is **agent + sandbox** (run envelope → dump SoA/K) or human with dedicated Eternal lifter — same as V2 success metric.

---

## 2. Top 3 countermeasures (raise LLM/static cost — structural)

1. **Context / one-line density + anti-beautify** — Keep ship form as densified one-liner; resist formatter-friendly whitespace; force any paste path to saturate context before handlers are readable [ELAS][AGENT]. *(Already: `collapseLuaToOneLine` + `densifyLuaOneLine` + `antiFmt`.)*
2. **Missing semantic anchors + keyed IR until use** — No clear opcode names, recognizable LOADK/JMP shapes, or plaintext K/SoA at rest; Lattice/Weave/Feistel columns + lazy K; intercept ≠ strings [B5][CODEB][ELAS]. Kill “explain this Lua” shortcuts by removing tokens models latch onto.
3. **Non-linear VIP + cheap decoys that satisfy the model** — `next[]`/perm so VIP≠dense PC [Pushan]; ≥2 fake Lattice/Tide/Weave openers that poison state if followed [traps]; thin plausible cover so blind agents stop early [ELAS Double Fond] — **without** size-blowup vanity onions (Move C).

*Defer:* mass decoy banks, dual clear-IR VMs, Vein→Crest stack — REJECT per crypto note.

---

## 3. Already have vs gap (Hostile path)

| Capability | Status | Notes |
|------------|--------|-------|
| Outer ARX envelope + decrypt→load bootstrap | **Have** | `eternal-envelope.ts`; Tide len-bind |
| One-line ship + densify / antiFmt | **Have** | Phase 8/24; Hostile default |
| VIP SoA (no flatten) + binary-tree/poly dispatch | **Have** | `vip-soa-runtime.ts` |
| Lattice-4 K + Weave/stream SoA + Prism/Shard | **Have** | Load-bearing data path |
| Move A non-linear VIP (`next[]`) | **Have** | Wired in `reg-vm-v2` / handlers |
| Move B sponge tag (cipher∥layout∥env∥blobLen) | **Have** | `eternal-sponge-tag.ts` on Hostile mac |
| Feistel payload + KSA domains | **Have** | Beside Lattice/Weave; not vanity mixers |
| Hostile decrypt traps (≥2 fake openers) | **Have** | `hostile-decrypt-traps.ts` |
| Thin Glass / method-table decoys (~20) | **Partial** | Surface only; not Elastic-scale “satisfy then stop” cover |
| Handler bodies strip semantic anchors post-open | **Partial** | Poly naming/nest; opcode *behavior* still human-readable after open |
| Anti-pattern for “explain this Lua” (prompt-resistant surface) | **Gap** | No dedicated misleading cover story / API façade for blind LLM |
| Defense vs agentic *sandbox dump* after envelope open | **Gap** | Static layers ≠ anti-dump at runtime; Pulse/wipe help but not complete |
| Measured LLM eval on Eternal Hostile samples | **Gap** | No in-repo benchmark vs Claude/ChatGPT/ExoENV |

---

## Decision (V2 impact)

| Item | Decision |
|------|----------|
| Keep envelope one-line + densify + Lattice/Weave/envelope + Move A/B + Feistel/KSA + traps | **ADOPT (keep)** — already aligned with §2 |
| Add Elastic-style “benign cover” façade for blind paste agents (small) | **ADOPT (narrow)** — one plausible Roblox-utility surface; size-capped; not AD theater |
| Strip/mutate post-open handler token shapes (anti semantic anchor) | **ADOPT (incremental)** — poly emit only; no new mixer modules |
| Vanity Eternal-* onions / dual clear VM / mega decoy | **REJECT** |
| Full agentic-sandbox anti-dump redesign | **DEFER** — needs separate note; weekly limit |
| In-tree LLM Hostile eval harness | **DEFER** — after P0; useful but not this week |

**Executive:** Paste LLMs today recover *summaries* of classic transforms, not Eternal VM+envelope end-to-end. Raise cost with density, keyed IR, non-linear VIP, and cheap decoys — already mostly shipped. Residual gaps = blind-agent cover story, post-open handler anchors, and sandbox dump — not more mixers.

---

## Addendum (2026-09-23) — v0.49 what actually shipped

The three gaps above are narrowed, not closed.

| Gap | v0.49 | Honest limit |
|-----|--------|----------------|
| Benign cover | One Roblox-utility façade, size-capped (~1.4KB). A second small table is a real VM-shaped program and is never entered. | A reader who searches for `bit32` or the stepper still finds the VM. The cover is for a blind paste that stops early. |
| Post-open anchors | Simple ops run through one stepper. LOADK / MOVE / JMP have more than one spelling. SUPER payloads are sealed per slot and re-keyed after the call. | The stepper source is in the image. Roblox has no `load`, so the Lua of that one function cannot be put back under a cipher between calls. |
| Sandbox dump | Primitive ids and SUPER payloads are ciphertext except for the slot that is inside a call. | A dump *during* a call sees that one id in the clear. A dump of the function prototypes sees the stepper. Opcode *programs* are sealed; the interpreter that runs them is not. |
| Measured LLM eval | `engine/scripts/hostile-agent-eval.mjs` is a structural oracle (recovered / partial / not recovered). It does not call a model. | A structural "not recovered" is not an LLM measurement. Do not quote it as one. |

Crypto decision: keep the existing MAC / mixer stack. Do not add another onion. The diversity that matters here is per-proto dialect, fusion, cursor split, and handler family — not a tenth cipher.

v0.49 is a cost increase against "one opcode map for the whole image" and against a mid-run dump of every handler body. It is not a proof of unbreakability. Halting-problem limits and the visible stepper both still apply.

## Addendum (2026-09-23) — v0.50 size and client boot

The 3 MB Hostile image was not another cipher. It was decimal SoA, K, and ciphers15 tables compiled again by Aether. v0.50 packs those ciphertext columns (count + checksum + position mask + base85) and yields the boot. That removes a lifter's flat `{n,n,n}` array without adding a mixer. The checksum fails closed into the existing sponge.

The Aether env now names Roblox UI types and common executor globals so a client/executor script can resolve them when the host has them. The names are visible in the interpreter. That is intentional: Roblox `_ENV` is nil, so the identifier has to appear. It does not make the VM unread.

Do not read a finished VNC run as native speed. Yields exist so the client does not time out. The stepper is still source. Not unbreakable.

## Addendum (2026-09-23) — v0.51 the 3 MB was the op encoding

v0.50 packed columns in the VIP *source*. Measured Hostile VNC was still `ops≈1.4e6` and `ship≈3.2MB`: Aether's table builder is four ops and a constant per integer, and a second base85 of already-random ciphertext does not shrink the ARX image. v0.51 compiles a pure integer array (and the per-proto dialect / operand-perm tables) to one opcode and one raw blob inside that same image. A second ASCII coding was removed; the outer image is already base85. Same script, same seed: ship 1,303,061 bytes, 234,110 ops, `compiled=1`.

A trace that runs the opcode still obtains the column and the dialect map. Packing is a cost increase for a static dump of `{[local]=canon}` and of one constant per operand. It is not unreadability, and it is not a new mixer. The stepper stays in the image. Not unbreakable. An obfuscated loop still will not hit a native millisecond budget; the client should get past boot instead of dying on a 3 MB walk.



