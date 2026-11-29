# Design target — Unbalanced Feistel + sponge tag + ARX/T-fn KSA

**Date:** 2026-09-16 (Europe/Istanbul)  
**Audience:** Lead (Eternal Protection)  
**Status:** **DESIGN TARGET post-P0** — interfaces only; no new phases until P0 green  
**Against:** `ARCHITECTURE_V2.md` (RegOp → Protect → VIP SoA + ESB Hostile; stack banned; custom Eternal crypto only)  
**Priors:** `2026-09-16-real-crypto-and-mixer-redundancy.md` (Moves A/B/C); in-tree `eternal-cipher.ts` (Lattice), `eternal-weave.ts`, `vip-mac.ts`, `env-fingerprint.ts`, `eternal-envelope.ts`, `elite-isa.ts`

---

## Goal

Raise real crypto hardness on the Hostile data path under Luau/`bit32`: one payload cipher with asymmetric Feistel structure, one keyed integrity tag that binds ciphertext to layout/env/length, and a domain-separated key schedule so emit never co-locates clear subkeys. Vanity Eternal-* mixers and new phase sprawl are out of weekly scope.

---

## Interfaces only

### 1. Unbalanced Feistel payload (ARX + T-function F)

Sits **beside** Lattice (K) and Weave/stream (SoA columns) as an optional payload cipher target — not a replacement for either until P0 green and a later phase is scheduled.

```ts
/** Asymmetric split: |L| != |R|; words are u32 under bit32. */
type FeistelSplit = { leftWords: number; rightWords: number }; // e.g. 1|3 or 2|3

type FeistelKey = { rounds: number; roundKeys: Uint32Array }; // from KSA domain "payload"

function feistelEncrypt(
  plaintext: Uint32Array, // length = leftWords + rightWords (block) or padded stream of blocks
  split: FeistelSplit,
  key: FeistelKey,
  F: (R: Uint32Array, rk: number) => Uint32Array // ARX + T-fn; |out| = |L|
): Uint32Array;

function feistelDecrypt(
  ciphertext: Uint32Array,
  split: FeistelSplit,
  key: FeistelKey,
  F: (R: Uint32Array, rk: number) => Uint32Array
): Uint32Array;
```

`F` = existing Eternal ARX vocabulary (add/xor/rot/odd-mul) plus a T-function step (bit-parallel carry-like mix), build-unique rotates — same family as Lattice, distinct expand via KSA domain `"payload"`.

### 2. Sponge keyed tag (replaces Adler32 / soft VIP-mac path)

Hardens Move B: one tag over **cipher digest ∥ layout-id ∥ env ∥ blobLen**. Replaces plaintext `macSoaColumns` Adler/soft expect path in `vip-mac.ts` on Hostile ship; Coil still hides tag material.

```ts
type SpongeTagProfile = {
  rateWords: number;   // small (e.g. 4)
  capWords: number;    // small (e.g. 4)
  tagWords: number;    // 1..2 u32 expect
  macKey: Uint32Array; // from KSA domain "mac"
};

/** Absorb AAD then squeeze tag. Digest = fold over Weave/stream (or Feistel) ciphertext. */
function spongeAbsorbTag(
  cipherDigest: number,   // u32 fold of ciphertext columns
  layoutId: number,       // VIP perm seed / layout id (Move A)
  envFp: number,          // from env-fingerprint / _EFP
  blobLen: number,        // envelope blobLen (eternal-envelope mixSaltWithBlobLen)
  profile: SpongeTagProfile
): number[];              // length = tagWords

function spongeVerifyTag(
  got: number[],
  expect: number[],
  profile: SpongeTagProfile
): boolean;               // fail-closed on Hostile; no soft Adler fallback when tier===hostile
```

### 3. ARX / T-fn KSA (kill clear key co-location)

```ts
type KsaDomain = "K" | "soa" | "frags" | "outer" | "mac" | "payload";

type KsaSeed = { master: Uint32Array; buildSalt: number }; // master never emitted clear

/** Domain-separated subkeys; emit only opaque/lazy forms (cf. lazy K / Drift). */
function ksaExpand(
  seed: KsaSeed,
  domain: KsaDomain,
  outWords: number
): Uint32Array;

/** Emit contract: no adjacent clear literals for (K, SoA, frags, outer, mac) in one table. */
function emitKsaMaterializeLua(
  domain: KsaDomain,
  destVar: string,
  seedRef: string // runtime-only materialize path
): string;
```

Feeds Lattice / Weave / Tide / envelope / Prism / sponge / Feistel via distinct domains — formalizes prior “domain-separated expands” adopt without new vanity mixers.

---

## Placement vs Moves A / C

**Move A** (non-linear VIP→row perm) and **Move C** (prune Vein→Crest; Coil-only open, optional ≤1 outer) remain locked and in force. This note **does not schedule phases**: Feistel / sponge / KSA are the post-P0 design target that implements hardened Move B + key-schedule adopt. VIP perm + Coil-only open stay; weekly limit = interfaces only until P0 green.

---

## DEFER

| Item | Why |
|------|-----|
| Cellular Automata mixers | Research sprawl; not needed for A/B/C hardness |
| Mutated-RC4 as primary cipher | Optional later stream wrap only; not primary |
| New Eternal-* vanity mixers | Same-asset onion; REJECT per prior note |

---

## Decision table

| Item | Decision |
|------|----------|
| Unbalanced Feistel (ARX+T-fn F) payload | **ADOPT** (design target post-P0) |
| Sponge keyed tag over cipher∥layout∥env∥blobLen | **ADOPT** (replaces Adler/soft VIP-mac path) |
| ARX/T-fn KSA domain-separated subkeys | **ADOPT** (no clear key co-location in emit) |
| Move A VIP perm + Move C Coil-only / prune Vein→Crest | **KEEP** (already locked) |
| Lattice / Weave / Tide / envelope / Prism / Shard | **KEEP** (reference, don’t reinvent) |
| Cellular Automata | **DEFER** |
| Mutated-RC4 as primary | **DEFER** (optional stream wrap later) |
| New Eternal-* vanity mixers | **DEFER / REJECT** |
| New protect phases before P0 green | **DEFER** |

**Executive:** Post-P0 crypto target = Feistel payload + sponge tag + KSA. No implementation, no new phases this week — Developer implements from these interfaces after P0.
