# Phase 69 — Knot: non-linear Lattice

Standing bans unchanged: no AES/ChaCha, no stack VM, no Kick/freeze, extra-at/poly-at/dump mill off, no Vein→Crest XOR onions.

## Why

Lattice-2 was ARX + odd-mul affine. Lattice-4 added pair-ARX and a position wave. All of that is linear or affine. A known-plaintext of K plus a symbolic solver treats the mill as a matrix. Aegis (Phase 65) already wraps Lattice with an outer S-box rebuilt from seed — that is a different algebraic family *around* Lattice, not inside the rounds.

GÖREV 2 asked for a non-linear step **each round**, depending on the previous round's output, with a per-build 256-entry table that is **not dumped as plaintext**.

## Knot

| Piece | What |
|---|---|
| S | Fisher-Yates permutation, per-build |
| Round | `prev = salt + r·roll + 1`; `b[i] = S[(b[i]+prev) mod 256]`; `prev = b[i]` |
| Wire | `wire[i] = (S[i]·oddMul + add + i·roll) mod 256` |
| Runtime | Decode wire once → S, INV. Peel uses INV only. `_kw` is nilled. |
| Lattice-2 | Knot after ARX, Knot after affine |
| Lattice-4 | Knot after ARX, affine, pair, wave |

Decrypt walks the chain backwards using the ciphertext byte as the next `prev` — same as CBC through an S-box.

XOR of the wire table is the wrong inverse. Affine peel needs `invMul`.

## Not done

- Dual clear-IR VMs (deferred).
- Replacing Aegis with Knot (they stack; Aegis stays the outer SPN).
