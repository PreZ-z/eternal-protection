# Phase 56 — Roblox integrity AT + Helix K

## AT swap
Owner delivered two suites. Both are in `eternal-rbx-at.ts` (16 families, shuffled, lattice-folded).

Kept from V2:
- Geometry 8-law (`eternal-geom-at`)
- Physics probes (Vector3 / Color3 / CFrame / Part size) inside rbx-at
- Anti-hook (`eternal-envlog-at` — print linedefined, nups, iscclosure, getrenv cloak)

Removed from the ship path:
- Inner dump mill (debug.get* 27 sites) — not emitted, not folded
- Extra-at (loom…vault)
- Poly identity lattice

Not copied from owner scripts: Kick, `while true` freeze, TEST_MODE prints. Fail is `error()` / wrong Weave/Tide keys.

Deferred (spawned, not lattice-folded): `task.wait(0.2)` and `Heartbeat:Wait` — they cannot block Invoke / key mix.

## Helix K
`helixEncBytes` even/odd split + per-byte xor; `uniqueByteSalt(k0, idx, len)`.
Encrypt: Helix → Lattice. Decrypt: Lattice⁻¹ → Helix⁻¹.
Lite Lattice-2, Standard/Hostile Lattice-4.

## Tests
semantic-layers: rbx-at + helix-k
fengari: `npm run rbx-at`
smoke: rbxAt=1 helixK=1 extraAt=0 polyAt=0 innerDump=0
