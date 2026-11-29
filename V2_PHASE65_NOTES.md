# Phase 65 — Aegis: real layers, not bit32 reverse

Standing bans unchanged: no AES/ChaCha, no stack VM, no Kick/freeze, extra-at/poly-at/dump mill off.

Friend dump (GAY-LOGGER / 6Vms) + AI recovered plaintext because:

1. Every mill was `bit32.bxor` / `lrotate` — hook bit32, invert, done.
2. VIP bootstrap bulk-decrypted **all** K strings at init (`nAll(K)`). Dump-after-open was plaintext.
3. “Layers” were the same algebraic family stacked (Vein→Crest already rejected). That is not Luraph-class.

## What shipped

| Layer | Family | Why bit32 reverse fails |
|---|---|---|
| Aegis SPN | 256-byte S-box + add/mul mod 256 | No XOR. Logger on bit32 sees nothing. Inverse is the inverse S-box, per-build. |
| Encrypt-until-use | Lazy `openK` + RK cache | K table stays ciphertext. Only constants the VIP actually hits materialize, in a per-activation cache, never written back. |
| Stage-0 nested VM | 5-op table interpreter | S-box is *built* by a VM from an AT-bound seed. Skip Stage-0 or skip AT → wrong substitution → garbage strings. |
| String-hook AT | linedefined on char/byte/sub/concat | GAY-LOGGER hooks these. Residue adds into iat. Spoof or skip garbles Aegis seed + Weave/Tide. |

Lattice remains ARX (no S-box inside ELC). Aegis wraps Lattice as a **different** family — not another XOR onion.

## Wire order (strings)

```
mill → nexus → helix → lattice → Aegis SPN → (Hostile) Tide
```

Runtime Hostile:

```
AT sites (geom, envlog, rbx, strhook) → Stage-0 builds S
→ tide bulk peel (still Aegis+Lattice tables)
→ VIP loop: RK/LOADK → openK copies one slot → Aegis peel → Lattice peel → string
```

Lite/Standard keep bulk walk but Aegis is the outer mill (bit32-free peel first).

## Not done (and not this phase)

- Dual clear-IR VMs (intercept wins unless IR stays keyed — already deferred).
- Re-enabling Vein→Crest MAC onions (rejected).
- Making decryption mathematically non-invertible (runtime must open strings; hardness is *when* and *with what primitive*).
