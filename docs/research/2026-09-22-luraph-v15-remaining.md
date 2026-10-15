# Luraph v15 remaining breaks vs Eternal 0.43

## What Luraph still leaks

1. **XOR-stream in `readu8`.** Byte is `bit32.bxor(k, buffer.readu8, k2)`. Inverse of XOR is XOR. A tracer that captures the two keys recovers plaintext of the serialized blob in one pass. Lazy per-read decrypt means there is no dumpable buffer — but the *algebra* is still XOR, so a mill-hook analogue recovers every byte.
2. **Handler table wrap.** The VM builds a table of live functions, then a later driver copies fields to locals. `setmetatable` on that table between those two moments intercepts every handler. `run_v15.py` does this.
3. **PRECHECK is optional.** `LPH_PRECHECK` is user-provided. Skip it and the rest of the VM still runs. The check's return keys the XOR stream — if the user never writes a PRECHECK, the stream key is a build constant.

## What 0.42 did

- Mill *keystream* is ARX (add/rot/xor), not a XOR stream. Styles 1/4/5 had no round loop; salt is `salt ^ (rounds × FNV)` so round count binds every style.
- VIP dual-bank and table dispatch are binary trees. K2 dispatcher is an if-chain. There is no live function table to wrap.
- Cipher seal is not optional. mill(1)+mill(2)+mill(3) + 17 live C15 cells + live Velum/Twelve + mixer lits fold into iat.

## What 0.43 adds (the remaining linear apply)

- mill *APPLY* was still `p + kx + ky` — linear in the payload, isomorphic to Luraph's XOR-stream at the last mile. Now `rotl(p+kx, r) ⊕ ky`. Inverse of XOR is wrong *and* inverse of ADD is wrong.
- mill *bytes* ADDed ky in JS while Pulse/Tide Lua already XORed ky. That JS↔Lua split was a decrypt-break. Unified to rotl + add(kx, CBC prev) + xor(ky).
- Seal folds `millEncryptU32(depthWord(31), key, 4)` so patching the APPLY algebra (not just the keystream function) garbles iat.
- Remaining mixers that 0.42 missed: KSA IV, Velum mix, Twelve mix, Iridium mqC[0], ASASA iv/kSel, Vesper S-box seed, VIP-MAC seed/oddMul, Weave rounds.

## What we still refuse

`load()` / `loadstring`, `error()`, peelable AT checklists, `(_ENV or _G)` clones, fused handler prefixes, interned `Players`/`GetService`/`debug.info`.
