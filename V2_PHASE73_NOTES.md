# Phase 73 — Cut the 12-mixer onion

Standing bans unchanged. Knot / Aegis / hard-mba / Feistel not this change.

Phase 72 put every mixer on `eternal-mill.ts` but still stacked Spark and Ash on Coil ciphertext and inlined a bit32 imul IIFE per multiply. Hostile `print("hi")` stayed ~215KB because of that, not because mill algebra was missing.

Cut:

- MAC words = mill domain `mac`. CFK = mill domain `cfk`. Salt = mill domain `salt`. No Spark/Ash peel.
- `emitMillFnLua` emits `_mimul` / `_mrotl` / `_mrotr` once, then one style-baked `_mill`.
- Pulse codec is one pair of functions, reused for nested protos.
- `mill-domains.ts` is the barrel. Domain files keep SoA/UV/pool encode, not a second mixer.
- Hostile log: `mill=1 millStyle=0..5 millDom=10`.
