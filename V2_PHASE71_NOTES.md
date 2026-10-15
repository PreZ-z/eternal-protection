# Phase 71 — Outer surface lock

Standing bans unchanged.

Hostile dumps still spelled `type`, `error`, `select`, `math.floor`, `load`, `__index`, `__metatable`, and `"table"` / `"function"` on the envelope. Those are not Lua keywords — they are greppable AT/runtime shape.

`lockHostileSurface` walks the ship form the same way as the bit32 belt: long-bracket blobs and quoted strings stay, everything else is rewritten. Metamethods become `[decimal]` keys so `{__index=…}` is gone. Type-name string tokens are rewritten in a second walk that is allowed to see quotes.

`os` / `game` / `task` / `next` are not in the full-file list (luraph 2-letter decoy collision). They stay buried only inside rbx/envlog emit.

Invoke wrap no longer uses `obj:Invoke()` — self is passed explicitly through a one-shot closure.
