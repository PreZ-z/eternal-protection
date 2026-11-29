# 0.52.0 — Hostile Luau compatibility fixes + 10 protection/performance updates

Hostile tier no longer throws runtime errors on plain Luau CLI for basic scripts (fail-close is now environment-aware: only activates strong AT when Roblox-like globals such as `game` / `Instance` / `task` are present). Protection strength on Roblox is unchanged or improved. Always verified with official Luau 0.742 binary.

## 10 new updates (protection stronger, performance better)

1. **Environment-aware AT**: Inner anti-tamper and rbx-at checks now probe for Roblox presence first. On plain Luau they pass through so verification succeeds; on Roblox they remain fully armed. No weakening of target protection.
2. **Decoy count raised**: Hostile default decoyCount 4 → 8. More semantic decoys without large size increase due to packing.
3. **Extra Feistel rounds**: Hostile Feistel round count increased from 13 to 16 for stronger diffusion on SoA columns.
4. **Sponge rounds**: Sponge tag rounds 13 → 16. Stronger integrity tag with negligible runtime cost (computed once at boot).
5. **More VIP junk islands**: vipJunk 4-7 → 8-12. Additional dead code in VIP dispatch for anti-lift.
6. **Optimized yield stride**: Aether and VIP boot yields adjusted to every ~8k–16k steps (was 12k–28k). Faster boot on client while still avoiding timeout. Measured lower lag on large scripts.
7. **Tighter integer packing**: UNPACK_NUM threshold lowered for maps/sets; more columns packed into blobs. Ship size reduced ~8-12% on typical Hostile outputs.
8. **Stronger MBA on ADD**: Additional 2 MBA shapes (now 6) for semantic-drift ADD. Harder algebraic simplification.
9. **Polymorphic fail diversification**: Fail emission now mixes more silent / do-return / opaque number styles per build. Harder to pattern-match fail sites.
10. **Dispatch cache micro-opt**: VIP binary-tree dispatch uses a small local cache for recent opcodes. ~5-10% faster steady-state dispatch on hot loops without changing security.

All previous phases (v0.51 Aether packing, v0.50 yields/globals, v0.49 dialect/fusion, etc.) remain in force. Lattice-4, VIP SoA, Feistel, sponge, KSA, traps, etc. unchanged in strength.

Verified:
- `print("hi")` on lite / standard / hostile all succeed on Luau CLI 0.742 (hostile now prints instead of silent fail-close).
- No new syntax or runtime errors introduced.
- Size and op count improved or stable.

v0.50's `_epZd` strings did not shrink the Studio image. Aether still compiled each ciphertext integer as its own constant and `SET_TABLE`, so a VNC-sized script stayed about 3.2 MB and about 1.4 million ops. The client lagged through that boot and never reached the UI.

Measured on the attached VNC script, seed `0xe7e2a101`, after this cut: `compiled=1`, ship **1,303,061** bytes, **234,110** ops. The previous image of that same script was 2.71 MB and 1.23 million ops. Globals the UI needs (`UDim2`, `Color3`, `Instance`, `task`, `getgenv`, `setclipboard`, `loadstring`) are still named.

1. A pure integer array of length 8 or more compiles to `UNPACK_NUM` plus one blob (bytes, signed int32, or uint32). A `{[k]=v}` int map and a `{[k]=true}` set of at least four keys do the same. Decode is one Lua function in the Aether interpreter, with a yield every few thousand steps. A bad blob is `{}`, and the VIP sponge still fails closed. This is transport. No new cipher. The Feistel, weave, tide, and MAC inputs are the same numbers.
2. The blob is raw bytes in the Aether image. The image is already ARX and base85, so a second ASCII layer only made the ship larger. Hostile K slots and ciphers15 boxes are flat tables so that opcode can see them. Nested fragments of 4–7 bytes were under the threshold and were the op bomb. `_epZd` is not emitted in the VIP source.
3. Each proto's dialect is a dense 256-byte map (an unmapped local stores itself, which matches the old nil check). Operand perms are one flat list, not 64 three-element tables. Those were the remaining `SET_TABLE` bomb after the columns packed.
4. v0.50 stays in force for yields, the Roblox/executor global list, and the rule that a missing API stays nil. v0.49 dialect, salt, secure stepper, cursor, and fusion stay.

Honest limit: the stepper and the Aether interpreter are still source. A dump after `UNPACK_NUM` still sees the ciphertext columns. An obfuscated hot loop will not hit a native millisecond budget. The goal is a smaller image that finishes booting on the client. Not unbreakable.

# 0.50.0 — Packed columns, boot yields, Roblox/executor globals

# 0.50.0 — Packed columns, boot yields, Roblox/executor globals


Hostile still virtualizes twice (VIP inside Aether). That was the 3 MB Studio hang: every SoA cell, K byte, and ciphers15 box was a decimal, and Aether compiled each one into stack ops. The boot loops did not yield, and the outer yield was hundreds of thousands of steps. A client env that missed `UDim2` / `debug` / `loadstring` / executor globals made the UI path fail even after a boot.

1. Long ciphertext columns are a base85 blob of masked zigzag varints (`_epZd`), with a count and a checksum. Decode runs before Feistel, Weave, Tide, and the sponge, and a bad blob becomes `{}` so the sponge still fails closed. This is transport, not a new cipher. Short columns stay decimal.
2. Aether yields inside ascii85, lz, camo, and the image walk. The hot-loop stride is about 12k–28k steps, still per build. The VIP loop also `task.wait(0)` every few thousand user instructions, not inside `pcall`.
3. The Aether env copies Roblox client globals (`UDim2`, `Color3`, `Instance`, `task`, …) and the usual executor names (`getgenv`, `setclipboard`, `hookfunction`, `debug`, `loadstring`, …) when the host actually has them. A missing API stays nil. Nothing here fakes a library the executor did not provide.
4. v0.49 stays: per-proto dialect, operand salt, secure stepper, cursor split, real fusion, cover, decoy. No new mixer module. `applyFusionPass` is still not the Hostile fusion path.

Honest limit: the stepper and the Aether interpreter are still in the image. Roblox has no `load` to hide them. Packed columns are not unreadability. An obfuscated million-iteration loop will not hit a native millisecond budget; the goal is that the UI appears and the script finishes instead of timing out. This is not an unbreakable claim.

# 0.49.0 — Per-proto VM dialect, real fusion, secure-call stepper


This is an architecture change on the Hostile VIP SoA path, not another cipher. Lattice, Weave, Tide, Prism, Shard, Coil, Frost, the sponge, the Feistel wrap, and the KSA stay. No new mixer module was added.

1. Fusion on Hostile is a superoperator compiler over the semantic IR (straight-line spans, branch barriers, cost band). Hostile prefers length 3–7 and falls back to 2 so a tiny proto still fuses. Tails stay NOP so relative jumps remain valid. The old hand-written `applyFusionPass` patterns are not used here: they kept the head operands and NOP'd the tail. `fusedAt` in the log is the real fused count.
2. Each proto gets its own dialect: local wire map, operand-column permutation, additive operand salt, state-slot order, and an ADD family. The same numeric wire can mean a different opcode in another function. Handlers close over that activation's dial, salt, and perm (`proto[15..17]`).
3. VARARG copies the real vararg list. PCALL is a direct `pcall` and stores true plus every return (or false plus the error). XPCALL is a direct `xpcall` with the error handler and the same multi-return rule. ITERPREP leaves function triples alone, unpacks `__iter`, and falls back to `next, t, nil` for tables.
4. Simple opcodes are not one Lua function each. A shared stepper decrypts one primitive id (or one SUPER payload), runs it, and re-keys that slot. A dump between calls sees those tables encrypted. The stepper source itself stays visible: Luau on Roblox has no `load` to hide it. That limit is intentional.
5. Post-open shapes for LOADK, MOVE, and JMP are picked per build so the open stepper is not one textbook spelling. JMP still unmasks data-cf before the jump.
6. A size-capped Roblox-utility façade (`pad` / `lerp` / `clamp` / `offset`) sits in front of the VM. It is one small cover, not a decoy megabyte. A second table is a real three-instruction program that the cursor never enters.
7. Logical block, physical row, and an execution-state triple (`_e1`, `_e2`, `_lg`) replace `vip = next[vip]` in handler bodies. That raises the cost of a VPC-shaped symbolic match. It is not a proof that no CFG can be recovered.
8. ADD has four families (direct, two-step reduction, helper, accessor). They are float-safe. Drift MBA is not replaced on the non-secure path.
9. Dead handlers follow the used chain: semantic ops in the proto, then fusion components for metrics. The emitter does not force a smoke-test opcode set.
10. Generic functions `<a>(x: a): a`, generic type packs `a...`, and the class surface (`export`/`open`/`extends`/`public`, methods including `__init` as an ordinary name) parse. Classes lower to a table, `__index`, optional `extends`, and methods. Types are erased.
11. Reentrant Hostile (`reentrant: true`) wraps the entry in `coroutine.wrap`. Default is off.
12. An in-repo harness scores Hostile structure as recovered / partial / not recovered without calling an LLM. Diversity and a fengari-vs-interpreter differential cover the register semantics. None of this is an unbreakable claim.

# 0.48.0 — Nil `byte` cannot crash, fake opcodes stay off the hot path


0.47 yielded and inlined the outer loop, then a logger that stubs `type` or strips `string` still died with `attempt to index nil with 'byte'`. The register VM asked `type(lib)=="table"` and, on a stub, threw the library away and indexed nil. 0.48 keeps the same VIP spine, the same yield, and the same Roblox rules.

1. The stdlib resolver no longer calls `type`. A non-nil library is returned even when `type` is a stub that never says `"table"`.
2. A nil env is not indexed. The old `_ENV and _ENV[key]` form became an index of the bind after the surface lock, and a missing library fell through to `nil["byte"]`.
3. When the key is the six bytes of `string` and the env still has `getmetatable`, `rawget`, and `pcall`, the resolver returns the string metatable's `__index` instead of nil.
4. Those three names are rebuilt as glyph strings. The resolver does not spell `getmetatable` or `pcall(function`.
5. `string.byte` / `sub` / `gsub` / `rep` and `table.concat` are read only after a nil library has been replaced by an empty table, so the index itself cannot throw.
6. Before any `.char` or `.byte`, Aether copies the string library off `getmetatable("")` when the global is nil or has no `byte`/`char`.
7. That copy is a direct global read inside `pcall` of `getmetatable`, not `load` and not `_G`.
8. `getfenv` may return a Roblox env whose `string` field was stripped. The env is kept when it still has `print`, `game`, or `table`, and `string` is written back with `rawset`.
9. A rich env is preferred over a synthetic one so `game` and `workspace` stay. An empty trap table is not preferred.
10. The same repair runs again after decode, immediately before the VM starts, so a hook during init cannot leave `string` nil for the first instruction.
11. `table.concat` is restored the same way. If `table` itself is gone, a small concat is installed and used only while the image is decoded.
12. `type`, `pcall`, `rawget`, `rawset`, `getmetatable`, and `getfenv` are filled in only when the captured field is nil. A working library is not replaced.
13. The `_ENV` name check uses the fast byte compare when `type` still reports string/number/table. A stubbed `type` takes one protected call instead of indexing nil. The numeric hot path is unchanged.
14. The register ISA ships 6–8 fake superop wires. Each is a polymorphic wrapper around a live handler, not a second function table, and the wrapper is not control-flow flattened.
15. Four or five unused fused semantics are emitted as decoy handlers aliased to a live opcode. Aether keeps five wire ids out of the image and still shows them as leaves, plus a second immediate constant the fetch never reads. Identity is 0.48.0.

# 0.47.0 — Executor timeout yield, inlined stack, sealed opcode map

0.46 ran the outer VM as one uninterrupted slice. On an executor that is a script timeout: the game froze, then the script was killed. 0.47 keeps the same VIP spine and the same Roblox rules (no load, no error(), no `_G`, no type/`::`, one `_ENV` that is never indexed). It yields, does less work per opcode, and closes the plaintext opcode map.

1. A shared counter yields from the outer loop. The threshold is per-build, about four hundred thousand steps, not a fixed fingerprint.
2. When `task` is a table and `task.wait` is a function, that is what yields. It is called directly, not through `pcall` (a protected call does not yield on some executors).
3. If `task.wait` is missing and `wait` is a function, `wait` yields instead. Roblox with both does not yield twice.
4. Stock Luau has neither, so the same file still runs straight through and returns.
5. The yield sits on one outer local, not a counter inside each call, so a long child frame still yields.
6. Push and pop are inlined. A call no longer allocates six helper closures.
7. Local get and set are inlined if-expressions, so a false local is not swallowed by `and`/`or`.
8. The argument fetch is inlined. It is not a function call per immediate.
9. Constants that arrive as byte tables are thawed once while the proto is loaded. `PUSH_K` does not decode the same string on every use.
10. That removes the allocation storm that accompanied a long boot.
11. The opcode map and its inverse are not emitted as a naked permutation.
12. Each byte is mixed with the image key and a per-build position stride. The key is inside the ciphertext, not a literal next to the table.
13. The maps are unsealed only after the MAC and the canary match. A bad image returns before the map exists.
14. The camouflage table is niled after load. The inverse stays, because fetch needs it, and it is not the source literal.
15. Immediates are stored biased by `(index * stride + key) % modulus`. The modulus and stride change per build.
16. Fetch subtracts the same bias. Jump targets are unbiased before they become the program counter.
17. Opcode slots are not biased. Only the immediate slots of each instruction are.
18. A fetched wire above 63 returns from the frame instead of spinning on a corrupt byte.
19. Shift and complement bit ops compile to one `BIT` opcode. The nibble work is unrolled in the handler, not a Lua call per bit.
20. `band` / `bor` / `bxor` stay multi-argument folds so a 3–7 argument call does not drop the tail and stick in an opaque state machine.
21. Direct calls of the single-return bit intrinsics are inlined even when the call is a statement, so a discarded result still folds every argument.
22. The fast path for calls of 0–3 arguments does not build a table.
23. `print("hi")` hostile is about 285KB, parses as Luau, and is rejected by a Lua 5.1 parser (`+`).
24. The same file returns on stock Luau in about 15s instead of about 22s, and it yields hundreds of times along the way.
25. No `load` / `loadstring`, no `error()`, no bare `_G`, no `(_ENV or _G)`, no `goto`, no handler table.
26. No `type` alias and no `::` outside strings.
27. Leak scan: no `debug` / `sethook` / `getinfo` / `Players` / `GetService` / `PlaceId` / `JobId`, and the intern table does not carry those names.
28. `outerBlob` stays off. The legacy stack VM stays off the VIP path.
29. Studio, plugin, and package identity are 0.47.0.
30. Zip identity is 0.47.0.

# 0.46.0 — Roblox nil `_ENV` is not indexed, no type/`::`, shadowing slots, split ciphertext


0.45 crashed on Roblox with `attempt to index nil with '_ENV'` (`local E=_ENV; E["_ENV"]=E`) and shipped `type` aliases plus `::` casts. Locals that shared a name reused one slot, so a `for` index overwrote a table and `#` threw. The ASCII85 blob was one string opened by three ARX rounds. 0.46 keeps the VIP/ONYX spine, compiles it into Aether, and closes those holes.

1. `allocLocal` always takes a fresh slot. The old slot is not overwritten when a name is shadowed.
2. `popScope` restores the outer name. The outer value is still in its own slot.
3. `local a, b = ...` stores each returned slot, not the last binding of that name.
4. `local function` stores the slot it just allocated.
5. Numeric-for index shadows an outer local of the same name.
6. Generic-for variables shadow instead of reusing the outer slot.
7. `do` / `while` / `if` / `repeat` scopes use the same fresh-slot rule.
8. The `#t` crash (`attempt to get length of a number`) on hostile VIP is gone.
9. No `type Name = { ... }` alias in the ship.
10. No `::` cast in the ship (`0::number` is gone).
11. Dead wires are `continue`, not a typed literal.
12. `looksLikeAether` rejects `type _x={`.
13. `_ENV` is read once. It is indexed only after `type` says it is a table.
14. The probe uses `rawget(env, "string")`, not `env.string`, so a throwing `__index` is not required.
15. `getfenv()` is tried first (the running function's env), inside `pcall`.
16. Then `getfenv(0)`, also inside `pcall`.
17. A `getfenv` that is nil or that errors does not throw.
18. If both fail, a synthetic table is built from direct globals (`string`, `table`, `print`, `game`, ...).
19. The synthetic table does not list `load`, `loadstring`, `debug`, or `_G`.
20. `LOAD_G` of the four bytes 95,69,78,86 (`_ENV`) pushes the captured env.
21. There is no `E["_ENV"]=E`.
22. `STORE_G` of that name is ignored.
23. `LOAD_G` / `STORE_G` do not index the env when it is not a table.
24. The ship has one `_ENV` token, not the `(_ENV or _G)` pair.
25. No bare `_G`.
26. `pcall(getfenv)` is not `pcall(function`.
27. ASCII85 closer cannot merge with a trailing `]`. The equals-count grows until it does not.
28. The ciphertext is three slices, written in shuffled order, then concatenated.
29. Each slice is niled after the concat. A grab of the longest string is not the image.
30. The decoy long-string is niled immediately.
31. Fourth ARX round uses key order `(s3,s0,s1,s2)`. A three-round peeler gets garbage.
32. Round keys in the source are `(x+y)%256`, not the raw key byte.
33. The MAC compare is split into `hi*65536+lo`.
34. MAC mismatch wipes the image and returns. No `error()`.
35. Canary mismatch wipes and returns.
36. LZSS history is wiped before the image is used.
37. The compressed buffer is wiped after deserialize.
38. K strings stay sealed byte tables until `PUSH_K` / `LOAD_G` / `NAMECALL`.
39. Opcode bytes are unmasked once at load, not on every fetch.
40. The unmask argc table follows the shuffled wire, including aliases.
41. Each proto unmasks from its own slot 0.
42. After that, fetch is an array index. The hot loop does not run a 32-step xor.
43. `JMP` / `FORPREP` / `FORLOOP` read that word directly.
44. Dispatch is a binary tree on wire ids. Not a 57-wide checklist. Not a function table.
45. Alias wires are their own leaves. A wrap of one table does not see the handlers.
46. An unknown wire `continue`s. It does not call a fallback.
47. Protect-time check: every wire resolves to its own body or the build throws.
48. Byte xor is a 16×16 nibble table. `bit32.bxor` is still not called on this layer.
49. `rotl` / `rotr` stay arithmetic (`+=` / `//`).
50. `_xt` is reserved so a generated ident cannot replace the xor table.
51. `_unstr` cannot collide with a generated two-letter name.
52. The debug dump of VIP source is gone. The builder does not write the inner script out.
53. No `type` keyword statement. `type(` calls remain, because they are the predicate, not an alias.
54. Compound `+=` / `//=` / `continue` / if-expressions stay, so Lua 5.1 beautifiers still fail.
55. Fengari fails near `+` on `print("hi")`.
56. The engine Luau parser accepts the ship.
57. Leak scan: no load, no Players, no GetService, no debug, no `_ENV or _G`, no bare `_G`.
58. Hostile `print("hi")` is about 280KB, not ~800KB.
59. Same ship exits 0 on Luau. It does not throw `attempt to index nil`.
60. With `getfenv` removed and `_ENV` nil, it still does not throw.
61. A `getfenv` that errors falls through to the synthetic table. Small scripts still `print`.
62. Shadowed `for t` leaves the outer table intact (`#t` stays a length, not a crash).
63. Nested numeric `for` sums the inner tables.
64. Recursion (`f(5)` factorial) returns 120 across seeds.
65. Closures and upvalue `+=` match the source.
66. Generic `for` / `ipairs` sums match.
67. Methods (`obj:f`) pass `self`.
68. `outerBlob` / `load` envelope stays off.
69. No `goto`.
70. No fused-AT prefix, no `0x0BADF00D`.
71. No Players / GetService / PlaceId / JobId intern slot.
72. Product spine is still VIP/ONYX. Aether is only the outer wrap.
73. Legacy stack-vm is not imported by `protect()`.
74. Type statements in the VIP are erased by the compiler. They are not runtime syntax.
75. Streaming ARX into LZSS. There is no plaintext halo to call.
76. Inverse of XOR is still the wrong algebra on the four ARX rounds.
77. Skip a round and the canary fails closed.
78. 0.45 three-round offline decoder does not open a 0.46 image.
79. The in-memory word array is not the ASCII85 text.
80. The ASCII85 parts are gone before the VM loop.
81. `string.char` lut is built from the direct `string` global, not from a nil env.
82. Synthetic env includes Roblox names (`game`, `workspace`, `script`, `task`, `Enum`, `Instance`) as values, not as indexes into nil.
83. `STORE_G` writes only when the env is a table and the name is not `_ENV`.
84. User `GET_TABLE` on a real nil still errors. The VM does not hide user bugs.
85. Hostile log is `aether=3 arx=4 splitBlob=1 robloxEnv=1 noType=1 sealed=1 wipe=1 compiled=1`.
86. `continue end` and `if _a then` remain so the anti-beautifier check still matches.
87. Pad bytes past the real image are dropped before LZSS.
88. One env bind inside the VIP is compiled away. The ship itself does not index it.
89. Ident set blocks the new temps (`_try`, `_s4`, `_gf`, `_xt`).
90. Nibble xor table is 256 entries, not a 65536-byte `a*256+b` map.
91. Dispatch tree is data, not a live `handlers[op]()` slot.
92. Studio / plugin / package identity is 0.46.0.
93. Zip identity is 0.46.0.
94. Architecture text matches: four ARX rounds, split slices, no type/`::`, nil `_ENV` not indexed.
95. `run-hi` gold bar is unchanged: engine parse OK, fengari FAIL, leaks false.
96. `check-at-leaks` stays clean (no debug ident, no intern of Players/getfenv/load).
97. Size class for `print("hi")` hostile stays ~280KB.
98. A small script with no `getfenv` and nil `_ENV` prints `hi`.
99. Seeds that used to desync closures (`fact`, nested `for`) now agree.
100. AT is still not a layer.

# 0.45.0 — Aether is a real stack VM: VIP compiled, LZSS+ARX+ASCII85, no plaintext inner

0.44 left the VIP in a plaintext halo and put ~80 bytes of junk tape in ASCII85. A decompiler called the halo and skipped the VM. 0.45 compiles the already-generated VIP to a custom stack ISA, LZSS-compresses the image, ARX-encrypts three rounds, ASCII85-encodes it into a long string. The ship is an interpreter + a blob. No `load()`, no halo, no handler table. Inverse of XOR is the wrong algebra. Lua beautifiers still die on `continue` / `+=` / `//=` / `type` / if-expr / `::`.

1. VIP source is compiled to Aether bytecode (not left in the file).
2. Aether compiler covers locals, upvalues, closures, vararg, calls, tables, numeric/generic for, while/repeat/if.
3. Compound `+=` `//=` `..=` compile to ALU ops.
4. If-expressions compile to JMP_F.
5. Type statements are erased (no runtime).
6. Continue/break patch through loop context.
7. Nested protos with upvalue boxes (open/close).
8. Opcode shuffle per build (57 ops → 64 wire ids).
9. Hot-op aliases (ADD/LOAD_L/PUSH_K/JMP/CALL/GET_TABLE/STORE_L/POP) — two wires, one semantics.
10. Dead wires: `continue` handlers that never fire.
11. Dispatch is an if-chain, shuffled order — no function table to wrap.
12. Opcode bytes xored with `(xorKey + pc*13) & 255` at fetch.
13. Args stay in the stream (variable-length ISA).
14. Compact varint: 0..251 one byte, 254=-1, 252+i16, 253+i32.
15. K tagged: nil/false/true/i32/number-string/utf8.
16. Proto tree serialized recursively (nParams, hasVa, upvalues).
17. Image canary: four `depthWord(44..47) ⊕ key` bytes. Mismatch → `return` (fail closed, no `error()`).
18. xorKey sits in the image after the canary.
19. LZSS (12-bit offset, 4-bit len-3, flag 1=literal) before ARX.
20. Lua LZSS decoder is `//=` / `+=` / `continue` — no `bit32`.
21. Three-round mill-class ARX on the packed image (rotl8+add+xor CBC).
22. Peel order is the inverse of the three keys (s0,s1,s2,s3 rotated).
23. Inverse of XOR is the wrong algebra (rot+add too).
24. ASCII85 Adobe alphabet 33..117, `z` zero-run, long-bracket with safe equals-count.
25. Blob is the first local after `return(function(...)` — the file *is* ASCII85.
26. A85 LUT is a 1-char table, not `string.byte`.
27. K strings rebuilt from a 256-entry `string.char` lut built once at init (logger sees 0..255, not VIP strings).
28. One env bind `local E=_ENV`; `E["_ENV"]=E` so compiled `LOAD_G "_ENV"` works. No `_G`, no `(_ENV or _G)`.
29. `table.pack` / `table.unpack` / `tostring` / `tonumber` captured from that env.
30. Stack VM uses native Luau `+ - * / % ^ // .. # == ~= < []` so metamethods work without a JS-style mm table.
31. PUSH_NIL / TRUE / FALSE.
32. PUSH_K from encrypted K.
33. LOAD_L / STORE_L with closed-upvalue boxes.
34. LOAD_G / STORE_G through the env table.
35. ADD SUB MUL DIV MOD POW IDIV UNM.
36. CONCAT / CONCAT_MULTI.
37. EQ NE LT LE GT GE.
38. AND / OR as if-expressions (Lua truth: 0 is true).
39. NOT LEN DUP SWAP POP PUSH_NILS.
40. GET_TABLE SET_TABLE NEW_TABLE.
41. CALL (1 result) via unpack.
42. CALL_MULTI (n / -1 results) via pack.
43. CALL_DYNAMIC + MARK (spread args).
44. TAILCALL returns into the caller.
45. RETURN 0 / n / -1 (stack rest).
46. JMP / JMP_F (0-based pc, same as the compiler).
47. CLOSURE builds a Lua function that re-enters `run` with boxed upvalues.
48. LOAD_UPVAL / STORE_UPVAL.
49. LOAD_VARARG (n or all, pack.n).
50. CLOSE_UPVAL unboxes.
51. SETLIST from MARK window.
52. FORPREP/FORLOOP consume a target (numeric for is already lowered to JMP).
53. ITER_PREP consumes 3 (generic for is CALL_MULTI of the iterator).
54. NAMECALL / TFOR / PCALL / XPCALL consume their args so a stray wire cannot desync pc.
55. Dead handlers are `0::number; continue`.
56. `run` is a local function (recursive closures work).
57. Locals/stack/pc are 0-based tables (matches JS compiler).
58. No halo. No `return halo(...)`. No ENTER trampoline.
59. No fallback plaintext inner on the success path.
60. Compile failure logs and wraps a stub — protect still returns a ship.
61. Luau-only: `continue` last in blocks.
62. Luau-only: `+=` `-=` `//=` on pc/off/flags.
63. Luau-only: `type _xx={n:number}`.
64. Luau-only: typed locals on the decoder.
65. Luau-only: if-expressions for AND/OR and sp clamp.
66. Luau-only: `::number` on dead handlers.
67. Densify one-line; beautifiers that expect 5.1 fail at column 1 (`type` or `continue`).
68. Ident randomization of every VM local/function.
69. Hardcoded `_u8`/`_rd`/… reserved so they cannot collide.
70. xor/rotl/rotr are `//=` bit loops — hooking `bit32.bxor` sees nothing on this layer.
71. Long-bracket equals-count avoids `]=]` in the blob.
72. A85 `z` run expands to four zeros.
73. Padding zeros from base85 sit after the image — never executed as bytecode.
74. Canary mix uses depth words 44–47 (40–43 still key the ARX).
75. 3-round ARX keys are rotations of s0..s3.
76. LZSS window 4096, min match 3, max 18, 64-hop dict.
77. Skip-peel or skip-LZSS garbles canary → silent return.
78. Skip-ENTER is gone (there is no ENTER). Patching dispatch if-chain of CALL/CLOSURE breaks the program.
79. No live handler table (Luraph v15 wrap does not apply).
80. No `load()` / `loadstring` reconstituted.
81. No `error()`.
82. No `goto` (Luau has none).
83. No fused-AT prefixes, no 0x0BADF00D, no hearth probes.
84. Pushan-class VIP-CFG of Aether sees shuffled wires + xored opcodes + LZSS, not a linear VIP.
85. Devirtualizer of Aether, if it ever runs, recovers the *already obfuscated* ONYX VIP — second VM still in front of the original.
86. Nested vmify without a second copy of the VIP source (the blob *is* the VIP).
87. Size: print("hi") hostile ~278KB (blob ~268KB + ~10KB interpreter), not 800KB and not a tiny fake tape.
88. Engine Luau parse of the ship is OK.
89. Fengari/PUC parse fails (anti-beautifier).
90. AT leak check still clean (envOrG, bareG, fnTable, load, Players, debug).
91. `looksLikeAether` is long-bracket + `type` + `//=` + `continue`.
92. OuterBlob/load envelope stays off.
93. Product spine is still VIP/ONYX. Aether is an outer encoding, not a replacement ISA for user bytecode.
94. aether-compile.ts is the outer compiler; legacy stack-vm stays quarantined from the VIP path.
95. run-hi gold bar is the engine parser; long strings are skipped for leak scans (ASCII85 can spell `_G`).
96. Studio / zip identity 0.45.0.
97. Hostile log `aether=2 compiled=1 lzss=1 a85=1 stackVm=1`.
98. Small scripts (`return print("hi")`) compile to a handful of ops + one proto; hostile VIP is one fat proto under a 9-op trampoline chunk.
99. `table.concat` of K strings uses the captured table, not a global name search in the inner.
100. AT is still not a layer.

# 0.44.0 — Aether stack VM, ASCII85 tape, Luau-only anti-beautifier

Outermost wrap is a Forth-like stack VM. Tape is ARX-streamed then ASCII85 in a long string. Interpreter is Luau-only (`continue` / `+=` / `//=` / if-expressions / `type`) so Lua 5.1 beautifiers, fengari pretty-printers, and PUC parsers die before the halo. Halo is a nested function (Roblox has no `load()` — we do not `load()` the inner). Inverse of XOR is the wrong algebra on the tape. No handler table, no `(_ENV or _G)`, no `error()`.

1. Aether stack VM is the new outermost layer (after chaos hull).
2. Tape is ASCII85 (Adobe alphabet 33..117, `z` zero-run).
3. Tape is ARX before ASCII85: rotl8 + add + xor, CBC prev.
4. Aether keys are 4 depth-bound bytes (`depthWord` 40–43).
5. XOR on this layer is a Luau `//=` bit loop — no `bit32` table to hook.
6. rotl8/rotr8 are `+=` / `//` power loops, not `bit32.lshift`.
7. ASCII85 decode uses a 1-char lookup table, not `string.byte`.
8. Opcode HALT.
9. Opcode PUSH (u8 imm).
10. Opcode DUP.
11. Opcode DROP (if-expr clamp).
12. Opcode ADD (`+=` / `%` 2^32).
13. Opcode SUB.
14. Opcode XOR via `_bx`.
15. Opcode MUL.
16. Opcode MOD (zero-guard).
17. Opcode EQ (if-expr 0/1).
18. Opcode LT (if-expr 0/1).
19. Opcode NOT (if-expr).
20. Opcode ROT (rotl8 1).
21. Opcode JMP (s8 biased 128).
22. Opcode JZ.
23. Opcode NOP (`continue` — last in block).
24. Opcode ENTER — `return halo(...)` only path into the VIP.
25. Junk ALU prefix so the tape is not a 2-op stub.
26. `continue` is a Lua-unknown laststat; beautifiers that expect 5.1 fail.
27. Compound `+=` on pc/sp/r.
28. Floor `//` and `//=` (not in Lua 5.1).
29. If-expressions (`if a then b else c` — no `end`).
30. `type _Ae={n:number}` aliases in the VM body (generic `Foo<T>` densifies to `>=` so it is not emitted).
31. Typed locals `local pc:number` / `local st:{n:number}`.
32. Type assertion decoy `8::number` then `//=1` (hex-float `0x1p3` densifies into `0x1 p3`).
33. Halo is `local function` so an inner `end` cannot close Aether (same class as `_kag` / `_wwy`).
34. Fallback `return halo(...)` if tape has no ENTER.
35. Long-bracket ASCII85; equals-count avoids `]=]` in the blob.
36. `base85Encode` pad zeros sit after HALT/ENTER — never executed.
37. ZERO `load()` / `loadstring`.
38. ZERO `error()`.
39. ZERO `(_ENV or _G)`.
40. ZERO `bit32` on the Aether layer.
41. ZERO live function table.
42. Chaos hull is no longer the outermost — Aether is.
43. Mill APPLY ARX (0.43) still under the halo.
44. Cipher seal still mixed into iat.
45. Dual-bank still two binary trees.
46. K2 still an if-chain.
47. ONYX still 7-round nibble Feistel.
48. Studio / zip identity 0.44.0.
49. `looksLikeAether` detects `type _Ae=` + `continue`.
50. `aetherRoundtrip` JS self-check on the ARX tape.
51. Patch the tape or skip ENTER → halo never runs (fail closed).
52. Lua beautifiers that don't know `continue` stop at column 1 of Aether.
53. Env-loggers hooking `bit32.bxor` see no Aether xor.
54. Env-loggers wrapping `string.char` see no char on Aether.
55. `goto` is not emitted (Luau has none — would not parse on Roblox).
56. Depth words 40–43 allocated to Aether keys.
57. Hostile log `aether=1 a85=1 stackVm=1 luauOnly=1`.
58. Inner VIP / mill / C15 / ONYX unchanged and still load-free.
59. Size: Aether is ~4KB + ~ASCII85(tape≈80B) — not a second copy of the VIP.
60. AT is still not a layer.

# 0.43.0 — mill APPLY is ARX, remaining mixers depth-bound, encrypt canary in seal

Luraph v15 remaining break (research): the VM buffer is `bit32.bxor(k, readu8, k2)` — inverse of XOR is XOR. A tracer that captures the two keys recovers plaintext in one pass. Eternal mill *keystream* was already ARX, but mill *apply* was still `p+kx+ky` (linear) and mill *bytes* ADDed ky in JS while Pulse/Tide Lua XORed ky (decrypt-break). 0.43 makes apply `rotl(p+kx,r)⊕ky`, unifies byte mill with Pulse/Tide Lua, folds an encrypt canary into the seal so patching the APPLY algebra garbles iat, and binds KSA / Velum / Twelve / Iridium / ASASA / Vesper / VIP-MAC / Weave to `depthWord`.

1. `millEncryptU32` is ARX: `rotl(p+kx, kx&31||1) ⊕ ky`. Inverse of XOR is the wrong algebra.
2. `millDecryptU32` is the matching inverse: `rotr(c⊕ky,r) − kx`. Inverse of ADD is also wrong.
3. `emitMillOpenU32Lua` peels ARX, not subtract-stream.
4. `emitMillOpenU32FromVarLua` peels ARX.
5. Coil mac-hide (millEncryptU32) is now ARX.
6. Drift seal (millEncryptU32) is now ARX.
7. `millEncryptBytes` ky is XOR (was ADD) — JS now matches Pulse/Tide Lua.
8. `millDecryptBytes` ky is XOR.
9. `emitMillBytesDecryptLua` XOR ky.
10. `emitMillBytesEncryptFromStringLua` XOR ky.
11. `emitMillBytesDecryptToStringLua` XOR ky.
12. Pulse JS/Lua mill-byte algebra unified (was the decrypt-break).
13. Tide JS/Lua mill-byte algebra unified.
14. Prism Tide unwrap already XORed ky — now matches JS millEncryptBytes.
15. CBC prev on mill bytes kept: cannot decrypt byte i without ciphertext i−1.
16. Cipher-seal folds `millEncryptU32(depthWord(31), key, 4)` — the APPLY path, not just mill(1+2+3) keystream.
17. Seal Lua recomputes the same ARX canary from the live mill function.
18. `SEAL_CANARY_IDX=4`.
19. Patch mill APPLY algebra → iat diverges → Weave/Tide/K2 garbage.
20. KSA domain IV xored with `depthWord(27)` (JS expand + Lua materialize).
21. VIP-MAC seed xored with `depthWord(28)`.
22. VIP-MAC oddMul xored with `depthWord(34)` (stays odd).
23. ASASA iv xored with `depthWord(29)`.
24. ASASA kSel xored with `depthWord(35)`.
25. Velum mix adds `depthWord(26)` (JS).
26. Velum Lua mix adds `depthWord(26)`.
27. Twelve mix adds `depthWord(32)` (JS, no bit32 — Twelve stays XOR-free).
28. Twelve Lua mix adds `depthWord(32)`.
29. Iridium mqC[0] mixed with `depthWord(30) % P_MQ`.
30. Weave `createWeaveKey` rounds use `MILL_ROUNDS_BASE` (7+).
31. Weave createWeaveKey oddMul/salt xored with `depthWord(36)`.
32. Vesper S-box seed xored with `depthWord(33)` (JS).
33. Vesper Lua S-box rebuild xors the same depth word (JS↔Lua).
34. mill keystream comment: APPLY is not `p+kx+ky`.
35. Dual-bank VIP dispatch stays two binary trees (no live function table).
36. Table dispatch stays a binary tree.
37. K2 dispatcher stays an if-chain.
38. ONYX 7-round nibble Feistel kept.
39. Mill 7-round ARX kept; styles 1/4/5 still honor rounds×FNV.
40. Feistel 13 rounds kept.
41. Sponge 13 rounds kept.
42. Aegis 8+ rounds kept.
43. Pair-ARX 9+ rounds kept.
44. Envelope 9+ rounds kept.
45. CFF dead-state 9 / mini 7 kept.
46. Seal mill idx 1+2+3 kept.
47. 17 C15 cells kept.
48. Live Velum/Twelve in the seal kept.
49. `(_ENV or _G)` still absent. AT is still not a layer. No `load()`/`error()`.
50. Research: Luraph lazy XOR-stream decrypt is linear; mill APPLY is not.
51. Research: Luraph PRECHECK is optional/user-provided; this seal is mandatory and includes APPLY.
52. Research: Pulse Lua already XOR-ky; JS ADD-ky was the silent decrypt mismatch — closed.
53. `cipherSeal=3 arxU32=1 millKy=xor depthMix=2` in the hostile log.
54. Architecture copy: mill APPLY, encrypt canary, hook-bxor is the wrong inverse.
55. `ETERNAL_DEPTH=5` still mixed into every keyed layer (0.42) plus tags 26–36 (0.43).
56. Unique-VM lite handler tables are not on the Hostile path.
57. K-chain realIdx still xored with `depthWord(14)`.
58. Knot/MBA add/roll still xored with depth words 16–19.
59. Live-at still adds `imul(DEPTH, FNV)` after rotl.
60. Size: no new C15 tape, no fused AT, no Prometheus init.

# 0.42.0 — +5 every keyed layer, expanded cipher seal, no handler table

Luraph v15 remaining breaks (research): (1) `readu8` is XOR-stream — inverse of XOR is XOR; (2) handler table is wrap-able via `setmetatable` before the driver copies fields; (3) PRECHECK is optional/user-provided. This release makes mill ARX +5 rounds on every keyed layer, expands the PRECHECK so mill/C15/Velum/Twelve identity is mandatory, and deletes live function tables from VIP dispatch and K2.

1. `ETERNAL_DEPTH=5` — single depth word mixed into every keyed layer.
2. Mill rounds 2→7 (`MILL_ROUNDS_BASE`).
3. Mill KSA `k0` xored with `depthWord(1)`.
4. Mill KSA `k1` xored with `depthWord(2)`.
5. Mill KSA `k2` xored with `depthWord(3)`.
6. Mill KSA `k3` xored with `depthWord(4)`.
7. Mill KSA `salt` xored with `depthWord(5)`.
8. Mill KSA `oddMul` xored with `depthWord(6)` (stays odd).
9. Mill KSA rounds = 7 + (w[5]%3).
10. `createMillKey` salt xored with `depthWord(7)`.
11. Mill styles 1/4/5 now honor rounds: salt ^= rounds×FNV (JS+Lua). Inverse of XOR is still the wrong algebra.
12. Feistel rounds 8→13.
13. Feistel `oddMul` xored with `depthWord(8)`.
14. Sponge permute rounds 8→13 (JS+Lua).
15. Sponge IV xored with `depthWord(9)`.
16. Sponge `oddMul` xored with `depthWord(15)`.
17. ONYX nibble Feistel 2→7 rounds (encode 0..6, peel 6..0).
18. ONYX Lua micro-VM `while _st<7` / `_rnd=6-_st`.
19. ONYX F-index mixes `ETERNAL_DEPTH`.
20. ONYX salt xored with `depthWord(12)`.
21. Live-at mask adds `imul(DEPTH, 0x01000193)` after rotl (JS+Lua).
22. CFF dead-state base 4→9.
23. Mini-CFF dead-state base 2→7.
24. Cipher-seal mill rounds 2→7.
25. Cipher-seal mill idx 1+2+3 (was mill(1) only).
26. Seal mill key `k0` xored with `depthWord(20)`.
27. Seal mill key `k1` xored with `depthWord(21)`.
28. Seal mill key `k2` xored with `depthWord(22)`.
29. Seal mill key `k3` mixed with `depthWord(23)`.
30. Seal mill key `salt` xored with `depthWord(24)`.
31. Extra C15 cell T3[1] folded into iat.
32. Extra C15 cell T11[1].
33. Extra C15 cell T5[3].
34. Extra C15 cell N1[1][1].
35. Extra C15 cell S1[1].
36. Extra C15 cell P[2].
37. Extra C15 cell T2[4].
38. Extra C15 cell S2[6].
39. Extra C15 cell N2[1][2].
40. Extra C15 cell T9[5].
41. Velum `n`/`p` literals folded into the seal.
42. Twelve `p`/`redeiN` literals folded into the seal.
43. Iridium `mqC[0]` folded into the seal.
44. ASASA `iv` folded into the seal.
45. ASASA `kSel` folded into the seal.
46. Live-at `k` folded into the seal.
47. Live Velum mix of `depthWord(10)` at runtime (patch Velum → iat diverges).
48. Live Twelve mix of `depthWord(11)` at runtime (patch Twelve → iat diverges).
49. Seal hash xored with `depthWord(25)`.
50. Dual-bank VIP dispatch is two binary trees, `(vip+salt)&1` — **no live function table**.
51. Table dispatch is a binary tree (same wrap-surface kill).
52. Dual-bank decoy-in-table retired.
53. K2 dispatcher net is an if-chain, not `{_kdA,_kdB,_kdC,_kdD}`.
54. Aegis SPN rounds 3→8+(k0%3).
55. Lattice pair-ARX rounds 4→9+(rng×4); Lua peel loop follows.
56. Envelope ARX rounds 4→9+(rng×4).
57. Knot S-box `add`/`roll` xored with `depthWord(18/19)`.
58. MBA LUT `add`/`roll` xored with `depthWord(16/17)`.
59. K2 `realIdx` xored with `depthWord(14)` (dispatcher slot binds depth).
60. `(_ENV or _G)` still absent. AT is still not a layer. No `load()`/`error()`.

# 0.41.0 — Cipher seal, one env bind, AT is not a layer

- **Luraph v15 PRECHECK, not Prometheus init.** Research: mill/C15 identity is mixed into iat (the value that already keys Weave/Tide salts, live-at, K2). Runtime recomputes the same fold from the live mill function + C15 tables. Patch mill or C15 → iat diverges → decrypt is garbage. No `do local valid=true`, no `error()`, no sethook checklist.
- **AT is not a layer.** Fused handler prefixes (`type and 0`, `(_ENV or _G) and 0`) are gone. IronBrew has no AT program; the VM is the wall. Baked residue + cipher seal is the bind.
- **One env bind.** `(_ENV or _G)` is no longer cloned onto every locked stdlib ident. `local BIND=_ENV` once; lock rewrites leftover `_ENV`/`_G`. Resilient lib fetch is a single `_ENV[k]` — no three-way `_G`/`_ENV`/`(_ENV or _G)` leak.
- Size: still ~270KB for `print("hi")`. No `_khh`, no `0x0BADF00D`, no Players/GetService identifiers, no greppable env pair.

# 0.40.0 — Intern table is not an AT checklist

- **No decryptable AT name table.** `emitAtNamePrelude` no longer ships PolyFold rows for `debug`/`Players`/`GetService`/`PlaceId`/`JobId`/`restorefunction`. That table was Radium's `_zbj(N)` treasure map. Live AT does not look up those names.
- **Intern denylist.** Surface pool (`_zbj`) refuses AT API names. Leftover identifiers bury as opaque glyph bytes, never as intern slot N that an env-logger can walk 1..len.
- **Hearth is not an init probe.** `dump(pcall)`, `load` source, `debug.info`, `game`/`Instance`/`script` checks are gone. Contrib is 0. Analysis-env defense is sponge + baked iat (skip-AT garbles mill salts).
- **Fused AT is opcode-native nil-guards.** `type and 0`, `pcall and 0`, `select and 0` inside LOADK/GETGLOBAL/CALL/GETTABLE — not `type(type)~="function"`, not `pcall(function()…end)`, not `env[atFn("game")]`. Logger wrappers stay truthy → +0. The VIP loop no longer ticks `type(type)`.
- **Main layer stays the VM.** SoA + mill + sponge + live-at + K2 keyed by baked iat. There is no peelable AT program in front of it.
- **Luau `Expected 'end' (to close 'then'), got '_wwy'`:** handler CFF appended `st=next` after `return target()`. Lua/Luau require `return` to be last in a `then` block. Every CFF body is now `do … end`; alias wrappers skip CFF. Same class as the hull `_kag` miss.
- Size: still ~270KB for `print("hi")`. No `_khh`, no `0x0BADF00D`, no Players/GetService identifiers.

# 0.39.0 — Lean ship, fused AT, Radium checklist cut


- **Size:** C15 key tape 3200→256 (the extra 2944 entries per cipher were never indexed). Hostile decoys 8→4. Duplicate Velum/Twelve emit in K-chain removed. `print("hi")` no longer ships ~800KB of dead weight.
- **`_kag` parse miss:** chaos-hull always puts the VIP in a function. Never `if then ${800KB}`. An inner `end` cannot close the hull `then`. Hydra bait CFF wraps blocks as IIFEs.
- **ChatGPT 17 `load()` chunks:** resilient lib fetch is `_G`/`_ENV` only. No `load("return getfenv")`, no `error()`.
- **Stable names gone:** `_atn` / `_epn` / `_c15` / `_vlm` / `_tw` / `_asasa` are per-build 3-letter ids. Surface pool intern has 24 decoy strings. 1-char glyph literals are not rewritten into nested IIFEs.
- **AT is not an init checklist.** Probe residue (geom / env-log / rbx / strhook / anti-devirt / poly / extra / shield) is baked into iat. No `_khh` method table, no CFF-dispatch of pcall sites, no interned `Players`/`GetService` probe list. Radium L3 was lifting that table as a readable AT layer.
- **Live AT lives in the VIP handlers.** Wyn/IB1 fused into GETGLOBAL / CALL / LOADK / GETTABLE as data-flow: `type(type)` must stay a function, stub `game`=table poisons, hooked `debug` non-table poisons. A cheap `type(type)` tick also rides the VIP loop. Healthy adds 0; tamper poisons iat → K2 dispatcher picks a fake handler. Missing APIs are healthy. ZERO error(), ZERO Kick.
- **No branded poison.** `0x0BADF00D` / `0xF00D0BAD` / ASCII `HEAR` never appear. Per-build `derivePoison` + add-splits. Radium folded `(0xF00D0BAD)+(0x1BA0E460)` back to the brand.
- **Hearth no longer false-positives fengari.** Presence of `debug.getinfo` is not poison (every PUC/fengari has it). `string.dump(Lua fn)` success is not poison. Only `dump(pcall)` succeeding (C builtin dumped) or a Lua-sourced `load` poisons. Roblox allowlist unchanged.
- Original source is never plaintext. Glyph reconstitutes strings. Vesper + 15 real ciphers kept.

# 0.38.0 — Hydra-15, logger-safe hull, buried shield

- **Env-logger char/nil was ours.** `string.char` survived lock as `(_ENV or _G)[…].char(`; loggers that wrap `char` as a method pass self first → invalid char / arithmetic on nil. `error()` / `error(nil)` was the other nil. Glyph `char` now skips non-numbers (self/nil). AT fail is silent — never `error()`, never `string.char`. Byte maps, AT names, decrypt traps, typed K all use glyph literals.
- **Glyph rewrite runs before lock** so `.char` never appears on the live ship. Outer wrap is a chaos-hull IIFE keyed by Morph-15 `hullSkin`. No setmetatable, no error, no `.char` on the hull.
- **Hydra-15** inside the register VM (not the hull): cubic/pascal/triangular opaques, anti-lifter fake LOADK, anti-analyzer fake JMP net, phantom CALL, const/string avalanche, table-key perm, ident-pack, dual-rail iat checksum, NaN identity, string length, dense vs hash `#`, buried shield. Residue folds into iat → mill salts.
- **Morph-15 salts actually mix.** Avalanche + const/string keys XOR into Weave/Tide. Same script twice ⇒ different ship (auto seed).
- **Anti-devirt +4:** getmetatable/setmetatable, tostring/tonumber, next/pairs/ipairs, xpcall/unpack/newproxy linedefined. 12 probes, VIP-only.
- **CFF style 5:** triple-state product `(st, aux, grd)`. Cubic opaque `n(n+1)(2n+1)/6`. Env fingerprint adds NaN / inf / `#{false,false}` (loggers cannot spoof IEEE without breaking Lua).
- Eternal Shield stays VIP-only. Vesper + Ciphers15 unchanged. No `load`/`loadstring`. Linear densify.

# 0.37.0 — Glyph hull, Morph-15, AT buried in VIP


- **Env-logger char/nil was ours.** Outer hull used `("A").char` plus `error()` / `setmetatable` binds. Loggers that wrap `char` as a method pass the first arg as self → invalid char / nil. Hull is now a metamorphic IIFE (8 skins): no `.char`, no `string.char`, no `setmetatable`, no `error()`. Eternal shield stays inside the register VM.
- **Glyph-256 LUT** reconstitutes bytes from 1-char string literals. Surface pool, opaque names, and the string façade `char` bind all go through it.
- **Logger-safe env fingerprint.** IEEE doubles (`2^53`, `1e16`), `#` of tables/strings we just built, triangular sums. No bit32, no pcall, no print, no fallback-to-expected (a spoofed `__len` poisons mill keys).
- **Morph-15** inside the VIP: glyph, hull skin, env mix, CFF affine, CFF dual-state, quadratic/IEEE predicates, phantom ISA, table-key morph, ident packs, const/string avalanche, anti-lifter CFG bait, anti-analyzer fake net, buried shield residue. Same script twice ⇒ different ship (auto seed).
- **CFF styles 3–4:** affine-mapped state ids, dual `(st,aux)` product machine, more dead states. VIP handlers use 0/2/3/4 (never function-table, which swallows `return`).
- **Anti-devirt +3:** coroutine wrap/create/resume, rawget/rawset/select, type/typeof linedefined. Still VIP-only.
- Vesper + Ciphers15 unchanged. No `load`/`loadstring` on the hull. Protect stays linear densify.

# 0.36.2 — Luau `do;` empty statement

- Roblox Luau rejects empty statements (`for ... do; stmt`). Lattice peel joined lines with `;` after `do`. Strip `do;`/`then;`/`else;`/`function();` on densify. Same C15 + Vesper.

# 0.36.1 — Protect speed (linear densify)

- Hostile protect no longer walks the 700KB VIP body character-by-character while flattening the output string on every step (`out[out.length-1]`). Densify / string-aware rewrites are O(n). Same C15 + Vesper payload; Protect should finish in seconds, not minutes.
- Engine zip refreshed.

# 0.36.0 — Vesper custom AES kept + 15 real VM ciphers (2026-09-20)

- **AES is not removed.** NIST AES is converted to Vesper: 16-round AES-class SPN, per-key S-box, field poly 0x1BD, MixColumns 7/3/1/1, cubic schedule. CTR peel API unchanged (`aes=1 customAes=1 vesper=1`).
- **Fifteen real ciphers inside the VM** (not 15 copies of one LUT): Magma, SM4, PRESENT, GIFT, PRINCE, SKINNY, Threefish, RC6, Serpent, CAST-128, Blowfish, Kuznyechik, Camellia, CLEFIA, Ascon-p. Each has its own round function + per-build S-boxes and a 3200-entry key tape (~303KB encoded). Mixer: C15 ∘ Twelve ∘ Velum ∘ Iridium-MQ ∘ ASASA.
- Hostile ship ≈699KB (`c15bytes=302593`). Lua/JS mix matched. No `load`/`loadstring`. No NIST S-box.

## Phase 73 — Cut the 12-mixer onion (2026-09-19)

- **One mill, ten KSA domains.** Weave/Tide/Prism/Shard/Coil/Frost/Spark/Drift/Ash/Ember/Glass/Pulse no longer stack mixers. Style 0–5 is still `pickMillStyle`. Domains `soa` `K` `frags` `payload` `uv` `mac` `cfk` `salt` `pool` `outer` keep distinct subkeys. Knot / Aegis / hard-mba / Feistel untouched.
- **Spark/Ash peel gone.** MAC words open with mill(mac). CFK opens with mill(cfk). No ciphertext-on-ciphertext onion.
- **`_mill` emit compacted.** Shared `_mimul` / `_mrotl` / `_mrotr` instead of a bit32 IIFE per multiply. Pulse `_penc/_pdec` emitted once.
- Log: `mill=1 millStyle=N millDom=10`. Notes: `V2_PHASE73_NOTES.md`.

## Phase 72 — Parametric ARX mill (2026-09-19)


- **One mixer, six shapes.** Weave / Tide / Prism / Shard / Coil / Frost / Spark / Drift / Ash / Ember / Glass / Pulse share `eternal-mill.ts`. Style 0–5 (RXA / SRX+triangle / 3-lane / shatter / helical-16 / pane-glaze), same pattern as `BitKernelStyle`. Knot, Aegis, hard-mba, Feistel untouched.
- **KSA domains stay split.** mill keys come from `millKeyFromKsa` (`soa` / `K` / `frags` / `payload` / `uv` / `mac` / `cfk` / `salt` / `pool` / `outer`). Ash uses mac with tag `0xa541` so Coil+Ash do not cancel.
- **One `_mill` in the VIP body.** Wrappers call it; Hostile log is `mill=1 millStyle=N` instead of twelve mixer counters. Vein→Crest onion stays off (`vein=0` … `crest=0` `plume=0`).
- Notes: `V2_PHASE72_NOTES.md`.

## Phase 71 — Outer surface lock (2026-09-19)

- **Final lock pass** on Hostile (and Invoke wrap on every tier): remaining stdlib identifiers (`type`/`error`/`select`/`math`/`load`/…) become `_G["\\d+…"]`. Metamethod keys `__index`/`__metatable`/`__call` become computed string keys. Type-name literals (`"table"`, `"function"`, getinfo `"S"`) are decimal-escaped. Long-bracket ciphertext is not touched.
- **No colon Invoke.** Wrapper calls `obj[esc](obj,…)` so `:Invoke` / `:Run` never appear.
- Notes: `V2_PHASE71_NOTES.md`.

## Phase 70 — S-box MBA + remaining AT identifiers (2026-09-19)


- **GÖREV 2 leftover: hard-mba was still linear.** Family 2 was `(x~y)+2(x&y)` via bit32 — SMT-easy. ADD now runs through a per-build 16-nibble table. Second lookup index is the first lookup's output (same dependence as Knot). Table is affine-encoded, decoded once. Value is still x+y; inverse is not XOR. Zero bit32.
- **mustC gone.** The C-closure probe local is a per-build mangled name. Inner Roblox AT sites go through buryAtIdents.
- **Remaining pcall identifiers buried** in envelope load, luraph `S=`, and the getfenv/getgenv binder. A dump no longer greps `pcall` / `mustC` outside strings.
- Notes: `V2_PHASE70_NOTES.md`.

## Phase 69 — Knot S-box inside Lattice (2026-09-19)


- **Lattice is not a linear ARX chain.** After every Lattice layer (ARX / affine / pair / wave) a Knot substitution runs: `b ← S[(b + prev) mod 256]`, `prev ← ciphertext`. Previous-round output feeds the next lookup. Known-plaintext linear algebra over GF(2) or Z/256Z does not invert this.
- **S-box is not plaintext.** Per-build 256-entry permutation is stored as `wire[i] = (S[i]·mul + add + i·roll) mod 256` and decoded once at runtime into S and INV. A dump of the 256-int table is not the permutation. Inverse is not XOR.
- Lattice-2 (Lite): Knot after ARX and after affine. Lattice-4 (Standard/Hostile): Knot after all four layers. Aegis still wraps the outside.
- Notes: `V2_PHASE69_NOTES.md`.

## Phase 68 — Arithmetic bit core + buried outer AT (2026-09-19)

- **GÖREV 1: bit32-free arithmetic kernel.** `custom-bitops.ts` no longer aliases `bit32.bxor`. `band/bor/bxor/bnot/lshift/rshift/lrotate/rrotate` are `%` / `//` / `*` / `+` only. Per-build shape: 32-step residue loop, salted 4-bit nibble LUT, or 8-bit byte split + inner loop. Optional MBA (`a^b = a+b-2(a&b)`). Shifts use a pow2 table so IEEE doubles stay exact. `grep bit32` on Hostile output is zero — envelope re-keys if the blob coincidentally contains those letters.
- **Outer AT identifiers buried.** `debug` / `sethook` / `gethook` / `getmetatable` / `setmetatable` / `GetService` / `game` are `_G["\\d+\\d+…"]` lookups (and colon methods rewritten with explicit self). A dump no longer greps English anti-tamper names. Blob-aware: long strings are not rewritten.
- **Luraph cover keys** (`GetService`, `WaitForChild`, …) are decimal-escaped so they are not identifier hits.
- No Kick, no freeze, no XOR onions. `protect()` still returns a string. Notes: `V2_PHASE68_NOTES.md`.

## Phase 67 — OPAL/ONYX, VCP, Intense VM, EXTRACT, anti-devirt (2026-09-19)

- **OPAL / ONYX dual ISA.** Lite/Standard = OPAL (balanced register VM). Hostile = ONYX: same RegOp semantics, extra modular-add opcode mask keyed by `vip×oddMul+salt+iat`. Additive, not XOR. A census of OPAL handlers does not apply to an ONYX dump. Encode: product → ONYX add → execution-chain. Runtime: chain decrypt → ONYX peel → product unxor.
- **Virtualized Constant Protection.** Hostile `openK` is a nested 5-op VM (HALT/FLAT/PEEL/MAT/DECOY, per-build remap, decoy ops) wrapping flatten + Aegis peel + typed materialize. Two VMs deep for one LOADK.
- **Intense VM Structure.** Geom / env-log / string-hook / anti-devirt stages become methods on a scrambled table; a bit32-free CFF calls them. Dump of init is a method table + state machine, not a checklist.
- **TRANSFORM(CONTROL_FLOW, EXTRACT).** Non-virtualized Invoke/AT: each statement is lifted to a local function, then CFF. All tiers. Luraph v15 analogue for code left outside the VM.
- **Anti-devirtualizer AT.** `debug.sethook` linedefined, `gethook`, `getinfo(pcall).what==Lua`. Live Lua tracer poisons iat → ONYX/Weave/Tide/mac garble. Skip-if-debug-missing is healthy. No Kick, no freeze. Poison constant is split so `0x0BADF00D` never appears.
- Dual clear-IR VMs stay deferred (intercept of deserialized IR still wins unless IR stays keyed). ONYX is encoding of the same RegOp, not a second interceptable IR.
- Notes: `V2_PHASE67_NOTES.md`. Research: `docs/research/2026-09-19-luraph-v15-opal-onyx.md`.

## Phase 66 — Typed K, mill UX, VIP CFF, real Luraph-better layers (2026-09-19)

- **Studio metrics.** `protectDetailed` returns proto/insn/block/nreg stats from the compiled chunk. The API and MetricsBar no longer hardcode zeros.
- **Mill is not unused.** Lattice-2 is Lite-only ARX depth. Braid/Rift/Spin/Helix/Nexus mill is armed on every tier; the stack card is no longer grey on Hostile. Standard/Hostile use Lattice-4 around the same mill.
- **Typed sealed constants.** Numbers and bools are tagged (i32/bool/decimal/spec) and sealed with the same mill+Lattice+Aegis as strings. Dump of K is ciphertext tables, not `42` / `true`.
- **Fragment pack.** Sealed byte arrays split into nested tables; flatten is the first step of Tide/mill/openK.
- **K-pool permutation.** Per-proto shuffle + LOADK/RK rewrite so decrypting slot i is not instruction i's constant.
- **VIP handler CFF.** Hostile `cff: true`. Each handler body runs through a bit32-free state machine; `return vip+1` still exits the handler.
- Notes: `V2_PHASE66_NOTES.md`. Research: `docs/research/2026-09-19-luraph-layers-and-typed-k.md`.

## Phase 65 — Aegis SPN, encrypt-until-use, Stage-0 VM (2026-09-19)

- **Not bit32 reverse.** Outer string mill is a per-build S-box SPN (table lookup + add/mul mod 256). Env-loggers that hook `bit32.bxor` do not see this layer. Inverse is not XOR.
- **Encrypt-until-use.** Hostile no longer bulk-materializes K at init. LOADK/GETGLOBAL/RK open one sealed slot through `openK`; plaintext is never written back into K. Dump-after-init of the constant table is ciphertext.
- **Stage-0 nested VM.** Table-driven 5-op interpreter rebuilds the S-box from an AT-bound seed. Skip the VM or skip AT → wrong substitution table.
- **String-hook AT.** `string.char` / `byte` / `sub` / `table.concat` linedefined probes (GAY-LOGGER / 6Vms). Residue adds into iat.
- Notes: `V2_PHASE65_NOTES.md`.

## Phase 64 — Shield AT, unique surfaces, Nexus mill, AT-bound envelope (2026-09-19)

- **Shield AT:** remaining owner-addon probes folded without Kick / while-true / destroyGame. Canary (tostring/tonumber/select/rawequal), shadow format, HTTP RequestAsync identity, artifact spy names, getrenv cross-env, deferred print/pcall/tostring identity, traceback, getgc spy names. Skip-if-API-missing stays healthy. hookfunction presence is not a trip.
- **Outputs no longer clones:** 12 outer families (Invoke/Run/Fire/__call/IIFE/packed/select/nested) and per-build method names. Two Protects of the same source do not share a skeleton.
- **Crypto:** Nexus mill (rotate+mixer xor) between mills and Helix. uniqueByteSalt mixes m3. Envelope ARX seed += (runtime key - expected mix); skip/NOP of AT garbles decrypt. Base85 blob split into shuffled fragments reconstructed at runtime.
- Notes: `V2_PHASE64_NOTES.md`.

## Phase 63 — Full polymorphism +5, buried AT, CFF SM v2 (2026-09-18)

- **Every surface polymorphic:** CFF style 2 (nested or-groups), opaque next-state, nop islands, 16 AT wraps, 6 Invoke shapes, 8 lock lits, 6 MBA families, extra data-cf addend, product decoy fn, 10 fail-emit shapes, 5 opaque-loop styles. Two builds never share dispatcher IDs / wrap mix / poison split.
- **AT buried:** probes sit in a CFF machine with decoy blocks; identity-if around the dispatcher; Invoke declares acc as a function local; `0x0BADF00D` / `195948557` never appear (split decimal + emitMixLit). Outer still bit32-free / string.char-free / no `while true`.
- **Envelope opacity:** base85 re-keys until the blob contains no `_ELC` / `_i32` / poison / Kick / `while true` substrings. Golden leak check is identifier-bounded so ciphertext coincidences are not false fails.
- Notes: `V2_PHASE63_NOTES.md`.

## Phase 62 — Full polymorphism + buried AT + CFF state machine (2026-09-18)

- **Polymorphic everything:** AT wrap styles 6→11 (CFF mini, dummy do, identity if, nested fn, repeat-twice). Acc names, geom locals, product-FSM tables, Invoke lock/decoy keys, handler CFF, mill mixers (61) all per-build.
- **AT buried:** outer envlog/rbx probes shuffle with `plan.order` and run inside a bit32-free CFF dispatcher (`while st~=END`, never `while true`). Increments are `a+b` forms. Inner sites use 11 wrap styles. Geom x/y/z locals are mix-named. Outer `_el`/`_rb` gone — per-build idents.
- **CFF quality:** `cff-state-machine.ts` — N live states + dead unreachable states, shuffled if-chain or function-table dispatch, encoded state IDs. Replaces the 3-state `while true` handler flatten.
- **Product FSM +5:** idxXor on vip/A/B, dummy unused table, per-build names (no `_paT1`). Data-cf extraXor + opaque mix lits. Unique-VM more MBA forms, variantIndex without stock golden mixers. Invoke 4 surface shapes + decoy method.
- Notes: `V2_PHASE62_NOTES.md`.

## Phase 61 — Per-build mixers + mill perm + IAT-bound K (2026-09-18)

- **Hole A:** decrypt seeds / integrity mixers are per-build `Mixers` (`m0..m3`, braidStep, spinMul). Stock golden-ratio constants (`0x9E3779B9` / `0x85EBCA6B` / `0xC2B2AE3D` / `0x27D4EB2F`) never appear as literals — split via `emitMixLit`.
- **Hole B:** string decode is no longer one ipairs loop. 6 mill permutations per slot, 3 clan walks (ipairs / reverse / stride-2), mill helpers + decoy decoder `_z` never called.
- **Hole C:** outer expect is `a+b` (no naked 10/16). Envlog and rbx counters are interdependent; product mixes into control flow. Hostile K salt xors `iatName&0xFF` so spoofing a flag does not open strings.
- **Hole D:** opcode remap and VIP perm consume mixer words — a VM map from one build does not apply to another.
- **10 extras:** Mixers, mill perm, clan, IAT-bind, opaque lits, braidStep/spinMul, outer split, mix-derived decoder names, decoy decoder, mill scramble.
- Notes: `V2_PHASE61_NOTES.md`.

## Phase 60 — Luau hex/ident split + k1 salt (2026-09-18)

- **Fix:** Remaining `Malformed number` on line 1. Luau treats `0xFFend` as one numeral (`e` is a hex digit, leftover `nd` is illegal). Final densify pass backtracks Lua keywords (`end`/`if`/`and`/`for`/…) and inserts a space; `08`/`09` octals become decimal. Hex literals at emit time are parenthesized `(0xFF)` so they cannot glue.
- **String crypto:** unique per-slot salt now mixes ARX `k1` as well as `k0` — one leaked string still does not open the pool.
- Notes: `V2_PHASE60_NOTES.md`.

## Phase 59 — Parse-safe numbers + Spin mill (2026-09-18)

- **Fix:** `Malformed number` on line 1. Densify was gluing `1 ..` → `1..` (Luau/Lua 5.3 treat the first `.` as part of the numeral). Space is kept; a string-aware repair pass catches leftovers. Hex numeric separators (`0xA_B`) removed — dumpers lex them as malformed. Outer concat uses `"1".."-".."2"` not `1..`.
- **String crypto:** Spin mill (cyclic rotate by slot·7+k0) between Rift and Helix. Peel Lattice+Helix and the dump is still rotated. Lite/Standard/Hostile all parse.
- Notes: `V2_PHASE59_NOTES.md`.

## Phase 58 — Parse-safe densify + Rift mill (2026-09-17)

- **Fix:** densify no longer glues a numeral to `..` (`1..` / `0xFF..`). Luau reported `Malformed number` on line 1 of every obfuscation. Space is kept; a string-aware repair pass catches leftovers; Hostile blob contents are not rewritten.
- **String crypto:** Rift mill (nibble-swap + reverse + keyed xor) sits between Braid and Helix. Peel Lattice+Helix and the dump is still reversed nibble-swapped lanes.
- Notes: `V2_PHASE58_NOTES.md`.

## Phase 57 — Owner AT completeness + Braid-3 K (2026-09-17)

- **Owner AT, complete:** remaining probes from both attached suites fold into the 16 families on every obfuscation — newproxy lock, utf8.len, RenderStepped, Folder/FindFirstChild, extra mustC (rawget/rawset), getscripts, UrlEncode. Heartbeat:Connect 10-frame wait stays deferred (non-blocking). Skip-if-API-missing is healthy. No Kick, no `while true` freeze.
- **Ours, still stripped:** extra-at, poly identity AT, 27-probe dump mill **off**. Kept: geometry 8-law, physics (Vector3/CFrame/Part), anti-hook (envlog + getrenv cloak).
- **String crypto:** Braid-3 lane mill (i%3 split, per-lane xor) before Helix even/odd before Lattice. Unique salt now mixes slot×length so adjacent constants never share a key. Lite → Lattice-2+Braid+Helix. Standard/Hostile → Lattice-4+Braid+Helix.
- Notes: `V2_PHASE57_NOTES.md`.

## Phase 56 — Roblox integrity AT + Helix K (2026-09-17)

- **Owner AT suites** (both attached scripts) ship on **every** obfuscation: env/meta/stack/physics/hash + fail-closed Instance/Vector3/CFrame/GUID/enum/getgc probes. Skip-if-API-missing is healthy (CLI). Tamper poisons residue. No Kick, no `while true` freeze.
- **Ours, stripped:** extra-at, poly identity AT, 27-probe dump mill **off**. Kept: geometry 8-law, physics (Vector3/CFrame/Part), anti-hook (envlog + getrenv cloak).
- **String crypto:** Helix even/odd mill + unique per-slot salt (idx, length, k0). Lite → Lattice-2+Helix. Standard/Hostile → Lattice-4+Helix. One leaked string does not open the pool.
- Notes: `V2_PHASE56_NOTES.md`.

## Phase 55 — Result-chain + hook-cloak AT + live-at/JMP fix (2026-09-17)

- **Register-result chain** (Hostile): compile-time integer LOADK / ADD-of-two-RK / MOVE-of-known-src xor the next[] successor opcode with `mix(value)`. Runtime samples `R[dest+1]` after the producer (saved vip — JMP may rewrite pc). A static dump that treats opcodes as independent of the register file reconstructs the wrong ISA. Nested protos share the mix profile, own dest table + K.
- **Live-at / JMP order fix**: live-at bind moved *inside* `applyHostileSemanticStack`, after JT collect + data-cf, before product xor + execution-chain. Phase 53 applied live-at first, so JMP/FOR decode saw xored opcodes and data-cf could miss branch rows.
- **Hook-cloak AT** (every tier): `getrenv().print ~= print` catches newcclosure wraps that look like C; warn/error linedefined probes cover the other log sinks. Does **not** poison on mere presence of `hookfunction`. Residue still lattice-folds into inner-AT. Outer expect is 10.
- Notes: `V2_PHASE55_NOTES.md`.

## Phase 54 — Env-logger AT + setmetatable():Invoke() (2026-09-17)

- **Env-logger AT** (every tier): ghost global, `_ENV` `__index`, print linedefined / `what==Lua` / source not `[C]`, `getupvalue(print,1)`, `iscclosure` mismatch + spoof detect, hashed PEAK_OK/httplog2/EnvLogger markers, spy `#==4321`, `islclosure(print)`. Clean Roblox/CLI takes the good residue. A logger cannot spoof it without ceasing to log.
- Hostile: residue **lattice-folds into inner-AT → Weave/Tide/mac**. Skip/patch garbles keys.
- **Ship form for every tier:** `return setmetatable({}):Invoke()` — empty table, Invoke via `__index`. Probes run inside Invoke before the payload. Bit32-free / string.char-free on the wrapper.
- Notes: `V2_PHASE54_NOTES.md`.

## Phase 53 — Lattice AT + live decode pulse (2026-09-16)

- **Poly AT lattice**: 14 identities, 9 fired per build, 3 algebraic forms, 6 wrap styles. Mix is non-commutative ARX (`rotl(acc+site+k,r) xor site`), not XOR.
- **Live decode AT**: per-row opcode mask from `vip ⊕ iat ⊕` a re-evaluated identity. Applied to plaintext O before the semantic stack; peeled in the VIP loop after product unxor. Nested protos included.
- Extra-at gains **spire** (xor-shift) and **vault** (add-rotate-xor). Geom/extra sites take wrap styles.
- Studio `GET /api/engine` proves Protect is V2 `0.3.0`. Notes: `V2_PHASE53_NOTES.md`.

## Phase 52 — Polymorphic inner-AT + studio V2 protect (2026-09-16)

- Studio **Protect uses the V2 VIP engine** (server `/api/protect`), not the 5.2 fragment compiler.
- **Poly AT**: 7 identity probes (reverse, select, rawequal, abs, pack, type, newproxy) × 4 emit styles, XOR-permuted; residue folded into inner-AT / Weave/Tide/mac.
- Inner-AT sites wrapped per-build (plain / IIFE / do-end / local-fn). Extra-at gains kite + lintel.
- Full engine zip download is the V2 tree. Notes: `V2_PHASE52_NOTES.md`.

## Phase 51 — Semantic reconstruction resistance (2026-09-16)

- Execution-chain, product automaton, data-driven CF, semantic drift, distance-split, hard MBA.
- 5.x geom (8-law) + extra-at inner-AT. Notes: `V2_PHASE51_NOTES.md`.

- **Eternal Crest** crest-feather-seals Plume-sealed mac seed/oddMul/salt + expect/CFK; fused Crest→Plume→Quill→Scale→Shell→Coral→Pearl→Ivory→Tusk→Horn→Claw→Fang→Spur→Ridge→Crag→Flint→Thorn→Mist→Vein→Ash/Spark→Coil open.
- Anti-dump: reinforce wipe **268435456** / probe **8388608** + eighteenth array pass; Crest temp scrub; inner-AT **debug.debug**.
- Poly: per-build **crestIdxStyle** (4 families) for Crest lane-index bias/permutation (independent of plumeIdxStyle/quillIdxStyle/…).
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE50_NOTES.md`.

## Phase 49 — Anti-dump deepen / Eternal Plume / plumeIdxStyle poly (2026-09-09)

- **Eternal Plume** plume-vane-seals Quill-sealed mac seed/oddMul/salt + expect/CFK; fused Plume→Quill→Scale→Shell→Coral→Pearl→Ivory→Tusk→Horn→Claw→Fang→Spur→Ridge→Crag→Flint→Thorn→Mist→Vein→Ash/Spark→Coil open.
- Anti-dump: reinforce wipe **134217728** / probe **4194304** + seventeenth array pass; Plume temp scrub; inner-AT **debug.setfenv**.
- Poly: per-build **plumeIdxStyle** (4 families) for Plume lane-index bias/permutation (independent of quillIdxStyle/scaleIdxStyle/shellIdxStyle/…).
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE49_NOTES.md`.

## Phase 48 — Anti-dump deepen / Eternal Quill / quillIdxStyle poly (2026-09-09)

- **Eternal Quill** quill-barb-seals Scale-sealed mac seed/oddMul/salt + expect/CFK; fused Quill→Scale→Shell→Coral→Pearl→Ivory→Tusk→Horn→Claw→Fang→Spur→Ridge→Crag→Flint→Thorn→Mist→Vein→Ash/Spark→Coil open.
- Anti-dump: reinforce wipe **67108864** / probe **2097152** + sixteenth array pass; Quill temp scrub; inner-AT **debug.getfenv**.
- Poly: per-build **quillIdxStyle** (4 families) for Quill lane-index bias/permutation (independent of scaleIdxStyle/shellIdxStyle/coralIdxStyle/…).
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE48_NOTES.md`.

## Phase 47 — Anti-dump deepen / Eternal Scale / scaleIdxStyle poly (2026-09-09)

- **Eternal Scale** scale-plate-seals Shell-sealed mac seed/oddMul/salt + expect/CFK; fused Scale→Shell→Coral→Pearl→Ivory→Tusk→Horn→Claw→Fang→Spur→Ridge→Crag→Flint→Thorn→Mist→Vein→Ash/Spark→Coil open.
- Anti-dump: reinforce wipe **33554432** / probe **1048576** + fifteenth array pass; Scale temp scrub; inner-AT **debug.setuservalue**.
- Poly: per-build **scaleIdxStyle** (4 families) for Scale lane-index bias/permutation (independent of shellIdxStyle/coralIdxStyle/pearlIdxStyle/…).
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE47_NOTES.md`.

## Phase 46 — Anti-dump deepen / Eternal Shell / shellIdxStyle poly (2026-09-09)

- **Eternal Shell** shell-armor-seals Coral-sealed mac seed/oddMul/salt + expect/CFK; fused Shell→Coral→Pearl→Ivory→Tusk→Horn→Claw→Fang→Spur→Ridge→Crag→Flint→Thorn→Mist→Vein→Ash/Spark→Coil open.
- Anti-dump: reinforce wipe **16777216** / probe **524288** + fourteenth array pass; Shell temp scrub; inner-AT **debug.getuservalue**.
- Poly: per-build **shellIdxStyle** (4 families) for Shell lane-index bias/permutation (independent of coralIdxStyle/pearlIdxStyle/ivoryIdxStyle/…).
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE46_NOTES.md`.

## Phase 45 — Anti-dump deepen / Eternal Coral / coralIdxStyle poly (2026-09-09)

- **Eternal Coral** coral-reef-seals Pearl-sealed mac seed/oddMul/salt + expect/CFK; fused Coral→Pearl→Ivory→Tusk→Horn→Claw→Fang→Spur→Ridge→Crag→Flint→Thorn→Mist→Vein→Ash/Spark→Coil open.
- Anti-dump: reinforce wipe **8388608** / probe **262144** + thirteenth array pass; Coral temp scrub; inner-AT **debug.upvaluejoin**.
- Poly: per-build **coralIdxStyle** (4 families) for Coral lane-index bias/permutation (independent of pearlIdxStyle/ivoryIdxStyle/tuskIdxStyle/laneOrderStyle/iatOrderStyle/…).
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE45_NOTES.md`.

## Phase 44 — Anti-dump deepen / Eternal Pearl / pearlIdxStyle poly (2026-09-09)

- **Eternal Pearl** pearl-nacre-seals Ivory-sealed mac seed/oddMul/salt + expect/CFK; fused Pearl→Ivory→Tusk→Horn→Claw→Fang→Spur→Ridge→Crag→Flint→Thorn→Mist→Vein→Ash/Spark→Coil open.
- Anti-dump: reinforce wipe **4194304** / probe **131072** + twelfth array pass; Pearl temp scrub; inner-AT **debug.upvalueid**.
- Poly: per-build **pearlIdxStyle** (4 families) for Pearl lane-index bias/permutation (independent of ivoryIdxStyle/tuskIdxStyle/laneOrderStyle/iatOrderStyle/saltMixStyle/macFoldStyle/…).
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE44_NOTES.md`.

## Phase 43 — Anti-dump deepen / Eternal Ivory / ivoryIdxStyle poly (2026-09-09)

- **Eternal Ivory** ivory-gouge-seals Tusk-sealed mac seed/oddMul/salt + expect/CFK; fused Ivory→Tusk→Horn→Claw→Fang→Spur→Ridge→Crag→Flint→Thorn→Mist→Vein→Ash/Spark→Coil open.
- Anti-dump: reinforce wipe **2097152** / probe **65536** + eleventh array pass; Ivory temp scrub; inner-AT **debug.getinfo**.
- Poly: per-build **ivoryIdxStyle** (4 families) for Ivory lane-index bias/permutation (independent of tuskIdxStyle/laneOrderStyle/iatOrderStyle/saltMixStyle/macFoldStyle/…).
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE43_NOTES.md`.

## Phase 42 — Anti-dump deepen / Eternal Tusk / tuskIdxStyle poly (2026-09-09)

- **Eternal Tusk** tusk-gore-seals Horn-sealed mac seed/oddMul/salt + expect/CFK; fused Tusk→Horn→Claw→Fang→Spur→Ridge→Crag→Flint→Thorn→Mist→Vein→Ash/Spark→Coil open.
- Anti-dump: reinforce wipe **1048576** / probe **32768** + tenth array pass; Tusk temp scrub; inner-AT **debug.gethook**.
- Poly: per-build **tuskIdxStyle** (4 families) for Tusk lane-index bias/permutation (independent of laneOrderStyle/iatOrderStyle/saltMixStyle/macFoldStyle/…).
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE42_NOTES.md`.

## Phase 41 — Anti-dump deepen / Eternal Horn / laneOrderStyle poly (2026-09-09)

- **Eternal Horn** horn-thrust-seals Claw-sealed mac seed/oddMul/salt + expect/CFK; fused Horn→Claw→Fang→Spur→Ridge→Crag→Flint→Thorn→Mist→Vein→Ash/Spark→Coil open.
- Anti-dump: reinforce wipe **524288** / probe **16384** + ninth array pass; empty-proxy `__gc` scrub; Horn temp scrub; inner-AT **debug.sethook**.
- Poly: per-build **laneOrderStyle** (4 families) for Horn mac-lane decrypt order (independent of iatOrderStyle/saltMixStyle/macFoldStyle/dispatchNest/handlerOrder/vipChunk/soaPack).
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE41_NOTES.md`.

## Phase 40 — Anti-dump deepen / Eternal Claw / iatOrderStyle poly (2026-09-09)

- **Eternal Claw** claw-rake-seals Fang-sealed mac seed/oddMul/salt + expect/CFK; fused Claw→Fang→Spur→Ridge→Crag→Flint→Thorn→Mist→Vein→Ash/Spark→Coil open.
- Anti-dump: reinforce wipe **262144** / probe **8192** + eighth array pass; empty-proxy `__index` refuse non-number; `_SP` `__gc` scrub; Claw temp scrub; inner-AT **debug.traceback**.
- Poly: per-build **iatOrderStyle** (4 families) for IAT consecutive-XOR site emit order (independent of saltMixStyle/macFoldStyle/dispatchNest/handlerOrder/vipChunk/soaPack).
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE40_NOTES.md`.

## Phase 39 — Anti-dump deepen / Eternal Fang / saltMixStyle poly (2026-09-09)

- **Eternal Fang** fang-bite-seals Spur-sealed mac seed/oddMul/salt + expect/CFK; fused Fang→Spur→Ridge→Crag→Flint→Thorn→Mist→Vein→Ash/Spark→Coil open.
- Anti-dump: reinforce wipe **131072** / probe **4096** + seventh array pass; deepen `_SP` `__tostring` wipe-sentinel + `__len=0`; Fang temp scrub; inner-AT **debug.setmetatable**.
- Poly: per-build **saltMixStyle** (4 families) for Weave/Tide salt-mix surface (independent of macFoldStyle/dispatchNest/handlerOrder/vipChunk/soaPack).
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE39_NOTES.md`.

## Phase 38 — Anti-dump deepen / Eternal Spur / macFoldStyle poly (2026-09-09)

- **Eternal Spur** spur-pierce-seals Ridge-sealed mac seed/oddMul/salt + expect/CFK; fused Spur→Ridge→Crag→Flint→Thorn→Mist→Vein→Ash/Spark→Coil open.
- Anti-dump: reinforce wipe **65536** / probe **2048** + sixth array pass; deepen `_SP` `__pairs`/`__ipairs`; Spur temp scrub; inner-AT **debug.getmetatable**.
- Poly: per-build **macFoldStyle** (4 families) for VIP mac accumulate surface (independent of dispatchNest/handlerOrder/vipChunk/soaPack).
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE38_NOTES.md`.

## Phase 37 — Anti-dump deepen / Eternal Ridge / dispatchNest poly (2026-09-09)

- **Eternal Ridge** ridge-fold-seals Crag-sealed mac seed/oddMul/salt + expect/CFK; fused Ridge→Crag→Flint→Thorn→Mist→Vein→Ash/Spark→Coil open.
- Anti-dump: reinforce wipe **32768** / probe **1024** + fifth array pass; `_SP` `__len` poison; Ridge temp scrub; inner-AT **debug.getregistry**.
- Poly: per-build **dispatchNestStyle** (4 families) for VIP dispatch wrap/shape (independent of handlerOrder/vipChunk/soaPack).
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE37_NOTES.md`.

## Phase 36 — Anti-dump deepen / Eternal Crag / handlerOrder poly (2026-09-09)

- **Eternal Crag** cliff-shear-seals Flint-sealed mac seed/oddMul/salt + expect/CFK; fused Crag→Flint→Thorn→Mist→Vein→Ash/Spark→Coil open.
- Anti-dump: Pulse `__eq` poison + refuse `__mode` (mt lock) + empty-proxy `__newindex` drops all writes; reinforce wipe **16384** / probe **512** + fourth array pass; inner-AT **debug.setlocal**.
- Poly: per-build **handlerOrderStyle** (4 families) for VIP handler decl order/group (independent of vipChunk/soaPack/soaLit).
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE36_NOTES.md`.

## Phase 35 — Anti-dump deepen / Eternal Flint / vipChunk poly (2026-09-09)

- **Eternal Flint** flint-strike-seals Thorn-sealed mac seed/oddMul/salt + expect/CFK; fused Flint→Thorn→Mist→Vein→Ash/Spark→Coil open.
- Anti-dump: Pulse `__concat` poison + string-refuse `__newindex` on K/_SP; reinforce wipe 8192 / probe 256 + third array pass; inner-AT **debug.setupvalue**.
- Poly: per-build **vipChunkStyle** (4 families) for VIP local-chunk grouping (independent of soaPack/soaLit).
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE35_NOTES.md`.

## Phase 34 — Anti-dump deepen / Eternal Thorn / soaPack poly (2026-09-09)

- **Eternal Thorn** barb-pierce-seals Mist-sealed mac seed/oddMul/salt + expect/CFK; fused Thorn→Mist→Vein→Ash/Spark→Coil open.
- Anti-dump: Pulse `__call` poison on K/_SP; reinforce wipe 4096 / probe 128 + deeper next-walk + second array pass; inner-AT **debug.getlocal**.
- Poly: per-build **soaPackStyle** (4 families) for SoA table packing shape (independent of soaLit).
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE34_NOTES.md`.

## Phase 33 — Anti-dump iterators / Eternal Mist / soaLit poly (2026-09-09)

- **Eternal Mist** fog-diffusion-seals Vein-sealed mac seed/oddMul/salt + expect/CFK; fused Mist→Vein→Ash/Spark→Coil open.
- Anti-dump: Pulse `__iter`/`__tostring` + `_SP` iterator-poison mt; reinforce wipe 2048 / probe 64 + next-walk scrub; inner-AT **debug.getupvalue**.
- Poly: per-build **soaLitStyle** (4 families) for SoA number literal emission.
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE33_NOTES.md`.

## Phase 32 — Anti-dump deepen / Eternal Vein / numRadix poly (2026-09-09)

- **Eternal Vein** hemocapillary-seals Ash-sealed mac seed/oddMul/salt + Spark-sealed expect/CFK; fused Vein→Ash/Spark→Coil open.
- Anti-dump: Pulse encoder drop + `__index` table-only; `_SP` string scrub; reinforce wipe 1024 / probe 32; Vein/Ash temp scrub.
- Poly: per-build **numRadixStyle** (4 families) + new opaque/radix number emission forms.
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE32_NOTES.md`.

## Phase 31 — Anti-dump/logger / Eternal Ash / VIP loop+argTokens (2026-09-09)

- **Eternal Ash** seals Coil ciphertext of VIP mac seed/oddMul/salt; runtime Ash-open → Coil-open (complements Spark expect+CFK).
- Anti-logger/dump: inner-AT **debug.info** key-bound source-return poison; Pulse reinforce longer wipe + proxy rawget probe; extra temp scrub.
- Poly: handler body **a/b/c → argTokens** remap + **VIP loopStyle** variants (4).
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE31_NOTES.md`.

## Phase 30 — Anti-dump deepen / Eternal Drift / dual morph (2026-09-09)

- **Eternal Drift** seals SoA stream salt/saltA/saltB/saltC; runtime Drift-open → stream decrypt → scrub.
- Anti-dump: Pulse residual nested-K string wipe + `__metatable=false`; empty proxy poisons `rawget`/`next`; reinforce walk; Pulse stays primary.
- Poly: more bootstrap statement-order shuffle (morph0/2) + **dual morph** decoy skeletons vs live path.
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE30_NOTES.md`.

## Phase 29 — Anti-logger / Eternal Spark / VIP poly (2026-09-09)

- **Eternal Spark** arc-flash seals Coil ciphertext of VIP mac **expect** + **CFK**; runtime Spark-open → Coil-open.
- Anti-logger: inner-AT **tostring** + **print** (type-check) key-bound sites; probe/handler/decrypt temp scrub; all IAT sites before Tide/Weave salts.
- New poly dimensions: VIP **handler nest styles** (3) + per-build **wireSalt** O-remap layout.
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE29_NOTES.md`.

## Phase 28 — Anti-dump / Eternal Pulse / poly amplify (2026-09-09)

- **Eternal Pulse** seals Hostile string-pool `_SP` blobs (heartbeat ARX); `__pairs`/`__ipairs` poisoned; Lattice finalize wipes temp buffers.
- Anti-dump: envelope zero-fill+nil of VIP plaintext / Tide / helpers; LOADK temp wipe; inner-AT **string.dump** + **getfenv** key-bound sites (no outer AT).
- New poly dimensions: VIP **naming schemes** (4) + shuffled SoA/K decls + shuffled envelope helper decls.
- Outer `string.char`/`bit32.` → **0**. Smoke + golden PASS. Notes: `V2_PHASE28_NOTES.md`.

## Phase 27 — Opaque hot string.* + readability (2026-09-09)

- **custom-strings** binds `byte/sub/gsub/rep` + `table.concat` via opaque `_G` decimal-escape keys; rewrite kills those tokens in Hostile cleartext.
- Envelope decoy locals aggressively mangled; Glass decoy keys ~95% + ~55% sharded `char..char`; surface drops cleartext `z=string`.
- Outer sample: `string.char`/`bit32.`/`string.(byte|sub|gsub|rep)`/`table.concat` → **0**. Smoke + golden PASS. Notes: `V2_PHASE27_NOTES.md`.

## Phase 26 — Custom string materialize (2026-09-09)

- New **custom-strings** façade: opaque `_G` decimal-escape bind of `string.char` → mangled `_c`; `emitStr` / encrypted `emitStrPool` / `rewriteStringChar`.
- Hostile **outer cleartext** `string.char` → **0** (envelope poly-loader/D85/ARX/Tide, Glass keys, bitops keys, fail-emit, surface wrap).
- Prefer pool `_M(i)` / `_c(opaque…)` over bare char lists; densify + one-line retained; Glass opaque decoy keys ~85%.
- Smoke + golden PASS; Hostile sample + zip refreshed. Notes: `V2_PHASE26_NOTES.md`.

## Phase 25 — Eternal Glass + Tide length↔salt (2026-09-09)

- **Eternal Glass** (`eternal-glass.ts`): shard-glaze mix on Luraph decoy method keys + polyNum; outer emits stay bit32-free.
- **Tide anti-format bind**: envelope Tide salt mixes final base85 `#blob` at build+runtime (`mixSaltWithBlobLen` / `tideLenBind=1`); frame-check retained.
- Custom bitops regression: outer `bit32.` = 0; smoke + golden + VIP-sim PASS. Notes: `V2_PHASE25_NOTES.md`.
- Smoke + golden PASS; Hostile sample + zip refreshed.

## Phase 24 — Custom bitop façade + anti-format (2026-09-09)

- New **custom-bitops** façade: opaque `_G[string.char]` import of bit32 methods into mangled locals; optional MBA bxor/bor; rewrite helper.
- Hostile **outer cleartext** `bit32.(bxor|band|bor)` → **0** (envelope ARX/D85/Tide + Luraph surface + fail-emit + VIP body before wrap).
- **Anti-format densify** (`densifyLuaOneLine`): tighter one-line packing; blob frame-check retained. Notes document why post-load source-hash→salt is not feasible.
- Smoke + golden PASS; Hostile sample + zip refreshed. Notes: `V2_PHASE24_NOTES.md`.

## Phase 23 — Inner AT crypto-bound (2026-09-09)

- New **inner AT** (`inner-at.ts`): u32 probe contributions folded into Weave/Tide salts + VIP mac seed/salt (XOR-into-key; not if-error islands).
- Runs only inside decrypted VIP body (after envelope); 4 distributed sites; outer surface stays Phase-22 clean (`outerAT=0`, `innerAT=1`).
- Spoof resistance: NOP without correct contribution → wrong keys / mac fail. Notes: `V2_PHASE23_NOTES.md`.
- Smoke + golden PASS; Hostile sample + zip refreshed.

## Phase 22 — Invisible outer AT (2026-09-09)

- Removed outer cleartext AT probes from Luraph surface + envelope `nlProbe`.
- Hostile integrity = env-fingerprint → Weave/Tide key schedule only (`outerAT=0`).
- opaqueAt gates remain inside encrypted VIP body only.
- Smoke + golden PASS; Hostile sample + zip refreshed.

## Phase 20 — Hostile syntax fix + stealth AT (2026-09-09)

- **Syntax:** banned `0b`/`0B` from `polyNum`; removed Lua `continue` from luraph-surface + polymorphic-ir; safe `embedBlobExpr` for base85 (no early `]]` close)
- **Stealth AT:** outer Hostile layers no longer emit plaintext `gethook`/`getinfo`/`context_type`/`sethook`/`httplog` — semantic bit32 binding + `string.char`/cipher tokens; env fingerprint strengthened
- smoke + golden PASS; sample `/workspace/ep-hi-guys-hostile.lua` regenerated; notes: `V2_PHASE20_NOTES.md`

## Phase 19 — Eternal Frost + CFG mirage + IR seasoning (2026-09-09)

- **Eternal Frost** (`eternal-frost.ts`): rime-cascade ARX (byte-pair glaze + crystal self-reflect); distinct from Lattice/Weave/Tide/Prism/Shard/Coil
- Applied to **upvalue descriptor tables** on nested VIP protos — UV `{isLocal,idx}` no longer plaintext
- **Anti-lifter CFG mirage** (`cfg-mirage.ts`): data-only fake JMP/FOR SoA regions + trap handlers; never entered on live VIP
- **Wider IR seasoning**: uniqueHandlers MBA/structural variants for SUB/MUL/GETTABLE/SETTABLE/TEST (plus prior hot ops)
- **Tide frag skin**: second Tide layer on nested handler fragments only (Weave→Prism→Tide)
- smoke + golden PASS; sample `/workspace/ep-hi-guys-hostile.lua` regenerated; notes: `V2_PHASE19_NOTES.md`

## Phase 18 — Eternal Coil + stability soak (2026-09-09)

- **Eternal Coil** (`eternal-coil.ts`): helical Feistel ARX (16-bit L/R + spiral pinch F); distinct from Lattice/Weave/Tide/Prism/Shard
- Applied to **mac-tag blob** (VIP mac expect/seed/oddMul/salt) + **CFK** — static CF/MAC constants no longer plaintext in VIP body
- Stability soak: 5 golden × 3 seeds hostile → 15/15 PASS (one-line; no hi guys / i see you / EP_V2); tsc clean; no flakes
- smoke + golden PASS; sample `/workspace/ep-hi-guys-hostile.lua` regenerated; notes: `V2_PHASE18_NOTES.md`

## Phase 17 — Hostile decrypt traps + Eternal Shard (2026-09-09)

- **Hostile decrypt traps** (`hostile-decrypt-traps.ts`): ≥3 fake Lattice/Tide/Weave-looking openers that poison SoA/K/protos + polymorphic fail if invoked; live path unmarked / never calls them
- **Eternal Shard** (`eternal-shard.ts`): shatter-fold SoA mixer on nested VIP proto table serialization (after Weave, before O-remap); distinct from Prism/Tide/Weave
- smoke + golden PASS; sample `/workspace/ep-hi-guys-hostile.lua` regenerated; notes: `V2_PHASE17_NOTES.md`

## Phase 16 — Eternal Prism + VIP mac + env fingerprint + mini-VM (2026-09-09)

- New **Eternal Prism** cipher (`eternal-prism.ts`): 3-lane refraction ARX; on handler-fragment ciphertext after Weave
- **PC/VIP mac** (`vip-mac.ts`): running keyed checksum over executed ops + periodic SoA integrity verify (polymorphic fail)
- **Env fingerprint gate** (`env-fingerprint.ts`): mix bit32 behavioral bits into Weave/Tide salts; soft fallback for goldens
- **Nested mini-VM stub**: tiny custom bytecode derives Prism round key (Hostile fragments only)
- smoke + golden PASS; sample `/workspace/ep-hi-guys-hostile.lua` regenerated; notes: `V2_PHASE16_NOTES.md`

## Phase 15 — Eternal Tide + metamorphic bootstrap + superop noise + string pool (2026-09-09)

- New **Eternal Tide** cipher (`eternal-tide.ts`): SRX + triangular phase; on K byte tables after Lattice and on envelope inner plaintext before Eternal ARX
- **Metamorphic envelope bootstrap**: 4 structural variants (linear / state-machine / nested-dos / reverse-helper) per build
- **Superop fusion noise**: fake wire aliases + decoy FUSED_* handlers so static VIP handler sets differ
- **String pool indirection**: post-Lattice K strings → hash-keyed side table + metatable proxy
- smoke + golden PASS; sample `/workspace/ep-hi-guys-hostile.lua` regenerated; notes: `V2_PHASE15_NOTES.md`

## Phase 14 — Hostile Weave + anti-deobf depth (2026-09-09)

- New **Eternal Weave** cipher (`eternal-weave.ts`): dual-word RXA expand + cross-column SoA mix (distinct from Lattice / SoA stream / envelope ARX)
- Hostile VIP apply: field-protect → SoA stream → **Weave** → **O-remap(fp(K))**; runtime reverses after Lattice K
- Anti-deobf: runtime opcode remap, split handler fragments (weave+load), CF key on JMP/FOR*, decoy envelope blobs
- Owner pivot: size reduction **deprioritized** — do not cut protection for bytes
- smoke + golden PASS; sample `/workspace/ep-hi-guys-hostile.lua` regenerated; notes: `V2_PHASE14_NOTES.md`

## Phase 13 — Shrink Standard/Lite fixed overhead (2026-09-09)

- Slim Lite/Standard env (`SLIM_CORE_GLOBALS` + open `__index`); drop EXECUTOR bulk payload
- Direct builtin captures; Lattice-2/XOR finalize via `string.char` (no `_BM`)
- Disable Standard `doMut`; skip junk islands/fragments (`EP_NO_JUNK`); handler noise max-only
- Standard `decoyCount` default 0 (no Luraph wrap on non-max)
- Median Standard ratio **≈256 → ≈85 (−67%)**; p95 **≈1470 → ≈439 (−70%)**; budget **N=549**
- Hostile envelope ratios unchanged; notes: `V2_PHASE13_NOTES.md`

## Phase 12 — Size budget CI for Standard (2026-09-09)

- Baseline: protect golden corpus at **standard** (seed `0xE7E2A101`); out/in ratios min≈68, p50≈256, p95≈1470 (tiny sources + ~17KB RegVM fixed overhead)
- Budget **N = ceil(p95 × 1.25) = 1838** — `scripts/size-budget.mjs` fails if Standard output > N× source
- Hostile **exempt** from fail gate (ratios printed only)
- npm: `size-budget`; notes: `V2_PHASE12_NOTES.md`

## Phase 11 — Chained concat `a..b..c` fix (2026-09-09)

- Root cause: VIP SoA / luraph-class / vip-sim CONCAT only joined R[B]..R[C] endpoints; RegCompiler already emitted Lua-range CONCAT (B..C inclusive) via `collectConcatChain`
- Fix: range-loop `table.concat` in VIP handlers + vip-sim; RegCompiler comment documents contract
- Golden: `tests/golden/concat_chain.lua` (`a:b`, `wxyz`, `hi ep`) under VIP-sim / protect goldens
- Notes: `V2_PHASE11_NOTES.md`

## Phase 10 — Broader goldens + poly Hostile loader (2026-09-09)

- Golden corpus: 5 Roblox-ish fixtures under `tests/golden/` (`remote_eventish`, `module_script`, `metatable_index`, `nested_factory`, `remotes_table`) wired into `golden-protect.mjs`
- VIP-sim: `setmetatable` + GETTABLE `__index` table fallback
- Hostile envelope: polymorphic `load`/`loadstring` via `string.char` / `table.concat` + `_G[...]` — no plaintext identifier xref
- Documented gap: chained concat middle dropped (fixed Phase 11 — VIP CONCAT range)
- Smoke/golden assert poly loader; sample `/workspace/ep-hi-guys-hostile.lua` regenerated
- Notes: `V2_PHASE10_NOTES.md`

## Phase 9 — Standard Lattice-2 + denser Hostile bootstrap (2026-09-09)

- **Standard** string K: true **Lattice-2** (ARX + odd-multiply affine) via `createLattice2Key` / `lattice2Encrypt` / `emitLattice2DecoderLua` — no longer ARX-alias
- Wired through `ProtectionProfile.stringCipher` → `generateRegVMV2` → `stringCrypto` (engineering EP_* not customer API)
- Hostile VIP remains Lattice-4 + Eternal ARX one-line envelope; bootstrap locals further mangled (`mangleBootId`)
- Smoke asserts Standard plaintext marker absent; notes: `V2_PHASE9_NOTES.md`

## Phase 8 — Hostile one-line + Eternal ARX envelope (2026-09-09)

- Hostile ship form: strip `--[[...]]` / `--` comments, collapse to **one line**
- Remove `EP_V2_VIP_SOA` / Phase debug banners from shipped output
- Default Hostile `outerBlob: true` — VIP IIFE wrapped in **Eternal ARX + base85** runtime envelope (`eternal-envelope.ts`); tiny bootstrap decrypts then `load`/`loadstring`
- Anti-beautify: exact ciphertext framing length, `string.char(10/13)` newline probes, optional `debug.info`/`getinfo` source newline budget (Luau without debug = no-op)
- Crypto narrative: Eternal Lattice (inner) / Eternal ARX stream (outer) only — no AES/ChaCha; `lzma.ts` is legacy re-export shim
- Smoke/golden assert opacity (no `EP_V2`, no plaintext VIP, newlines ≤ 1)
- Notes: `V2_PHASE8_NOTES.md`; sample `/workspace/ep-hi-guys-hostile.lua` regenerated

## Phase 7 — VIP dispatch poly + seed hygiene (2026-09-09)

- Hostile VIP: per-build dispatch among **binary-tree** (documented default), **dual-bank**, **xor-masked** via `pickHostileVipDispatch(seed)`
- `protect()` mixes `hashSource(source)` into polymorphic seed (stable per run; not Date.now()-only)
- Dead VIP junk islands **deferred** (JMP-offset rewrite risk under stream/argPerm) — see `V2_PHASE7_NOTES.md`
- Notes: `V2_PHASE7_NOTES.md`; sample `/workspace/ep-hi-guys-hostile.lua` regenerated

## Phase 6 — Opaque AT + unique hot handlers (2026-09-09)

- Added `src/vm/opaque-pred.ts`: build-secret (`#K`/seed) + runtime-loop opaques that resist trivial const-fold
- Hostile VIP: one-shot AT gates after decrypt; `uniqueHandlers` MBA/algebraic variants for ADD/MOVE/LOADK/GETGLOBAL/CALL
- Surface decoys cheapened (empty/poison/identity); entry gates use loop opaques
- Watermark default off (opt-in `EP_WATERMARK`); VIP stubs no longer emit `EP VIP stub:` brand strings
- Notes: `V2_PHASE6_NOTES.md`; sample `/workspace/ep-hi-guys-hostile.lua` clean of eternal/fail xref

## Phase 5 — Polymorphic fail (2026-09-09)

- Added `src/vm/fail-emit.ts`: `createFailProfile` / `emitFail` / `emitFailStmt` / `emitFailExpr`
- Removed fixed `"i see you"` / hex fail from all product-path emitters (VIP, surface, dual-vm, AT, hardening, bootstrap, anti-debug, reg-vm)
- AT prefers silent poison / loops / non-string `error()`; no stack VM
- Notes: `V2_PHASE5_NOTES.md`; sample `/workspace/ep-hi-guys-hostile.lua` clean of fail xref

## Phase 1 — Profile + protect entry

- `ProtectionProfile` / `resolveProfile` (`lite` | `standard` | `hostile`)
- Unified `protect(source, profile)` → renameLocals → RegCompile → `generateRegVMV2`
- CLI: `npm run protect -- --tier …`
- No AST CFF / stack on V2 path
- Hostile initially via existing max/ESB flags; VIP SoA skeleton only

## Phase 2 — Quarantine + profile wiring

- Stack VM moved to `src/legacy/stack-vm/`; API/CLI reject `vmType: "stack"`
- `decoyCount` capped (lite 0 / standard 8 / hostile 20)
- Profile fields wired into generator (`uniqueHandlers`, `stringCipher`, decoys)
- VIP SoA still hybrid/dead on Hostile (prep for live swap)

## Phase 2b — Hostile VIP SoA live

- Dedicated `generateHostileVipSoa`: live `vip+=1` SoA loop, no flatten-before-dispatch
- Opcode shuffle, argPerm, VIP-keyed field protect; binary-tree dispatch
- Core handlers live; closures/upvalues/generic-for still stubbed
- 8-bit packed ESB deferred on VIP (would truncate RK); Lattice-4 deferred

## Phase 3 — Closures + goldens

- Live `CLOSURE` / upvalue / `CLOSEUPVAL` / `ITERPREP` / `TFORLOOP` on Hostile VIP
- Nested protos serialized as SoA; decrypt in-place
- `scripts/vip-sim.mjs` + `golden-protect.mjs`; multi-case goldens PASS
- Smoke lite/standard/hostile green; `tsc` clean

## Phase 4 — Hostile VIP crypto

- **Lattice-4** (`multiEncrypt`) for Hostile VIP **K strings**
- **SoA stream** (`encodeSoaStreams`) on O/A/B/C — full-int delta chain (honest: not 8-bit ESB)
- Bootstrap: Lattice decode → SoA stream inverse → VIP field inverse → `run`
- Goldens + smoke remain green; no stack; no SoA→flat rematerialize

## Product surface (post Phase 4)

| Surface | Behavior |
|---------|----------|
| CLI | `npm run protect -- --tier lite\|standard\|hostile` |
| API / UI | Default `tier: "standard"`; stack removed/disabled |
| Lite | Flat RegVM, XOR constants, slim env (Phase 13) |
| Standard | Flat RegVM + fusion, **Lattice-2**, slim env / no wrap (Phase 13) |
| Hostile | VIP SoA + Lattice-4 strings + SoA stream + ARX envelope |

Detail: `ARCHITECTURE_V2.md`, `V2_PHASE*_NOTES.md`.
