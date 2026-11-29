# Owner backlog (Skid)

Locked: RegOp + VIP SoA Hostile, custom Eternal crypto only, one-line Hostile envelope, polymorphic fail, no stack VM.

## Done (recent)
- [x] Standard tier Lattice-2 (parity with architecture table) — Phase 9
- [x] Envelope bootstrap denser / less recognizable load pattern — Phase 9 (`mangleBootId`)
- [x] Broader golden corpus (real Roblox-ish scripts) — Phase 10
- [x] Hostile poly load/loadstring (string.char / table.concat, no plaintext xref) — Phase 10
- [x] RegCompiler chained concat `a..b..c` (VIP CONCAT range B..C; Phase 10 gap) — Phase 11
- [x] Size budget CI for Standard (`npm run size-budget`, N=1838) — Phase 12
- [x] Shrink Standard/Lite fixed overhead (~67% median ratio cut; N=549) — Phase 13
- [x] Hostile Eternal Weave + anti-deobf (remap / split frags / CF key / decoy blobs) — Phase 14
- [x] Hostile Eternal Tide + metamorphic bootstrap + superop noise + string pool — Phase 15
- [x] Hostile Eternal Prism + VIP mac + env fingerprint + mini-VM — Phase 16
- [x] Hostile decrypt traps + Eternal Shard (proto SoA) — Phase 17
- [x] Hostile Eternal Coil (mac-tag + CFK hide) + stability soak — Phase 18
- [x] Hostile Eternal Frost (UV descriptors) + CFG mirage + wider MBA + Tide frag skin — Phase 19
- [x] Custom bitop façade (opaque bit32) + anti-format densify — Phase 24
- [x] Eternal Glass (surface decoy keys/polyNum) + Tide salt↔blobLen bind — Phase 25
- [x] Custom string materialize (outer string.char → 0) — Phase 26
- [x] Opaque hot string.byte/sub/gsub/rep + table.concat; Glass key shard — Phase 27
- [x] Anti-dump + Eternal Pulse (sealed string-pool) + VIP naming schemes — Phase 28
- [x] Anti-logger tostring/print + Eternal Spark (expect/CFK) + nest/wireSalt poly — Phase 29
- [x] Anti-dump deepen + Eternal Drift (SoA salts) + dual morph decoys — Phase 30
- [x] Anti-dump/logger debug.info AT + Eternal Ash + VIP loop/argTokens poly — Phase 31
- [x] Anti-dump deepen + Eternal Vein (fuse Ash+Spark) + numRadix poly — Phase 32
- [x] Anti-dump iterators + Eternal Mist (fuse Vein) + soaLit poly — Phase 33
- [x] Anti-dump deepen + Eternal Thorn (fuse Mist) + soaPack poly — Phase 34
- [x] Anti-dump deepen + Eternal Flint (fuse Thorn) + vipChunk poly — Phase 35
- [x] Anti-dump deepen + Eternal Crag (fuse Flint) + handlerOrder poly — Phase 36
- [x] Anti-dump deepen + Eternal Ridge (fuse Crag) + dispatchNest poly — Phase 37
- [x] Anti-dump deepen + Eternal Spur (fuse Ridge) + macFoldStyle poly — Phase 38
- [x] Anti-dump deepen + Eternal Fang (fuse Spur) + saltMixStyle poly — Phase 39
- [x] Anti-dump deepen + Eternal Claw (fuse Fang) + iatOrderStyle poly — Phase 40
- [x] Anti-dump deepen + Eternal Horn (fuse Claw) + laneOrderStyle poly — Phase 41
- [x] Anti-dump deepen + Eternal Tusk (fuse Horn) + tuskIdxStyle poly — Phase 42
- [x] Anti-dump deepen + Eternal Ivory (fuse Tusk) + ivoryIdxStyle poly — Phase 43
- [x] Anti-dump deepen + Eternal Pearl (fuse Ivory) + pearlIdxStyle poly — Phase 44
- [x] Anti-dump deepen + Eternal Coral (fuse Pearl) + coralIdxStyle poly — Phase 45
- [x] Anti-dump deepen + Eternal Shell (fuse Coral) + shellIdxStyle poly — Phase 46
- [x] Anti-dump deepen + Eternal Scale (fuse Shell) + scaleIdxStyle poly — Phase 47
- [x] Anti-dump deepen + Eternal Quill (fuse Scale) + quillIdxStyle poly — Phase 48
- [x] Anti-dump deepen + Eternal Plume (fuse Quill) + plumeIdxStyle poly — Phase 49
- [x] Anti-dump deepen + Eternal Crest (fuse Plume) + crestIdxStyle poly — Phase 50
- [x] Hostile semantic reconstruction resistance (exec-chain / product FSM / data-cf / drift / distance-split / hard MBA) + 5.x geom/extra inner-AT — Phase 51
- [x] Polymorphic inner-AT + studio Protect on V2 engine — Phase 52
- [x] Lattice AT + live decode pulse + extra-at spire/vault — Phase 53
- [x] Env-logger AT (unspoofable, every tier) + setmetatable():Invoke() wrapper — Phase 54
- [x] Instrumented register-result chain + hook-cloak AT + live-at/JMP order fix — Phase 55
- [x] Owner Roblox integrity AT on every tier; strip dump mill/extra/poly; Helix unique-salt K — Phase 56
- [x] Owner AT completeness (remaining probes) + Braid-3 K — Phase 57
- [x] Parse-safe densify (`1..`) + Rift mill — Phase 58
- [x] Parse-safe numbers (rebuild + no hex `_`) + Spin mill — Phase 59
- [x] Owner AT completeness (newproxy/utf8/RenderStepped/Folder/getscripts/UrlEncode) + Braid-3 K mill — Phase 57
- [x] Aegis SPN (no bit32) + encrypt-until-use K + Stage-0 nested VM + string-hook AT — Phase 65
- [x] Typed sealed K + mill card always-on + studio stats + VIP handler CFF + K-perm + fragment pack — Phase 66
- [x] OPAL/ONYX dual ISA + VCP nested const VM + Intense VM structure + TRANSFORM(CONTROL_FLOW, EXTRACT) + anti-devirt sethook AT — Phase 67
- [x] Arithmetic bit core (no bit32 table) + buried outer AT identifiers — Phase 68
- [x] Knot S-box inside Lattice rounds (encoded table, data-dependent) — Phase 69
- [x] S-box MBA (non-linear ADD) + remaining pcall/mustC burial — Phase 70
- [x] Outer surface lock (stdlib / metamethod / type-name literals) — Phase 71
- [x] Parametric ARX mill (style 0–5, KSA domains) — Phase 72
- [x] Cut 12-mixer onion; mill=1 millDom=10 — Phase 73
- [x] Consolidate mill barrel + extraAt/polyAt on + stringDumpAt/stdlibAt — Phase 74
- [x] Safe VIP junk islands after branch-offset rewriter — Phase 75
- [x] K1–K5 + ASASA/MDS/mask/extEnc/space-hard — Phase 76

## Next (priority)
1. Real-script soak when user provides samples
2. Optional: VIP-native packed fusion pass (distinct from flat NOP-skip fusion)


## Deprioritized
- Output size reduction / shrink passes — **owner pivot 2026-09-09**: do not cut protection to save bytes. Size-budget CI may remain as a signal only.

## Do not
- Stock AES/ChaCha
- Fixed fail strings
- Stack VM product path
- Marketing claims without code
