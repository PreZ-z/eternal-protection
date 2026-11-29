# Phase 59 — Parse-safe numbers + Spin mill

## Bug
Every obfuscation failed Luau/Lua parse with `syntax error: line 1: Malformed number`.
Root cause: one-line densify stripped the space in `1 .. "-"`, producing `1..`.
Luau consumes the first `.` as part of the numeral, then rejects it.

A second trap: hex numeric separators (`0xFF_AA`) are valid modern Luau but
malformed on dumpers / some executor lexers — also reported as line 1.

## Fix
- densify keeps a space when a hex/decimal digit sits next to `.` (`1 ..`, `0xFF ..`)
- string-aware repair pass rewrites leftover `[0-9A-F]..` outside strings
- outer AT concat is `"1".."-".."2"` (string, not numeral)
- polyNum styles 4/5 no longer emit `_` inside hex literals

## Crypto
Spin mill: cyclic rotate by `(slot*7 + k0) mod n` between Rift and Helix.

Encrypt: Braid → Rift → Spin → Helix → Lattice
Decrypt: Lattice⁻¹ → Helix⁻¹ → Spin⁻¹ → Rift⁻¹ → Braid⁻¹

## Verify
fengari `loadbuffer` must succeed for lite / standard / hostile (no malformed number).
