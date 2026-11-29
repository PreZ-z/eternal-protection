# Phase 64 — Shield AT + unique surfaces + harder crypto

Standing bans unchanged: no AES/ChaCha, no stack VM, no Kick/freeze, extra-at/poly-at/dump mill off, anti-hook does not poison on mere `hookfunction`.

## Shield (from addon, compatible)
Folded into existing 10+16 outer families + deferred spawn. Fail is error() / wrong envelope key. CLI skip-if-missing still expects 10 / 16.

## Surfaces
`wrapInvokeSurface` 12 styles, random method token. `looksLikeInvokeWrap` accepts IIFE/packed/__call/select.

## Crypto
- Nexus mill in `sealStringBytes` (TS + Lua peel).
- Envelope `function(_kmx,...)` seed += _kmx; Invoke passes `key - expected`.
- Blob fragments shuffled, concat at runtime.
