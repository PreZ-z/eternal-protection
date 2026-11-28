# Wraithbyte — Project State & Session Handoff

**Date:** 2026-11-28
**Branch:** `claude/selam-8khad3`
**Phase:** PHASE 0 — RESEARCH ONLY (Phase 1 NOT started; requires explicit owner approval)

## What Wraithbyte is
An advanced Luau obfuscation / code-protection platform intended to compete with
Luraph and ObscuraVM. This repo (formerly `eternal-protection`) was reset to a clean
slate: all prior source, 73 phase-notes, and old research were deleted (they remain in
git history). Only the Wraithbyte research docs below were kept.

## Repo contents now
- `docs/research/wraithbyte/00-project-state.md` — this handoff
- `docs/research/wraithbyte/01-luau-vm-internals.md` — Luau register VM, bytecode v14, bit32/number model, sandbox constraints
- `docs/research/wraithbyte/02-protection-techniques.md` — VM-based obfuscation, per-build ISA diversification, threat model, known deobfuscation attacks
- `.gitignore`, `LICENSE`

## Workflow rules (owner's standing instructions)
- Owner communicates only via the main conversation; do not make them manage agents/terminals manually.
- Keep active agents LOW (token economy). Max 2 research agents in Phase 0. Separate responsibilities; avoid two agents editing the same files.
- Consolidate research into `docs/research/wraithbyte/`.
- Report key decisions in the main conversation. Ask approval before major architecture/implementation.
- Do NOT write implementation code or start Phase 1 without owner approval.

## Token-saver plugin (kmizu/token-saver-plugin) — install + FIX for a fresh container
The plugin is deterministic (LLM-free) output truncation + guards, audited and approved.
KNOWN BUG: the marketplace installs only `plugins/token-saver` and omits the repo-root
`rust/` crate the wrapper builds from, so the wrapper fails open (no-op) until the binary
is built and placed manually. Setup steps for a new session/container:

```sh
claude plugin marketplace add kmizu/token-saver-plugin
claude plugin install token-saver@token-saver-plugin
CRATE=~/.claude/plugins/marketplaces/token-saver-plugin/rust
BINDIR=$(dirname "$(find ~/.claude/plugins/cache -path '*token-saver*/bin/token-saver' | head -1)")
( cd "$CRATE" && cargo build --release --quiet )
cp "$CRATE/target/release/token-saver" "$BINDIR/token-saver-bin"   # wrapper fast-path artifact; NOT a source edit
```
Conservative config: keep `token-diet` ON; when a `[token-saver] … truncated — full output: <path>`
marker appears on a result that matters, read the stashed log. Truncation is lossless
(full original always stashed with its path shown); dedup never masks count changes.

## Pixel Agents
Installed/buildable in a separate clone but NOT usable as a visible workspace from a cloud
session (it renders a local browser/VS Code UI bound to container localhost). Do not claim
it is configured as a visual workspace.

## Next gate
Phase 1 (architecture/design) begins only on explicit owner approval.
