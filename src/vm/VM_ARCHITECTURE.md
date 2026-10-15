# Eternal VM Architecture (Luraph-class)

## Research basis
- Luraph v14: SoA instructions, VIP PC, method-table surface, per-build opcode map, dual deserialize/real VM
- IronBrew2: binary-search dispatch, only-used opcodes, randomized structure
- Prometheus: nested Vmify, anti-tamper co-located with VM
- birk.blog Lua Virtualization Parts 3–5: polymorphic IR, magic offsets, handler tables
- ferib.dev Luraph devirtualization: data[4]=instructions, VIP loop, opcode in instr fields

## Decision (professional)
1. **Keep custom RegOp ISA** (not Lua 5.1 opcodes) — same class as Luraph private ISA
2. **SoA is primary encoding for max** — O/A/B/C parallel arrays
3. **Per-build opcode shuffle** — mandatory on max
4. **Binary-tree dispatch** — mandatory on max (IronBrew/Luraph)
5. **Native SoA VIP core** (`luraph-class-vm.ts`) — VIP+=1, handlers only for used ops
6. **Outer envelope** remains blob + Luraph surface (encryption outside Real VM)
7. **Polymorphic IR** remains opt-in until mutation-table parity

## Pipeline
```
AST → RegCompiler → RegOp bytecode
  → shuffleOpcodes + argPerm
  → rot/encrypt stream
  → SoA pack (__SOA__)
  → Real VM (handlers + binary tree)
  → blob encrypt
  → Luraph method-table wrap
```

## Enable native VIP core
`EP_NATIVE_VM=1` — experimental SoA-native runner (luraph-class-vm.ts)
