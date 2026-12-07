from __future__ import annotations

from dataclasses import dataclass

from wraithbyte.compiler.analysis import LivenessAnalysis, _inst_defs, _inst_uses
from wraithbyte.compiler.ir.nodes import IRFunctionProto, IRInstruction, IROp
from wraithbyte.diversification import WraithDRBG


@dataclass(frozen=True)
class RegisterAllocationPlan:
    slot_to_reg: dict[int, int]
    max_regs: int
    coalesced_moves: int
    eliminated_slots: int


class WraithRegisterAllocator:
    def allocate(
        self,
        proto: IRFunctionProto,
        seed: bytes = b"WRAITH_REGALLOC_V3",
    ) -> RegisterAllocationPlan:
        total = max(1, proto.total_slots)
        liveness = LivenessAnalysis().compute(proto)

        pinned: set[int] = set(range(proto.num_params))
        pinned.update(proto.captured_locals)

        for blk in proto.blocks:
            for inst in blk.instructions:
                if inst.op in (IROp.CALL, IROp.VARARG, IROp.PREP_ITER):
                    pinned.update(_inst_defs(inst, total))
                elif inst.op in (IROp.BOX_CELL, IROp.GET_CELL, IROp.SET_CELL):
                    pinned.add(inst.args[0])
                elif inst.op == IROp.CLOSE_SCOPE:
                    pinned.update(inst.args[0])

        adj: dict[int, set[int]] = {s: set() for s in range(total)}

        def add_edge(u: int, v: int) -> None:
            if u != v and 0 <= u < total and 0 <= v < total:
                adj[u].add(v)
                adj[v].add(u)

        for p1 in pinned:
            for p2 in pinned:
                if p1 < p2:
                    add_edge(p1, p2)

        if proto.blocks:
            entry_live_in, _ = liveness[proto.blocks[0].block_id]
            entry_set = set(range(proto.num_params)) | set(entry_live_in)
            for u in entry_set:
                for v in entry_set:
                    if u < v:
                        add_edge(u, v)

        move_pairs: list[tuple[int, int]] = []

        for blk in proto.blocks:
            _, live_out = liveness[blk.block_id]
            live: set[int] = set(live_out)

            for inst in reversed(blk.instructions):
                defs = _inst_defs(inst, total)
                uses = _inst_uses(inst)

                if inst.op == IROp.MOVE and inst.dst is not None:
                    dst = inst.dst
                    src = inst.args[0]
                    if dst != src:
                        move_pairs.append((dst, src))
                    for v in live:
                        if v != dst and v != src:
                            add_edge(dst, v)
                else:
                    defs_list = list(defs)
                    for i_d, d1 in enumerate(defs_list):
                        for v in live:
                            if v != d1:
                                add_edge(d1, v)
                        for d2 in defs_list[i_d + 1 :]:
                            add_edge(d1, d2)

                for d in defs:
                    live.discard(d)
                live.update(uses)

            for u in live:
                for p in range(proto.num_params):
                    add_edge(u, p)

        rep: dict[int, int] = {s: s for s in range(total)}

        def find(x: int) -> int:
            while rep[x] != x:
                rep[x] = rep[rep[x]]
                x = rep[x]
            return x

        coalesced_count = 0
        for dst, src in move_pairs:
            rd = find(dst)
            rs = find(src)
            if rd == rs:
                coalesced_count += 1
                continue
            if rd in pinned and rs in pinned:
                continue
            if rs in adj[rd]:
                continue
            if rd in pinned:
                keep, drop = rd, rs
            elif rs in pinned:
                keep, drop = rs, rd
            else:
                keep, drop = (rd, rs) if rd < rs else (rs, rd)

            for nb in list(adj[drop]):
                adj[nb].discard(drop)
                if nb != keep:
                    adj[keep].add(nb)
                    adj[nb].add(keep)
            adj[drop].clear()
            rep[drop] = keep
            coalesced_count += 1

        active_nodes = [s for s in range(total) if find(s) == s]
        color: dict[int, int] = {}
        for p in pinned:
            rp = find(p)
            color[rp] = p

        uncolored = [n for n in active_nodes if n not in color]
        rem_adj: dict[int, set[int]] = {
            n: {nb for nb in adj[n] if find(nb) == nb and nb in uncolored}
            for n in uncolored
        }

        stack: list[int] = []
        remaining = set(uncolored)
        k_est = max(8, len(pinned) + 4)

        while remaining:
            low_deg = [n for n in sorted(remaining) if len(rem_adj[n]) < k_est]
            if low_deg:
                chosen = low_deg[0]
            else:
                chosen = max(sorted(remaining), key=lambda n: len(rem_adj[n]))
            stack.append(chosen)
            remaining.remove(chosen)
            for nb in list(rem_adj[chosen]):
                if nb in rem_adj:
                    rem_adj[nb].discard(chosen)

        while stack:
            node = stack.pop()
            forbidden = {color[nb] for nb in adj[node] if nb in color}
            c = 0
            while c in forbidden:
                c += 1
            color[node] = c

        used_colors = sorted(set(color.values()))
        max_color = max(used_colors) if used_colors else 0
        max_regs = max(1, max_color + 1, proto.num_params)

        pinned_colors = {color[find(p)] for p in pinned}
        free_colors = [c for c in range(max_regs) if c not in pinned_colors]
        if len(free_colors) >= 2:
            drbg = WraithDRBG(seed, f"REG_PERM_{proto.func_id}")
            permuted = list(free_colors)
            drbg.shuffle(permuted)
            color_perm = {old_c: new_c for old_c, new_c in zip(free_colors, permuted)}
        else:
            color_perm = {}

        slot_to_reg: dict[int, int] = {}
        for s in range(total):
            root = find(s)
            base_c = color[root]
            slot_to_reg[s] = color_perm.get(base_c, base_c)

        eliminated = max(0, total - max_regs)
        return RegisterAllocationPlan(
            slot_to_reg=slot_to_reg,
            max_regs=max_regs,
            coalesced_moves=coalesced_count,
            eliminated_slots=eliminated,
        )
