from __future__ import annotations

from dataclasses import dataclass

from wraithbyte.compiler.analysis import LivenessAnalysis, _inst_defs, _inst_uses
from wraithbyte.compiler.ir.nodes import IRFunctionProto, IRInstruction, IROp
from wraithbyte.diversification import WraithDRBG


@dataclass(frozen=True)
class BlockStackSchedule:
    stackified_slots: frozenset[int]
    dup_slots: frozenset[int]


@dataclass(frozen=True)
class StackAllocationPlan:
    slot_to_local: dict[int, int]
    num_locals: int
    block_schedules: dict[int, BlockStackSchedule]
    stackified_count: int


def _ordered_operand_slots(inst: IRInstruction) -> tuple[int, ...] | None:
    op = inst.op
    args = inst.args
    if op == IROp.MOVE:
        return (args[0],)
    if op == IROp.SET_CELL:
        return (args[1],)
    if op == IROp.SET_UPVAL:
        return (args[1],)
    if op == IROp.SET_GLOBAL:
        return (args[1],)
    if op == IROp.GET_TABLE:
        return (args[0], args[1])
    if op == IROp.SET_TABLE:
        return (args[0], args[1], args[2])
    if op == IROp.APPEND_ARRAY:
        return (args[0], args[2])
    if op == IROp.BINARY_OP:
        return (args[1], args[2])
    if op == IROp.UNARY_OP:
        return (args[1],)
    if op == IROp.CALL:
        return (args[0], *args[1])
    if op == IROp.PREP_ITER:
        return (args[0], args[1], args[2])
    if op == IROp.BRANCH:
        return (args[0],)
    if op == IROp.RETURN:
        return tuple(args[0])
    return None


def _can_produce_tos_value(inst: IRInstruction) -> bool:
    if inst.dst is None:
        return False
    op = inst.op
    if op in (
        IROp.LOAD_CONST,
        IROp.MOVE,
        IROp.GET_CELL,
        IROp.GET_UPVAL,
        IROp.GET_GLOBAL,
        IROp.NEW_TABLE,
        IROp.GET_TABLE,
        IROp.BINARY_OP,
        IROp.UNARY_OP,
        IROp.CLOSURE,
    ):
        return True
    if op == IROp.CALL:
        num_res = inst.args[3]
        return num_res == 1 or num_res == -1
    if op == IROp.VARARG:
        num_res = inst.args[0]
        return num_res == 1 or num_res == -1
    return False


class WraithStackScheduler:
    def schedule(
        self,
        proto: IRFunctionProto,
        seed: bytes = b"WRAITH_STACKSCHED_V3",
    ) -> StackAllocationPlan:
        total = max(1, proto.total_slots)
        liveness = LivenessAnalysis().compute(proto)

        pinned: set[int] = set(range(proto.num_params))
        pinned.update(proto.captured_locals)
        for blk in proto.blocks:
            for inst in blk.instructions:
                if inst.op in (IROp.BOX_CELL, IROp.GET_CELL, IROp.SET_CELL):
                    pinned.add(inst.args[0])
                elif inst.op == IROp.CLOSE_SCOPE:
                    pinned.update(inst.args[0])
                elif inst.op in (IROp.CALL, IROp.VARARG, IROp.PREP_ITER):
                    defs = _inst_defs(inst, total)
                    if len(defs) > 1:
                        pinned.update(defs)

        global_def_counts: dict[int, int] = {s: 0 for s in range(total)}
        global_use_counts: dict[int, int] = {s: 0 for s in range(total)}
        for blk in proto.blocks:
            for inst in blk.instructions:
                for d in _inst_defs(inst, total):
                    global_def_counts[d] = global_def_counts.get(d, 0) + 1
                for u in _inst_uses(inst):
                    global_use_counts[u] = global_use_counts.get(u, 0) + 1
                ord_ops = _ordered_operand_slots(inst)
                if ord_ops is not None and len(ord_ops) != len(set(ord_ops)):
                    for u in ord_ops:
                        global_use_counts[u] += 1

        block_schedules: dict[int, BlockStackSchedule] = {}
        all_stackified: set[int] = set()

        for blk in proto.blocks:
            live_in, live_out = liveness[blk.block_id]
            stackified = self._schedule_block_treegraph(
                blk.instructions,
                total=total,
                pinned=pinned,
                live_in=live_in,
                live_out=live_out,
                global_def_counts=global_def_counts,
                global_use_counts=global_use_counts,
            )
            block_schedules[blk.block_id] = BlockStackSchedule(
                stackified_slots=frozenset(stackified),
                dup_slots=frozenset(),
            )
            all_stackified.update(stackified)

        adj: dict[int, set[int]] = {s: set() for s in range(total) if s not in all_stackified}

        def add_edge(u: int, v: int) -> None:
            if u != v and u in adj and v in adj:
                adj[u].add(v)
                adj[v].add(u)

        for p1 in pinned:
            for p2 in pinned:
                if p1 < p2:
                    add_edge(p1, p2)

        if proto.blocks:
            e_in, _ = liveness[proto.blocks[0].block_id]
            e_set = (set(range(proto.num_params)) | set(e_in)) - all_stackified
            for u in e_set:
                for v in e_set:
                    if u < v:
                        add_edge(u, v)

        for blk in proto.blocks:
            _, live_out = liveness[blk.block_id]
            live: set[int] = set(live_out) - all_stackified
            for inst in reversed(blk.instructions):
                defs = _inst_defs(inst, total) - all_stackified
                uses = _inst_uses(inst) - all_stackified
                defs_list = list(defs)
                for idx_d, d1 in enumerate(defs_list):
                    for v in live:
                        if v != d1:
                            add_edge(d1, v)
                    for d2 in defs_list[idx_d + 1 :]:
                        add_edge(d1, d2)
                for d in defs:
                    live.discard(d)
                live.update(uses)

        color: dict[int, int] = {}
        for p in pinned:
            if p in adj:
                color[p] = p

        uncolored = [s for s in sorted(adj.keys()) if s not in color]
        for node in uncolored:
            forbidden = {color[nb] for nb in adj[node] if nb in color}
            c = 0
            while c in forbidden:
                c += 1
            color[node] = c

        num_locals = max(1, (max(color.values()) + 1) if color else 1, proto.num_params)
        pinned_colors = {color[p] for p in pinned if p in color}
        free_colors = [c for c in range(num_locals) if c not in pinned_colors]
        if len(free_colors) >= 2:
            drbg = WraithDRBG(seed, f"STACK_LOCAL_PERM_{proto.func_id}")
            perm = list(free_colors)
            drbg.shuffle(perm)
            c_map = {oc: nc for oc, nc in zip(free_colors, perm)}
        else:
            c_map = {}

        slot_to_local: dict[int, int] = {}
        for s in range(total):
            if s in all_stackified:
                slot_to_local[s] = 0
            else:
                bc = color.get(s, s)
                slot_to_local[s] = c_map.get(bc, bc)

        return StackAllocationPlan(
            slot_to_local=slot_to_local,
            num_locals=num_locals,
            block_schedules=block_schedules,
            stackified_count=len(all_stackified),
        )

    def _schedule_block_treegraph(
        self,
        insts: list[IRInstruction],
        total: int,
        pinned: set[int],
        live_in: frozenset[int],
        live_out: frozenset[int],
        global_def_counts: dict[int, int],
        global_use_counts: dict[int, int],
    ) -> set[int]:
        def_idx: dict[int, int] = {}
        use_idx: dict[int, int] = {}
        candidates: set[int] = set()

        for idx, inst in enumerate(insts):
            if _can_produce_tos_value(inst):
                d = inst.dst
                assert d is not None
                if (
                    d >= 0
                    and d not in pinned
                    and d not in live_in
                    and d not in live_out
                    and global_def_counts.get(d, 0) == 1
                    and global_use_counts.get(d, 0) == 1
                ):
                    def_idx[d] = idx
                    candidates.add(d)

        for idx, inst in enumerate(insts):
            ord_ops = _ordered_operand_slots(inst)
            if ord_ops is None:
                for u in _inst_uses(inst):
                    candidates.discard(u)
                continue
            for u in ord_ops:
                if u in candidates:
                    if idx > def_idx[u]:
                        use_idx[u] = idx
                    else:
                        candidates.discard(u)

        candidates = {c for c in candidates if c in use_idx}
        if not candidates:
            return set()

        changed = True
        active = set(candidates)
        while changed and active:
            changed = False
            eval_stack: list[int] = []
            invalid: set[int] = set()

            for idx, inst in enumerate(insts):
                ord_ops = _ordered_operand_slots(inst)
                if ord_ops is not None:
                    active_in_ops = [u for u in ord_ops if u in active]
                    if active_in_ops:
                        first_s_pos = next(i for i, u in enumerate(ord_ops) if u in active)
                        if len(eval_stack) < len(active_in_ops):
                            invalid.update(active_in_ops)
                            changed = True
                            break
                        can_match = True
                        sim_stack = list(eval_stack)
                        if len(ord_ops) == 2 and ord_ops[0] not in active and ord_ops[1] in active:
                            if not sim_stack or sim_stack[-1] != ord_ops[1]:
                                can_match = False
                            else:
                                sim_stack.pop()
                        else:
                            need_from_stack: list[int] = []
                            seen_non_active_before = False
                            for pos, u in enumerate(ord_ops):
                                if u in active:
                                    if seen_non_active_before:
                                        can_match = False
                                        break
                                    need_from_stack.append(u)
                                else:
                                    if need_from_stack:
                                        pass
                                    else:
                                        seen_non_active_before = True
                            if can_match:
                                if len(sim_stack) < len(need_from_stack):
                                    can_match = False
                                elif sim_stack[-len(need_from_stack) :] != need_from_stack:
                                    can_match = False
                                else:
                                    del sim_stack[-len(need_from_stack) :]
                        if not can_match:
                            invalid.add(active_in_ops[-1])
                            changed = True
                            break
                        eval_stack = sim_stack

                if inst.dst is not None and inst.dst in active and def_idx.get(inst.dst) == idx:
                    eval_stack.append(inst.dst)

            if not changed and eval_stack:
                invalid.update(eval_stack)
                changed = True

            if invalid:
                active -= invalid

        return active
