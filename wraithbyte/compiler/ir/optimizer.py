from __future__ import annotations

import math
from collections import deque
from typing import Any

from wraithbyte.compiler.analysis import (
    BOTTOM,
    ConstantLattice,
    ConstantPropAnalysis,
    LivenessAnalysis,
    _inst_defs,
    _inst_uses,
    _make_const,
)
from wraithbyte.compiler.ir.nodes import (
    IRBasicBlock,
    IRConstantKind,
    IRFunctionProto,
    IRInstruction,
    IRModule,
    IROp,
)


_PURE_OPS = frozenset({
    IROp.LOAD_CONST,
    IROp.MOVE,
    IROp.BINARY_OP,
    IROp.UNARY_OP,
    IROp.GET_UPVAL,
    IROp.GET_GLOBAL,
    IROp.GET_TABLE,
    IROp.GET_CELL,
    IROp.CLOSURE,
    IROp.NEW_TABLE,
})


def _luau_truthy(v: Any) -> bool:
    if v is None:
        return False
    if v is False:
        return False
    return True


def _eval_const_binop(op: str, lv: Any, rv: Any) -> Any:
    try:
        if op == "ADD":
            if isinstance(lv, float) and isinstance(rv, float):
                return lv + rv
        elif op == "SUB":
            if isinstance(lv, float) and isinstance(rv, float):
                return lv - rv
        elif op == "MUL":
            if isinstance(lv, float) and isinstance(rv, float):
                return lv * rv
        elif op == "DIV":
            if isinstance(lv, float) and isinstance(rv, float):
                if rv == 0.0:
                    return None
                return lv / rv
        elif op == "IDIV":
            if isinstance(lv, float) and isinstance(rv, float):
                if rv == 0.0:
                    return None
                return float(math.floor(lv / rv))
        elif op == "MOD":
            if isinstance(lv, float) and isinstance(rv, float):
                if rv == 0.0:
                    return None
                return lv - math.floor(lv / rv) * rv
        elif op == "POW":
            if isinstance(lv, float) and isinstance(rv, float):
                return float(lv ** rv)
        elif op == "CONCAT":
            if isinstance(lv, str) and isinstance(rv, str):
                return lv + rv
        elif op == "EQ":
            return lv == rv
        elif op == "NE":
            return lv != rv
        elif op == "LT":
            if isinstance(lv, float) and isinstance(rv, float):
                return lv < rv
        elif op == "LE":
            if isinstance(lv, float) and isinstance(rv, float):
                return lv <= rv
        elif op == "GT":
            if isinstance(lv, float) and isinstance(rv, float):
                return lv > rv
        elif op == "GE":
            if isinstance(lv, float) and isinstance(rv, float):
                return lv >= rv
    except Exception:
        return None
    return None


def _eval_const_unop(op: str, v: Any) -> Any:
    try:
        if op == "NEG":
            if isinstance(v, float):
                return -v
        elif op == "NOT":
            return not _luau_truthy(v)
        elif op == "LEN":
            if isinstance(v, str):
                return float(len(v))
    except Exception:
        return None
    return None


def _kind_for_value(v: Any) -> IRConstantKind | None:
    if v is None:
        return IRConstantKind.NIL
    if isinstance(v, bool):
        return IRConstantKind.BOOL
    if isinstance(v, float):
        return IRConstantKind.NUMBER
    if isinstance(v, str):
        return IRConstantKind.STRING
    return None


def _rebuild_predecessors(proto: IRFunctionProto) -> None:
    for blk in proto.blocks:
        blk.predecessors.clear()
    block_map = {b.block_id: b for b in proto.blocks}
    for blk in proto.blocks:
        for succ_id in blk.successors:
            succ = block_map.get(succ_id)
            if succ is not None and blk.block_id not in succ.predecessors:
                succ.predecessors.append(blk.block_id)


class ConstantFoldingPass:
    def run(self, proto: IRFunctionProto) -> bool:
        changed = False
        cp = ConstantPropAnalysis().compute(proto)

        for blk in proto.blocks:
            cur: dict[int, ConstantLattice] = {}
            for slot, lat in {s: v for (bid, s), v in cp.items() if bid == blk.block_id}.items():
                cur[slot] = lat

            new_insts: list[IRInstruction] = []
            for inst in blk.instructions:
                op = inst.op
                dst = inst.dst
                args = inst.args
                span = inst.span

                if op == IROp.LOAD_CONST and dst is not None:
                    if 0 <= args[0] < len(proto.constants):
                        c = proto.constants[args[0]]
                        cur[dst] = _make_const(c.kind, c.value)
                    new_insts.append(inst)
                    continue

                if op == IROp.MOVE and dst is not None:
                    src = args[0]
                    cur[dst] = cur.get(src, BOTTOM)
                    new_insts.append(inst)
                    continue

                if op == IROp.BINARY_OP and dst is not None:
                    op_str = args[0]
                    lhs_slot = args[1]
                    rhs_slot = args[2]
                    l_lat = cur.get(lhs_slot, BOTTOM)
                    r_lat = cur.get(rhs_slot, BOTTOM)
                    if l_lat.is_const and r_lat.is_const:
                        result = _eval_const_binop(op_str, l_lat.value, r_lat.value)
                        if result is not None:
                            kind = _kind_for_value(result)
                            if kind is not None:
                                cidx = proto.add_constant(kind, result)
                                new_insts.append(IRInstruction(IROp.LOAD_CONST, dst, (cidx,), span))
                                cur[dst] = _make_const(kind, result)
                                changed = True
                                continue
                    cur[dst] = BOTTOM
                    new_insts.append(inst)
                    continue

                if op == IROp.UNARY_OP and dst is not None:
                    op_str = args[0]
                    op_slot = args[1]
                    op_lat = cur.get(op_slot, BOTTOM)
                    if op_lat.is_const:
                        result = _eval_const_unop(op_str, op_lat.value)
                        if result is not None:
                            kind = _kind_for_value(result)
                            if kind is not None:
                                cidx = proto.add_constant(kind, result)
                                new_insts.append(IRInstruction(IROp.LOAD_CONST, dst, (cidx,), span))
                                cur[dst] = _make_const(kind, result)
                                changed = True
                                continue
                    cur[dst] = BOTTOM
                    new_insts.append(inst)
                    continue

                if op == IROp.BRANCH:
                    cond_slot = args[0]
                    true_id = args[1]
                    false_id = args[2]
                    cond_lat = cur.get(cond_slot, BOTTOM)
                    if cond_lat.is_const:
                        taken = true_id if _luau_truthy(cond_lat.value) else false_id
                        dropped = false_id if _luau_truthy(cond_lat.value) else true_id
                        new_insts.append(IRInstruction(IROp.JUMP, None, (taken,), span))
                        blk.successors = [taken]
                        changed = True
                        continue

                defs = _inst_defs(inst, proto.total_slots)
                for d in defs:
                    cur[d] = BOTTOM
                new_insts.append(inst)

            blk.instructions = new_insts

        return changed


class UnreachableBlockEliminationPass:
    def run(self, proto: IRFunctionProto) -> bool:
        if not proto.blocks:
            return False

        reachable: set[int] = set()
        queue = deque([proto.blocks[0].block_id])
        block_map = {b.block_id: b for b in proto.blocks}

        while queue:
            bid = queue.popleft()
            if bid in reachable:
                continue
            reachable.add(bid)
            blk = block_map.get(bid)
            if blk:
                for s in blk.successors:
                    if s not in reachable:
                        queue.append(s)

        removed = [b for b in proto.blocks if b.block_id not in reachable]
        if not removed:
            return False

        kept = [b for b in proto.blocks if b.block_id in reachable]
        removed_ids = {b.block_id for b in removed}

        old_to_new: dict[int, int] = {}
        for new_idx, blk in enumerate(kept):
            old_to_new[blk.block_id] = new_idx

        for blk in kept:
            blk.block_id = old_to_new[blk.block_id]
            blk.successors = [old_to_new[s] for s in blk.successors if s not in removed_ids and s in old_to_new]
            blk.predecessors = [old_to_new[p] for p in blk.predecessors if p not in removed_ids and p in old_to_new]

            new_insts: list[IRInstruction] = []
            for inst in blk.instructions:
                if inst.op == IROp.JUMP:
                    new_target = old_to_new.get(inst.args[0])
                    if new_target is not None:
                        new_insts.append(IRInstruction(IROp.JUMP, None, (new_target,), inst.span))
                    else:
                        new_insts.append(inst)
                elif inst.op == IROp.BRANCH:
                    t = old_to_new.get(inst.args[1])
                    f = old_to_new.get(inst.args[2])
                    if t is not None and f is not None:
                        new_insts.append(IRInstruction(IROp.BRANCH, inst.dst, (inst.args[0], t, f), inst.span))
                    else:
                        new_insts.append(inst)
                else:
                    new_insts.append(inst)
            blk.instructions = new_insts
            blk.label = f"{blk.label.rsplit('_', 1)[0]}_{blk.block_id}"

        proto.blocks = kept
        return True


class DeadInstructionEliminationPass:
    def run(self, proto: IRFunctionProto) -> bool:
        liveness = LivenessAnalysis().compute(proto)
        changed = False

        for blk in proto.blocks:
            live: set[int] = set(liveness[blk.block_id][1])
            new_insts: list[IRInstruction] = []
            for inst in reversed(blk.instructions):
                defs = _inst_defs(inst, proto.total_slots)
                uses = _inst_uses(inst)
                is_pure = inst.op in _PURE_OPS
                if defs and is_pure:
                    if all(d not in live for d in defs):
                        changed = True
                        continue
                for d in defs:
                    live.discard(d)
                live.update(uses)
                new_insts.append(inst)
            blk.instructions = list(reversed(new_insts))

        return changed


class TempSlotCompactionPass:
    def run(self, proto: IRFunctionProto) -> bool:
        if not proto.blocks:
            return False

        liveness = LivenessAnalysis().compute(proto)
        num_locals = proto.num_locals

        inst_number: dict[tuple[int, int], int] = {}
        counter = 0
        for blk in proto.blocks:
            for idx, inst in enumerate(blk.instructions):
                inst_number[(blk.block_id, idx)] = counter
                counter += 1

        first_def: dict[int, int] = {}
        last_use: dict[int, int] = {}

        for blk in proto.blocks:
            bid = blk.block_id
            _, live_out = liveness[bid]
            for slot in live_out:
                if slot >= num_locals:
                    base = inst_number.get((bid, len(blk.instructions) - 1), 0)
                    if slot not in last_use or base > last_use[slot]:
                        last_use[slot] = base

            for idx, inst in enumerate(blk.instructions):
                n = inst_number[(bid, idx)]
                defs = _inst_defs(inst, proto.total_slots)
                uses = _inst_uses(inst)
                for s in defs:
                    if s >= num_locals:
                        if s not in first_def or n < first_def[s]:
                            first_def[s] = n
                for s in uses:
                    if s >= num_locals:
                        if s not in last_use or n > last_use[s]:
                            last_use[s] = n

        temp_slots = sorted(set(first_def.keys()) | set(last_use.keys()))
        if not temp_slots:
            return False

        intervals = []
        for slot in temp_slots:
            start = first_def.get(slot, 0)
            end = last_use.get(slot, start)
            intervals.append((start, end, slot))

        intervals.sort(key=lambda x: x[0])

        free_slots: list[int] = []
        active: list[tuple[int, int]] = []
        remapping: dict[int, int] = {}
        next_new_slot = num_locals

        for start, end, old_slot in intervals:
            expired = [(e, ns) for (e, ns) in active if e < start]
            remaining = [(e, ns) for (e, ns) in active if e >= start]
            for e, ns in expired:
                free_slots.append(ns)
            active = remaining

            if free_slots:
                new_slot = free_slots.pop(0)
            else:
                new_slot = next_new_slot
                next_new_slot += 1

            remapping[old_slot] = new_slot
            active.append((end, new_slot))

        if all(remapping.get(s, s) == s for s in temp_slots):
            return False

        def remap_slot(s: int) -> int:
            if s >= num_locals:
                return remapping.get(s, s)
            return s

        for blk in proto.blocks:
            new_insts: list[IRInstruction] = []
            for inst in blk.instructions:
                new_dst = remap_slot(inst.dst) if inst.dst is not None and inst.dst >= num_locals else inst.dst
                new_args = _remap_args(inst, remap_slot)
                new_insts.append(IRInstruction(inst.op, new_dst, new_args, inst.span))
            blk.instructions = new_insts

        new_num_temps = next_new_slot - num_locals
        if new_num_temps < proto.num_temps:
            proto.num_temps = new_num_temps
            return True
        return False


def _remap_args(inst: IRInstruction, remap: Any) -> tuple:
    op = inst.op
    args = inst.args

    if op == IROp.LOAD_CONST:
        return args

    if op == IROp.MOVE:
        return (remap(args[0]),)

    if op == IROp.BOX_CELL:
        return (remap(args[0]),)

    if op == IROp.GET_CELL:
        return (remap(args[0]),)

    if op == IROp.SET_CELL:
        return (remap(args[0]), remap(args[1]))

    if op == IROp.GET_UPVAL:
        return args

    if op == IROp.SET_UPVAL:
        return (args[0], remap(args[1]))

    if op == IROp.GET_GLOBAL:
        return args

    if op == IROp.SET_GLOBAL:
        return (args[0], remap(args[1]))

    if op == IROp.NEW_TABLE:
        return args

    if op == IROp.GET_TABLE:
        return (remap(args[0]), remap(args[1]))

    if op == IROp.SET_TABLE:
        return (remap(args[0]), remap(args[1]), remap(args[2]))

    if op == IROp.APPEND_ARRAY:
        return (remap(args[0]), args[1], remap(args[2]), args[3])

    if op == IROp.BINARY_OP:
        return (args[0], remap(args[1]), remap(args[2]))

    if op == IROp.UNARY_OP:
        return (args[0], remap(args[1]))

    if op == IROp.CLOSURE:
        return args

    if op == IROp.CALL:
        new_args_tuple = tuple(remap(s) for s in args[1])
        return (remap(args[0]), new_args_tuple, args[2], args[3])

    if op == IROp.VARARG:
        return args

    if op == IROp.UNPACK_TUPLE:
        if args:
            return (remap(args[0]),) + args[1:]
        return args

    if op == IROp.PREP_ITER:
        return (remap(args[0]), remap(args[1]), remap(args[2]))

    if op == IROp.BRANCH:
        return (remap(args[0]), args[1], args[2])

    if op == IROp.JUMP:
        return args

    if op == IROp.RETURN:
        new_slots = tuple(remap(s) for s in args[0])
        return (new_slots, args[1])

    return args


class IROptimizer:
    def optimize(self, module: IRModule, max_passes: int = 8) -> IRModule:
        for proto in module.functions:
            for _ in range(max_passes):
                c1 = ConstantFoldingPass().run(proto)
                c2 = UnreachableBlockEliminationPass().run(proto)
                c3 = DeadInstructionEliminationPass().run(proto)
                _rebuild_predecessors(proto)
                if not (c1 or c2 or c3):
                    break
            TempSlotCompactionPass().run(proto)
            _rebuild_predecessors(proto)
        return module
