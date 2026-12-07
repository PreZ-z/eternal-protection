from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any

from wraithbyte.compiler.ir.nodes import IRConstantKind, IRFunctionProto, IRModule, IROp


@dataclass(frozen=True)
class FunctionMetrics:
    func_id: int
    debug_name: str
    num_blocks: int
    num_instructions: int
    cyclomatic_complexity: int
    arithmetic_ops: int
    table_ops: int
    call_ops: int
    upvalue_ops: int
    total_slots: int
    is_vararg: bool
    preferred_architecture: str


class FunctionClassifier:
    def classify_module(self, module: IRModule) -> dict[int, FunctionMetrics]:
        return {proto.func_id: self.classify_function(proto) for proto in module.functions}

    def classify_function(self, proto: IRFunctionProto) -> FunctionMetrics:
        num_blocks = len(proto.blocks)
        num_insts = 0
        edges = 0
        arith_ops = 0
        table_ops = 0
        call_ops = 0
        upval_ops = 0

        for blk in proto.blocks:
            edges += len(blk.successors)
            for inst in blk.instructions:
                num_insts += 1
                if inst.op in (IROp.BINARY_OP, IROp.UNARY_OP):
                    arith_ops += 1
                elif inst.op in (IROp.NEW_TABLE, IROp.GET_TABLE, IROp.SET_TABLE, IROp.APPEND_ARRAY):
                    table_ops += 1
                elif inst.op in (IROp.CALL, IROp.CLOSURE, IROp.VARARG):
                    call_ops += 1
                elif inst.op in (IROp.GET_UPVAL, IROp.SET_UPVAL, IROp.GET_CELL, IROp.SET_CELL, IROp.BOX_CELL):
                    upval_ops += 1

        cyclomatic = max(1, edges - num_blocks + 2)
        if arith_ops + table_ops > call_ops + upval_ops:
            pref = "VM_A"
        elif call_ops + upval_ops > arith_ops + table_ops:
            pref = "VM_B"
        else:
            pref = "VM_A" if (proto.func_id % 2 == 0) else "VM_B"

        return FunctionMetrics(
            func_id=proto.func_id,
            debug_name=proto.debug_name,
            num_blocks=num_blocks,
            num_instructions=num_insts,
            cyclomatic_complexity=cyclomatic,
            arithmetic_ops=arith_ops,
            table_ops=table_ops,
            call_ops=call_ops,
            upvalue_ops=upval_ops,
            total_slots=proto.total_slots,
            is_vararg=proto.is_vararg,
            preferred_architecture=pref,
        )


def _inst_defs(inst, proto_total_slots: int) -> frozenset[int]:
    op = inst.op
    dst = inst.dst
    args = inst.args

    if op == IROp.CALL:
        if dst is None:
            return frozenset()
        num_results = args[3]
        if num_results == -1 or num_results == 0:
            return frozenset({dst})
        return frozenset(range(dst, dst + num_results))

    if op == IROp.PREP_ITER:
        if dst is None:
            return frozenset()
        return frozenset({dst, dst + 1, dst + 2})

    if op == IROp.VARARG:
        if dst is None:
            return frozenset()
        num_results = args[0]
        if num_results == -1 or num_results <= 0:
            return frozenset({dst})
        return frozenset(range(dst, dst + num_results))

    if op == IROp.BOX_CELL:
        return frozenset()

    if dst is not None:
        return frozenset({dst})
    return frozenset()


def _inst_uses(inst) -> frozenset[int]:
    op = inst.op
    args = inst.args

    if op == IROp.LOAD_CONST:
        return frozenset()

    if op == IROp.MOVE:
        return frozenset({args[0]})

    if op == IROp.BOX_CELL:
        return frozenset({args[0]})

    if op in (IROp.CLOSE_SCOPE, IROp.ENV_GUARD):
        return frozenset()

    if op == IROp.GET_CELL:
        return frozenset({args[0]})

    if op == IROp.SET_CELL:
        return frozenset({args[0], args[1]})

    if op == IROp.GET_UPVAL:
        return frozenset()

    if op == IROp.SET_UPVAL:
        return frozenset({args[1]})

    if op == IROp.GET_GLOBAL:
        return frozenset()

    if op == IROp.SET_GLOBAL:
        return frozenset({args[1]})

    if op == IROp.NEW_TABLE:
        return frozenset()

    if op == IROp.GET_TABLE:
        return frozenset({args[0], args[1]})

    if op == IROp.SET_TABLE:
        return frozenset({args[0], args[1], args[2]})

    if op == IROp.APPEND_ARRAY:
        return frozenset({args[0], args[2]})

    if op == IROp.BINARY_OP:
        return frozenset({args[1], args[2]})

    if op == IROp.UNARY_OP:
        return frozenset({args[1]})

    if op == IROp.CLOSURE:
        return frozenset()

    if op == IROp.CALL:
        fn_slot = args[0]
        arg_slots = args[1]
        used = {fn_slot}
        used.update(arg_slots)
        return frozenset(used)

    if op == IROp.VARARG:
        return frozenset()

    if op == IROp.UNPACK_TUPLE:
        if args:
            return frozenset({args[0]})
        return frozenset()

    if op == IROp.PREP_ITER:
        return frozenset({args[0], args[1], args[2]})

    if op == IROp.BRANCH:
        return frozenset({args[0]})

    if op == IROp.JUMP:
        return frozenset()

    if op == IROp.RETURN:
        slots_tuple = args[0]
        return frozenset(slots_tuple)

    return frozenset()


class LivenessAnalysis:
    def compute(self, proto: IRFunctionProto) -> dict[int, tuple[frozenset[int], frozenset[int]]]:
        total = proto.total_slots
        block_map = {b.block_id: b for b in proto.blocks}

        use_def: dict[int, tuple[frozenset[int], frozenset[int]]] = {}
        for blk in proto.blocks:
            use: set[int] = set()
            defd: set[int] = set()
            for inst in blk.instructions:
                for s in _inst_uses(inst):
                    if s not in defd:
                        use.add(s)
                for s in _inst_defs(inst, total):
                    defd.add(s)
            use_def[blk.block_id] = (frozenset(use), frozenset(defd))

        live_in: dict[int, frozenset[int]] = {b.block_id: frozenset() for b in proto.blocks}
        live_out: dict[int, frozenset[int]] = {b.block_id: frozenset() for b in proto.blocks}

        changed = True
        while changed:
            changed = False
            for blk in reversed(proto.blocks):
                bid = blk.block_id
                new_out: set[int] = set()
                for succ_id in blk.successors:
                    if succ_id in live_in:
                        new_out.update(live_in[succ_id])
                new_out_fs = frozenset(new_out)
                use, defd = use_def[bid]
                new_in = use | (new_out_fs - defd)
                if new_in != live_in[bid] or new_out_fs != live_out[bid]:
                    live_in[bid] = new_in
                    live_out[bid] = new_out_fs
                    changed = True

        return {bid: (live_in[bid], live_out[bid]) for bid in live_in}


def _reverse_post_order(proto: IRFunctionProto) -> list[int]:
    if not proto.blocks:
        return []
    visited: set[int] = set()
    post: list[int] = []
    block_map = {b.block_id: b for b in proto.blocks}

    def dfs(bid: int) -> None:
        if bid in visited:
            return
        visited.add(bid)
        blk = block_map.get(bid)
        if blk:
            for s in blk.successors:
                dfs(s)
        post.append(bid)

    dfs(proto.blocks[0].block_id)
    return list(reversed(post))


class DominatorTree:
    def compute(self, proto: IRFunctionProto) -> dict[int, int | None]:
        if not proto.blocks:
            return {}

        rpo = _reverse_post_order(proto)
        if not rpo:
            return {}

        rpo_index = {bid: i for i, bid in enumerate(rpo)}
        entry = rpo[0]

        idom: dict[int, int] = {entry: entry}

        def intersect(b1: int, b2: int) -> int:
            finger1, finger2 = b1, b2
            while finger1 != finger2:
                while rpo_index.get(finger1, -1) > rpo_index.get(finger2, -1):
                    finger1 = idom[finger1]
                while rpo_index.get(finger2, -1) > rpo_index.get(finger1, -1):
                    finger2 = idom[finger2]
            return finger1

        block_map = {b.block_id: b for b in proto.blocks}
        pred_map: dict[int, list[int]] = {b.block_id: list(b.predecessors) for b in proto.blocks}

        changed = True
        while changed:
            changed = False
            for bid in rpo[1:]:
                preds = [p for p in pred_map.get(bid, []) if p in idom]
                if not preds:
                    continue
                new_idom = preds[0]
                for p in preds[1:]:
                    new_idom = intersect(p, new_idom)
                if idom.get(bid) != new_idom:
                    idom[bid] = new_idom
                    changed = True

        return {bid: (None if bid == entry else idom.get(bid)) for bid in rpo}


@dataclass(frozen=True)
class ConstantLattice:
    is_const: bool
    value: Any = None
    value_kind: str = ""


BOTTOM = ConstantLattice(False)
NIL_CONST = ConstantLattice(True, None, "NIL")


def _make_const(kind: IRConstantKind, value: Any) -> ConstantLattice:
    if kind == IRConstantKind.NIL:
        return NIL_CONST
    if kind == IRConstantKind.BOOL:
        return ConstantLattice(True, bool(value), "BOOL")
    if kind == IRConstantKind.NUMBER:
        return ConstantLattice(True, float(value), "NUMBER")
    if kind == IRConstantKind.STRING:
        return ConstantLattice(True, str(value), "STRING")
    return BOTTOM


def _meet(a: ConstantLattice, b: ConstantLattice) -> ConstantLattice:
    if not a.is_const or not b.is_const:
        return BOTTOM
    if a.value_kind != b.value_kind:
        return BOTTOM
    if a.value_kind == "NIL":
        return NIL_CONST
    if a.value == b.value:
        return a
    return BOTTOM


class ConstantPropAnalysis:
    def compute(self, proto: IRFunctionProto) -> dict[tuple[int, int], ConstantLattice]:
        block_map = {b.block_id: b for b in proto.blocks}
        entry_state: dict[int, dict[int, ConstantLattice]] = {b.block_id: {} for b in proto.blocks}

        worklist = deque([proto.blocks[0].block_id] if proto.blocks else [])
        visited: set[int] = set()

        while worklist:
            bid = worklist.popleft()
            blk = block_map.get(bid)
            if blk is None:
                continue

            in_state = dict(entry_state[bid])
            cur = dict(in_state)

            for inst in blk.instructions:
                op = inst.op
                dst = inst.dst
                if op == IROp.LOAD_CONST and dst is not None:
                    if 0 <= inst.args[0] < len(proto.constants):
                        c = proto.constants[inst.args[0]]
                        cur[dst] = _make_const(c.kind, c.value)
                    else:
                        cur[dst] = BOTTOM
                elif op == IROp.MOVE and dst is not None:
                    src = inst.args[0]
                    cur[dst] = cur.get(src, BOTTOM)
                elif dst is not None:
                    defs = _inst_defs(inst, proto.total_slots)
                    for d in defs:
                        cur[d] = BOTTOM

            for succ_id in blk.successors:
                old = entry_state.get(succ_id, {})
                if succ_id not in visited:
                    entry_state[succ_id] = dict(cur)
                    worklist.append(succ_id)
                    visited.add(succ_id)
                else:
                    merged: dict[int, ConstantLattice] = {}
                    all_slots = set(old.keys()) | set(cur.keys())
                    changed = False
                    for s in all_slots:
                        a = old.get(s, BOTTOM)
                        b = cur.get(s, BOTTOM)
                        m = _meet(a, b)
                        merged[s] = m
                        if m != a:
                            changed = True
                    if changed:
                        entry_state[succ_id] = merged
                        worklist.append(succ_id)

        result: dict[tuple[int, int], ConstantLattice] = {}
        for bid, state in entry_state.items():
            for slot, lat in state.items():
                result[(bid, slot)] = lat
        return result


from wraithbyte.compiler.analysis.types import WraithTypeInferencePass, normalize_luau_type

__all__ = [
    "FunctionMetrics",
    "FunctionClassifier",
    "LivenessAnalysis",
    "DominatorTree",
    "ConstantLattice",
    "ConstantPropAnalysis",
    "WraithTypeInferencePass",
    "normalize_luau_type",
    "BOTTOM",
    "NIL_CONST",
]
