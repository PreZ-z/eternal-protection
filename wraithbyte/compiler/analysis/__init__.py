from dataclasses import dataclass

from wraithbyte.compiler.ir import IRFunctionProto, IRModule, IROp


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
