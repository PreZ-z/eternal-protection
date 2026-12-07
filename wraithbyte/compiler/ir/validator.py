from wraithbyte.compiler.diagnostics import DiagnosticBag
from wraithbyte.compiler.ir.nodes import (
    IRConstantKind,
    IRFunctionProto,
    IRInstruction,
    IRModule,
    IROp,
    TERMINATOR_OPS,
)


class IRValidationError(Exception):
    pass


class WraithIRValidator:
    def __init__(self, diagnostics: DiagnosticBag | None = None) -> None:
        self.diagnostics = diagnostics if diagnostics is not None else DiagnosticBag()

    def validate(self, module: IRModule) -> None:
        if not module.functions:
            raise IRValidationError("IRModule contains no function prototypes")

        known_func_ids = {f.func_id for f in module.functions}
        if module.entry_func_id not in known_func_ids:
            raise IRValidationError(f"Entry func_id {module.entry_func_id} does not exist in IRModule")

        for proto in module.functions:
            self._validate_proto(proto, known_func_ids)

    def _validate_proto(self, proto: IRFunctionProto, known_func_ids: set[int]) -> None:
        if not proto.blocks:
            raise IRValidationError(f"Function {proto.func_id} ({proto.debug_name}) has no basic blocks")

        if proto.blocks[0].block_id != 0:
            raise IRValidationError(f"Function {proto.func_id} entry block must have block_id 0")

        max_slots = proto.total_slots
        num_consts = len(proto.constants)
        num_upvals = len(proto.upvalues)
        block_ids = {b.block_id for b in proto.blocks}

        for cap in proto.captured_locals:
            if not (0 <= cap < proto.num_locals):
                raise IRValidationError(f"Captured local {cap} out of local bounds in function {proto.func_id}")

        for child_id in proto.child_protos:
            if child_id not in known_func_ids:
                raise IRValidationError(f"Unknown child prototype {child_id} referenced in function {proto.func_id}")

        for blk in proto.blocks:
            if not blk.instructions:
                raise IRValidationError(f"Basic block {blk.block_id} in function {proto.func_id} is empty")

            for idx, inst in enumerate(blk.instructions):
                is_last = idx == len(blk.instructions) - 1
                if is_last and inst.op not in TERMINATOR_OPS:
                    raise IRValidationError(
                        f"Basic block {blk.block_id} in function {proto.func_id} does not end with a terminator"
                    )
                if not is_last and inst.op in TERMINATOR_OPS:
                    raise IRValidationError(
                        f"Terminator instruction {inst.op} found in middle of basic block {blk.block_id}"
                    )
                self._validate_instruction(
                    proto=proto,
                    inst=inst,
                    max_slots=max_slots,
                    num_consts=num_consts,
                    num_upvals=num_upvals,
                    block_ids=block_ids,
                    known_func_ids=known_func_ids,
                )

    def _check_slot(self, slot: int, max_slots: int, proto: IRFunctionProto, context: str) -> None:
        if not isinstance(slot, int) or not (0 <= slot < max_slots):
            raise IRValidationError(
                f"Invalid virtual slot {slot} (max {max_slots}) in {context} of function {proto.func_id}"
            )

    def _validate_instruction(
        self,
        proto: IRFunctionProto,
        inst: IRInstruction,
        max_slots: int,
        num_consts: int,
        num_upvals: int,
        block_ids: set[int],
        known_func_ids: set[int],
    ) -> None:
        op = inst.op
        if inst.dst is not None:
            self._check_slot(inst.dst, max_slots, proto, f"{op}.dst")

        if op == IROp.LOAD_CONST:
            (c_idx,) = inst.args
            if not (0 <= c_idx < num_consts):
                raise IRValidationError(f"Constant index {c_idx} out of bounds in LOAD_CONST")

        elif op == IROp.MOVE:
            (src,) = inst.args
            self._check_slot(src, max_slots, proto, "MOVE.src")

        elif op == IROp.BOX_CELL:
            (slot,) = inst.args
            self._check_slot(slot, proto.num_locals, proto, "BOX_CELL.slot")

        elif op == IROp.GET_CELL:
            (slot,) = inst.args
            self._check_slot(slot, proto.num_locals, proto, "GET_CELL.slot")

        elif op == IROp.SET_CELL:
            slot, src = inst.args
            self._check_slot(slot, proto.num_locals, proto, "SET_CELL.slot")
            self._check_slot(src, max_slots, proto, "SET_CELL.src")

        elif op == IROp.CLOSE_SCOPE:
            (slots_tup,) = inst.args
            for s in slots_tup:
                self._check_slot(s, max_slots, proto, "CLOSE_SCOPE.slot")

        elif op == IROp.ENV_GUARD:
            (g_seed,) = inst.args
            if not isinstance(g_seed, int):
                raise IRValidationError("ENV_GUARD requires integer guard seed")

        elif op == IROp.GET_UPVAL:
            (u_idx,) = inst.args
            if not (0 <= u_idx < num_upvals):
                raise IRValidationError(f"Upvalue index {u_idx} out of bounds in GET_UPVAL")

        elif op == IROp.SET_UPVAL:
            u_idx, src = inst.args
            if not (0 <= u_idx < num_upvals):
                raise IRValidationError(f"Upvalue index {u_idx} out of bounds in SET_UPVAL")
            self._check_slot(src, max_slots, proto, "SET_UPVAL.src")

        elif op == IROp.GET_GLOBAL:
            (c_idx,) = inst.args
            if not (0 <= c_idx < num_consts) or proto.constants[c_idx].kind != IRConstantKind.STRING:
                raise IRValidationError(f"GET_GLOBAL requires valid STRING constant index (got {c_idx})")

        elif op == IROp.SET_GLOBAL:
            c_idx, src = inst.args
            if not (0 <= c_idx < num_consts) or proto.constants[c_idx].kind != IRConstantKind.STRING:
                raise IRValidationError(f"SET_GLOBAL requires valid STRING constant index (got {c_idx})")
            self._check_slot(src, max_slots, proto, "SET_GLOBAL.src")

        elif op == IROp.NEW_TABLE:
            arr_h, hash_h = inst.args
            if arr_h < 0 or hash_h < 0:
                raise IRValidationError("NEW_TABLE size hints must be non-negative")

        elif op == IROp.GET_TABLE:
            tbl, key = inst.args
            self._check_slot(tbl, max_slots, proto, "GET_TABLE.tbl")
            self._check_slot(key, max_slots, proto, "GET_TABLE.key")

        elif op == IROp.SET_TABLE:
            tbl, key, val = inst.args
            self._check_slot(tbl, max_slots, proto, "SET_TABLE.tbl")
            self._check_slot(key, max_slots, proto, "SET_TABLE.key")
            self._check_slot(val, max_slots, proto, "SET_TABLE.val")

        elif op == IROp.APPEND_ARRAY:
            tbl, start_idx, val, _ = inst.args
            self._check_slot(tbl, max_slots, proto, "APPEND_ARRAY.tbl")
            self._check_slot(val, max_slots, proto, "APPEND_ARRAY.val")
            if start_idx < 1:
                raise IRValidationError("APPEND_ARRAY start_idx must be >= 1")

        elif op == IROp.BINARY_OP:
            _, lhs, rhs = inst.args
            self._check_slot(lhs, max_slots, proto, "BINARY_OP.lhs")
            self._check_slot(rhs, max_slots, proto, "BINARY_OP.rhs")

        elif op == IROp.UNARY_OP:
            _, operand = inst.args
            self._check_slot(operand, max_slots, proto, "UNARY_OP.operand")

        elif op == IROp.CLOSURE:
            (child_fid,) = inst.args
            if child_fid not in known_func_ids or child_fid not in proto.child_protos:
                raise IRValidationError(f"CLOSURE references unregistered child function {child_fid}")

        elif op == IROp.CALL:
            fn_slot, arg_slots, _, num_results = inst.args
            self._check_slot(fn_slot, max_slots, proto, "CALL.fn")
            for a in arg_slots:
                self._check_slot(a, max_slots, proto, "CALL.arg")
            if num_results > 0:
                assert inst.dst is not None
                for r_off in range(num_results):
                    self._check_slot(inst.dst + r_off, max_slots, proto, "CALL.result")

        elif op == IROp.VARARG:
            if not proto.is_vararg:
                raise IRValidationError(f"VARARG instruction in non-variadic function {proto.func_id}")
            (num_results,) = inst.args
            if num_results > 0:
                assert inst.dst is not None
                for r_off in range(num_results):
                    self._check_slot(inst.dst + r_off, max_slots, proto, "VARARG.result")

        elif op == IROp.PREP_ITER:
            assert inst.dst is not None
            for off in range(3):
                self._check_slot(inst.dst + off, max_slots, proto, "PREP_ITER.dst")
            for s in inst.args:
                self._check_slot(s, max_slots, proto, "PREP_ITER.src")

        elif op == IROp.JUMP:
            (target_id,) = inst.args
            if target_id not in block_ids:
                raise IRValidationError(f"JUMP target block {target_id} does not exist")

        elif op == IROp.BRANCH:
            cond_slot, t_id, f_id = inst.args
            self._check_slot(cond_slot, max_slots, proto, "BRANCH.cond")
            if t_id not in block_ids or f_id not in block_ids:
                raise IRValidationError(f"BRANCH target blocks ({t_id}, {f_id}) invalid")

        elif op == IROp.RETURN:
            ret_slots, _ = inst.args
            for r in ret_slots:
                self._check_slot(r, max_slots, proto, "RETURN.slot")
