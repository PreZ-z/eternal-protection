from wraithbyte.compiler.ir import IRConstantKind, IRFunctionProto, IRInstruction, IROp
from wraithbyte.virtualization.vm_b.bytecode import (
    VMBConstant,
    VMBInstruction,
    VMBOp,
    VMBPrototype,
    VMB_TAG_BOOL_F,
    VMB_TAG_BOOL_T,
    VMB_TAG_F64_BE,
    VMB_TAG_NIL,
    VMB_TAG_UTF8,
)


BIN_OP_TO_VMB: dict[str, VMBOp] = {
    "ADD": VMBOp.B_ADD,
    "SUB": VMBOp.B_SUB,
    "MUL": VMBOp.B_MUL,
    "DIV": VMBOp.B_DIV,
    "IDIV": VMBOp.B_IDIV,
    "MOD": VMBOp.B_MOD,
    "POW": VMBOp.B_POW,
    "CONCAT": VMBOp.B_CONCAT,
    "EQ": VMBOp.B_EQ,
    "NE": VMBOp.B_NE,
    "LT": VMBOp.B_LT,
    "LE": VMBOp.B_LE,
    "GT": VMBOp.B_GT,
    "GE": VMBOp.B_GE,
}


UN_OP_TO_VMB: dict[str, VMBOp] = {
    "NEG": VMBOp.B_NEG,
    "NOT": VMBOp.B_NOT,
    "LEN": VMBOp.B_LEN,
}


class VMBCompilerBackend:
    def __init__(self, enable_superinstructions: bool = True) -> None:
        self.enable_superinstructions = enable_superinstructions

    def compile_prototype(self, ir_proto: IRFunctionProto) -> VMBPrototype:
        constants: list[VMBConstant] = []
        for c in ir_proto.constants:
            if c.kind == IRConstantKind.NIL:
                constants.append(VMBConstant(tag=VMB_TAG_NIL))
            elif c.kind == IRConstantKind.BOOL:
                constants.append(VMBConstant(tag=VMB_TAG_BOOL_T if c.value else VMB_TAG_BOOL_F, value=bool(c.value)))
            elif c.kind == IRConstantKind.NUMBER:
                constants.append(VMBConstant(tag=VMB_TAG_F64_BE, value=float(c.value)))
            elif c.kind == IRConstantKind.STRING:
                constants.append(VMBConstant(tag=VMB_TAG_UTF8, value=str(c.value)))

        pending: list[tuple[VMBOp, tuple[int, ...], int | None]] = []
        block_start_ip: dict[int, int] = {}

        for blk in ir_proto.blocks:
            block_start_ip[blk.block_id] = len(pending) + 1
            for inst in blk.instructions:
                self._lower_instruction(inst, pending, ir_proto.constants)

        final_insts: list[VMBInstruction] = []
        for op, operands, target_blk in pending:
            if target_blk is not None:
                resolved_ip = block_start_ip[target_blk]
                final_insts.append(VMBInstruction(op=op, operands=(resolved_ip,)))
            else:
                final_insts.append(VMBInstruction(op=op, operands=operands))

        upvalues = tuple((0x01 if u.in_stack else 0x02, u.parent_slot) for u in ir_proto.upvalues)
        num_locals = max(1, ir_proto.total_slots)
        max_stack = self._compute_max_stack_depth(final_insts)

        return VMBPrototype(
            proto_id=ir_proto.func_id,
            debug_name=ir_proto.debug_name,
            num_params=ir_proto.num_params,
            is_vararg=ir_proto.is_vararg,
            num_locals=num_locals,
            max_stack_depth=max_stack,
            constants=constants,
            upvalues=upvalues,
            captured_locals=ir_proto.captured_locals,
            instructions=final_insts,
        )

    def _lower_instruction(
        self,
        inst: IRInstruction,
        out: list[tuple[VMBOp, tuple[int, ...], int | None]],
        ir_consts: list,
    ) -> None:
        op = inst.op
        dst = inst.dst if inst.dst is not None else 0

        if op == IROp.LOAD_CONST:
            (k_idx,) = inst.args
            c = ir_consts[k_idx]
            if c.kind == IRConstantKind.NIL:
                out.append((VMBOp.B_PUSHNIL, (), None))
                out.append((VMBOp.B_STOREL, (dst,), None))
            elif c.kind == IRConstantKind.BOOL:
                out.append((VMBOp.B_PUSHTRUE if c.value else VMBOp.B_PUSHFALSE, (), None))
                out.append((VMBOp.B_STOREL, (dst,), None))
            elif self.enable_superinstructions:
                out.append((VMBOp.B_LOADK_STOREL, (k_idx, dst), None))
            else:
                out.append((VMBOp.B_PUSHK, (k_idx,), None))
                out.append((VMBOp.B_STOREL, (dst,), None))

        elif op == IROp.MOVE:
            (src,) = inst.args
            if dst != src:
                out.append((VMBOp.B_LOADL, (src,), None))
                out.append((VMBOp.B_STOREL, (dst,), None))

        elif op == IROp.BOX_CELL:
            (slot,) = inst.args
            out.append((VMBOp.B_BOXCELL, (slot,), None))

        elif op == IROp.GET_CELL:
            (slot,) = inst.args
            out.append((VMBOp.B_LOADCELL, (slot,), None))
            out.append((VMBOp.B_STOREL, (dst,), None))

        elif op == IROp.SET_CELL:
            slot, src = inst.args
            out.append((VMBOp.B_LOADL, (src,), None))
            out.append((VMBOp.B_STORECELL, (slot,), None))

        elif op == IROp.GET_UPVAL:
            (u_idx,) = inst.args
            out.append((VMBOp.B_LOADUP, (u_idx,), None))
            out.append((VMBOp.B_STOREL, (dst,), None))

        elif op == IROp.SET_UPVAL:
            u_idx, src = inst.args
            out.append((VMBOp.B_LOADL, (src,), None))
            out.append((VMBOp.B_STOREUP, (u_idx,), None))

        elif op == IROp.GET_GLOBAL:
            (k_idx,) = inst.args
            out.append((VMBOp.B_LOADENV, (k_idx,), None))
            out.append((VMBOp.B_STOREL, (dst,), None))

        elif op == IROp.SET_GLOBAL:
            k_idx, src = inst.args
            out.append((VMBOp.B_LOADL, (src,), None))
            out.append((VMBOp.B_STOREENV, (k_idx,), None))

        elif op == IROp.NEW_TABLE:
            arr_h, hash_h = inst.args
            out.append((VMBOp.B_NEWTBL, (max(0, arr_h), max(0, hash_h)), None))
            out.append((VMBOp.B_STOREL, (dst,), None))

        elif op == IROp.GET_TABLE:
            tbl, key = inst.args
            out.append((VMBOp.B_LOADL, (tbl,), None))
            out.append((VMBOp.B_LOADL, (key,), None))
            out.append((VMBOp.B_GETTBL, (), None))
            out.append((VMBOp.B_STOREL, (dst,), None))

        elif op == IROp.SET_TABLE:
            tbl, key, val = inst.args
            out.append((VMBOp.B_LOADL, (tbl,), None))
            out.append((VMBOp.B_LOADL, (key,), None))
            out.append((VMBOp.B_LOADL, (val,), None))
            out.append((VMBOp.B_SETTBL, (), None))

        elif op == IROp.APPEND_ARRAY:
            tbl, start_idx, val, expand_multret = inst.args
            out.append((VMBOp.B_LOADL, (tbl,), None))
            out.append((VMBOp.B_LOADL, (val,), None))
            out.append((VMBOp.B_APPARR, (start_idx, 1 if expand_multret else 0), None))

        elif op == IROp.BINARY_OP:
            bin_code, lhs, rhs = inst.args
            if self.enable_superinstructions:
                out.append((VMBOp.B_LOAD2, (lhs, rhs), None))
                if bin_code == "ADD":
                    out.append((VMBOp.B_ADD_STOREL, (dst,), None))
                elif bin_code == "SUB":
                    out.append((VMBOp.B_SUB_STOREL, (dst,), None))
                elif bin_code == "MUL":
                    out.append((VMBOp.B_MUL_STOREL, (dst,), None))
                elif bin_code == "DIV":
                    out.append((VMBOp.B_DIV_STOREL, (dst,), None))
                elif bin_code == "MOD":
                    out.append((VMBOp.B_MOD_STOREL, (dst,), None))
                elif bin_code == "POW":
                    out.append((VMBOp.B_POW_STOREL, (dst,), None))
                elif bin_code == "CONCAT":
                    out.append((VMBOp.B_CONCAT_STOREL, (dst,), None))
                else:
                    out.append((BIN_OP_TO_VMB[bin_code], (), None))
                    out.append((VMBOp.B_STOREL, (dst,), None))
            else:
                out.append((VMBOp.B_LOADL, (lhs,), None))
                out.append((VMBOp.B_LOADL, (rhs,), None))
                out.append((BIN_OP_TO_VMB[bin_code], (), None))
                out.append((VMBOp.B_STOREL, (dst,), None))

        elif op == IROp.UNARY_OP:
            un_code, operand = inst.args
            if self.enable_superinstructions and un_code in ("NEG", "NOT", "LEN"):
                unary_map = {
                    "NEG": VMBOp.B_NEG_STOREL,
                    "NOT": VMBOp.B_NOT_STOREL,
                    "LEN": VMBOp.B_LEN_STOREL,
                }
                out.append((unary_map[un_code], (operand, dst), None))
            else:
                out.append((VMBOp.B_LOADL, (operand,), None))
                out.append((UN_OP_TO_VMB[un_code], (), None))
                out.append((VMBOp.B_STOREL, (dst,), None))

        elif op == IROp.CLOSURE:
            (child_fid,) = inst.args
            out.append((VMBOp.B_CLOSURE, (child_fid,), None))
            out.append((VMBOp.B_STOREL, (dst,), None))

        elif op == IROp.CALL:
            fn_slot, arg_slots, last_multret, num_results = inst.args
            out.append((VMBOp.B_LOADL, (fn_slot,), None))
            for a_slot in arg_slots:
                out.append((VMBOp.B_LOADL, (a_slot,), None))
            arg_desc = (len(arg_slots) << 1) | (1 if last_multret else 0)
            res_desc = 0xFFFF if num_results == -1 else max(0, num_results)
            out.append((VMBOp.B_CALL, (arg_desc, res_desc), None))
            if num_results == -1:
                out.append((VMBOp.B_STOREL, (dst,), None))
            elif num_results > 0:
                for ri in range(num_results - 1, -1, -1):
                    out.append((VMBOp.B_STOREL, (dst + ri,), None))

        elif op == IROp.VARARG:
            (num_results,) = inst.args
            res_desc = 0xFFFF if num_results == -1 else max(0, num_results)
            out.append((VMBOp.B_VARARG, (res_desc,), None))
            if num_results == -1:
                out.append((VMBOp.B_STOREL, (dst,), None))
            elif num_results > 0:
                for ri in range(num_results - 1, -1, -1):
                    out.append((VMBOp.B_STOREL, (dst + ri,), None))

        elif op == IROp.PREP_ITER:
            s0, s1, s2 = inst.args
            out.append((VMBOp.B_LOADL, (s0,), None))
            out.append((VMBOp.B_LOADL, (s1,), None))
            out.append((VMBOp.B_LOADL, (s2,), None))
            out.append((VMBOp.B_PREPITER, (), None))
            out.append((VMBOp.B_STOREL, (dst + 2,), None))
            out.append((VMBOp.B_STOREL, (dst + 1,), None))
            out.append((VMBOp.B_STOREL, (dst,), None))

        elif op == IROp.JUMP:
            (target_id,) = inst.args
            out.append((VMBOp.B_JMP, (0,), target_id))

        elif op == IROp.BRANCH:
            cond_slot, t_id, f_id = inst.args
            out.append((VMBOp.B_LOADL, (cond_slot,), None))
            out.append((VMBOp.B_JMPT, (0,), t_id))
            out.append((VMBOp.B_JMP, (0,), f_id))

        elif op == IROp.RETURN:
            ret_slots, last_multret = inst.args
            for r_slot in ret_slots:
                out.append((VMBOp.B_LOADL, (r_slot,), None))
            out.append((VMBOp.B_RET, (len(ret_slots), 1 if last_multret else 0), None))

    def _compute_max_stack_depth(self, insts: list[VMBInstruction]) -> int:
        cur = 0
        peak = 1
        for inst in insts:
            op = inst.op
            if op in (
                VMBOp.B_PUSHK,
                VMBOp.B_PUSHNIL,
                VMBOp.B_PUSHTRUE,
                VMBOp.B_PUSHFALSE,
                VMBOp.B_DUP,
                VMBOp.B_LOADL,
                VMBOp.B_LOADCELL,
                VMBOp.B_LOADUP,
                VMBOp.B_LOADENV,
                VMBOp.B_NEWTBL,
                VMBOp.B_CLOSURE,
            ):
                cur += 1
            elif op in (
                VMBOp.B_POP,
                VMBOp.B_STOREL,
                VMBOp.B_STORECELL,
                VMBOp.B_STOREUP,
                VMBOp.B_STOREENV,
                VMBOp.B_GETTBL,
                VMBOp.B_ADD,
                VMBOp.B_SUB,
                VMBOp.B_MUL,
                VMBOp.B_DIV,
                VMBOp.B_IDIV,
                VMBOp.B_MOD,
                VMBOp.B_POW,
                VMBOp.B_CONCAT,
                VMBOp.B_EQ,
                VMBOp.B_NE,
                VMBOp.B_LT,
                VMBOp.B_LE,
                VMBOp.B_GT,
                VMBOp.B_GE,
                VMBOp.B_JMPT,
                VMBOp.B_JMPF,
            ):
                cur = max(0, cur - 1)
            elif op in (VMBOp.B_APPARR, VMBOp.B_ADD_STOREL, VMBOp.B_SUB_STOREL, VMBOp.B_MUL_STOREL):
                cur = max(0, cur - 2)
            elif op == VMBOp.B_LOAD2:
                cur += 2
            elif op == VMBOp.B_SETTBL:
                cur = max(0, cur - 3)
            elif op == VMBOp.B_CALL:
                nargs = inst.operands[0] >> 1
                res_enc = inst.operands[1]
                nres = 1 if res_enc == 0xFFFF else res_enc
                cur = max(0, cur - (1 + nargs)) + nres
            elif op == VMBOp.B_VARARG:
                res_enc = inst.operands[0]
                nres = 1 if res_enc == 0xFFFF else res_enc
                cur += nres
            elif op == VMBOp.B_RET:
                cur = 0
            if cur > peak:
                peak = cur
        return peak
