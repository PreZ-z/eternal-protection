from wraithbyte.compiler.ir import IRConstantKind, IRFunctionProto, IRInstruction, IROp
from wraithbyte.virtualization.vm_a.bytecode import (
    VMACallDescriptor,
    VMAConstant,
    VMAInstruction,
    VMAOp,
    VMAPrototype,
    VMA_TAG_F64,
    VMA_TAG_FALSE,
    VMA_TAG_NIL,
    VMA_TAG_STR,
    VMA_TAG_TRUE,
)


BIN_OP_TO_VMA: dict[str, VMAOp] = {
    "ADD": VMAOp.A_ADD,
    "SUB": VMAOp.A_SUB,
    "MUL": VMAOp.A_MUL,
    "DIV": VMAOp.A_DIV,
    "IDIV": VMAOp.A_IDIV,
    "MOD": VMAOp.A_MOD,
    "POW": VMAOp.A_POW,
    "CONCAT": VMAOp.A_CONCAT,
    "EQ": VMAOp.A_EQ,
    "NE": VMAOp.A_NE,
    "LT": VMAOp.A_LT,
    "LE": VMAOp.A_LE,
    "GT": VMAOp.A_GT,
    "GE": VMAOp.A_GE,
}


UN_OP_TO_VMA: dict[str, VMAOp] = {
    "NEG": VMAOp.A_NEG,
    "NOT": VMAOp.A_NOT,
    "LEN": VMAOp.A_LEN,
}


class VMACompilerBackend:
    def __init__(self, enable_superinstructions: bool = True) -> None:
        self.enable_superinstructions = enable_superinstructions

    def compile_prototype(self, ir_proto: IRFunctionProto) -> VMAPrototype:
        constants: list[VMAConstant] = []
        for c in ir_proto.constants:
            if c.kind == IRConstantKind.NIL:
                constants.append(VMAConstant(tag=VMA_TAG_NIL))
            elif c.kind == IRConstantKind.BOOL:
                constants.append(VMAConstant(tag=VMA_TAG_TRUE if c.value else VMA_TAG_FALSE, value=bool(c.value)))
            elif c.kind == IRConstantKind.NUMBER:
                constants.append(VMAConstant(tag=VMA_TAG_F64, value=float(c.value)))
            elif c.kind == IRConstantKind.STRING:
                constants.append(VMAConstant(tag=VMA_TAG_STR, value=str(c.value)))

        call_descs: list[VMACallDescriptor] = []
        raw_insts: list[tuple[VMAOp, int, int, int, int | None]] = []
        block_start_pc: dict[int, int] = {}

        for blk in ir_proto.blocks:
            block_start_pc[blk.block_id] = len(raw_insts) + 1
            blk_insts = blk.instructions
            idx = 0
            n_blk = len(blk_insts)
            while idx < n_blk:
                if self.enable_superinstructions and idx + 2 < n_blk:
                    if self._try_fuse_triple(blk_insts[idx], blk_insts[idx + 1], blk_insts[idx + 2], raw_insts):
                        idx += 3
                        continue
                if self.enable_superinstructions and idx + 1 < n_blk:
                    if self._try_fuse_pair(blk_insts[idx], blk_insts[idx + 1], raw_insts, ir_consts=ir_proto.constants):
                        idx += 2
                        continue
                self._lower_instruction(blk_insts[idx], raw_insts, call_descs)
                idx += 1

        final_insts: list[VMAInstruction] = []
        for op, a, b, c, target_blk in raw_insts:
            if target_blk is not None:
                resolved_pc = block_start_pc[target_blk]
                final_insts.append(VMAInstruction(op=op, a=a, b=resolved_pc, c=c))
            else:
                final_insts.append(VMAInstruction(op=op, a=a, b=b, c=c))

        upvalues = tuple((1 if u.in_stack else 0, u.parent_slot) for u in ir_proto.upvalues)
        max_regs = max(1, ir_proto.total_slots)

        return VMAPrototype(
            proto_id=ir_proto.func_id,
            debug_name=ir_proto.debug_name,
            num_params=ir_proto.num_params,
            is_vararg=ir_proto.is_vararg,
            max_regs=max_regs,
            upvalues=upvalues,
            captured_locals=ir_proto.captured_locals,
            constants=constants,
            call_descriptors=call_descs,
            instructions=final_insts,
        )

    def _try_fuse_triple(
        self,
        i1: IRInstruction,
        i2: IRInstruction,
        i3: IRInstruction,
        out: list[tuple[VMAOp, int, int, int, int | None]],
    ) -> bool:
        if i1.op == IROp.BINARY_OP and i2.op == IROp.MOVE and i3.op == IROp.BINARY_OP:
            op1, l1, r1 = i1.args
            (src_m,) = i2.args
            op3, l3, r3 = i3.args
            t1 = i1.dst
            t2 = i2.dst
            dst3 = i3.dst
            if (
                t1 is not None
                and t2 is not None
                and dst3 is not None
                and op1 == "MUL"
                and l3 == t1
                and r3 == t2
            ):
                if op3 == "ADD":
                    out.append((VMAOp.A_MOVE, t2, src_m, 0, None))
                    out.append((VMAOp.A_MOVE, dst3, l1, 0, None))
                    out.append((VMAOp.A_FMA, dst3, r1, t2, None))
                    return True
                if op3 == "SUB":
                    out.append((VMAOp.A_MOVE, t2, src_m, 0, None))
                    out.append((VMAOp.A_MOVE, dst3, l1, 0, None))
                    out.append((VMAOp.A_FMS, dst3, r1, t2, None))
                    return True
        return False

    def _try_fuse_pair(
        self,
        i1: IRInstruction,
        i2: IRInstruction,
        out: list[tuple[VMAOp, int, int, int, int | None]],
        ir_consts=None,
    ) -> bool:
        if i1.op == IROp.LOAD_CONST and i2.op == IROp.GET_TABLE:
            (k_idx,) = i1.args
            tbl, key_reg = i2.args
            t1 = i1.dst
            dst2 = i2.dst
            if t1 is not None and dst2 is not None and key_reg == t1 and tbl != t1:
                out.append((VMAOp.A_GETTBLK, dst2, tbl, k_idx, None))
                return True

        if i1.op == IROp.LOAD_CONST and i2.op == IROp.BINARY_OP:
            (k_idx,) = i1.args
            bin_code, lhs, rhs = i2.args
            t1 = i1.dst
            dst2 = i2.dst
            if t1 is not None and dst2 is not None:
                for src_reg, other in ((rhs, lhs), (lhs, rhs)):
                    if src_reg == t1 and other != t1:
                        cv = ir_consts[k_idx] if ir_consts and k_idx < len(ir_consts) else None
                        is_num = cv is not None and cv.kind == IRConstantKind.NUMBER
                        if bin_code == "ADD" and is_num and cv.value == 1.0:
                            out.append((VMAOp.A_INCR, dst2, other, 0, None))
                            return True
                        if bin_code == "ADD" and is_num and cv.value == -1.0:
                            out.append((VMAOp.A_DECR, dst2, other, 0, None))
                            return True
                        if bin_code == "ADD":
                            out.append((VMAOp.A_ADD_K, dst2, other, k_idx, None))
                            return True
                        if bin_code == "MUL":
                            out.append((VMAOp.A_MUL_K, dst2, other, k_idx, None))
                            return True
                        if bin_code == "EQ":
                            out.append((VMAOp.A_EQ_K, dst2, other, k_idx, None))
                            return True
                        if bin_code == "NE":
                            out.append((VMAOp.A_NEQ_K, dst2, other, k_idx, None))
                            return True
                        break

        return False

    def _register_call_desc(
        self,
        call_descs: list[VMACallDescriptor],
        arg_regs: tuple[int, ...],
        last_is_multret: bool,
        num_results: int,
    ) -> int:
        desc = VMACallDescriptor(
            arg_regs=tuple(arg_regs),
            last_is_multret=last_is_multret,
            num_results=num_results,
        )
        for idx, existing in enumerate(call_descs):
            if existing == desc:
                return idx
        idx = len(call_descs)
        call_descs.append(desc)
        return idx

    def _lower_instruction(
        self,
        inst: IRInstruction,
        out: list[tuple[VMAOp, int, int, int, int | None]],
        call_descs: list[VMACallDescriptor],
    ) -> None:
        op = inst.op
        dst = inst.dst or 0

        if op == IROp.LOAD_CONST:
            (k_idx,) = inst.args
            out.append((VMAOp.A_LOADK, dst, k_idx, 0, None))

        elif op == IROp.MOVE:
            (src,) = inst.args
            if dst != src:
                out.append((VMAOp.A_MOVE, dst, src, 0, None))

        elif op == IROp.BOX_CELL:
            (slot,) = inst.args
            out.append((VMAOp.A_BOXCELL, slot, 0, 0, None))

        elif op == IROp.GET_CELL:
            (slot,) = inst.args
            out.append((VMAOp.A_GETCELL, dst, slot, 0, None))

        elif op == IROp.SET_CELL:
            slot, src = inst.args
            out.append((VMAOp.A_SETCELL, slot, src, 0, None))

        elif op == IROp.GET_UPVAL:
            (u_idx,) = inst.args
            out.append((VMAOp.A_GETUPVAL, dst, u_idx, 0, None))

        elif op == IROp.SET_UPVAL:
            u_idx, src = inst.args
            out.append((VMAOp.A_SETUPVAL, u_idx, src, 0, None))

        elif op == IROp.GET_GLOBAL:
            (k_idx,) = inst.args
            out.append((VMAOp.A_GETENV, dst, k_idx, 0, None))

        elif op == IROp.SET_GLOBAL:
            k_idx, src = inst.args
            out.append((VMAOp.A_SETENV, src, k_idx, 0, None))

        elif op == IROp.NEW_TABLE:
            arr_h, hash_h = inst.args
            out.append((VMAOp.A_NEWTBL, dst, min(arr_h, 65535), min(hash_h, 65535), None))

        elif op == IROp.GET_TABLE:
            tbl, key = inst.args
            out.append((VMAOp.A_GETTBL, dst, tbl, key, None))

        elif op == IROp.SET_TABLE:
            tbl, key, val = inst.args
            out.append((VMAOp.A_SETTBL, tbl, key, val, None))

        elif op == IROp.APPEND_ARRAY:
            tbl, start_idx, val, expand_multret = inst.args
            packed_c = ((start_idx & 0x7FFF) << 1) | (1 if expand_multret else 0)
            out.append((VMAOp.A_APPARR, tbl, val, packed_c, None))

        elif op == IROp.BINARY_OP:
            bin_code, lhs, rhs = inst.args
            out.append((BIN_OP_TO_VMA[bin_code], dst, lhs, rhs, None))

        elif op == IROp.UNARY_OP:
            un_code, operand = inst.args
            out.append((UN_OP_TO_VMA[un_code], dst, operand, 0, None))

        elif op == IROp.CLOSURE:
            (child_fid,) = inst.args
            out.append((VMAOp.A_CLOSURE, dst, child_fid, 0, None))

        elif op == IROp.CALL:
            fn_slot, arg_slots, last_multret, num_results = inst.args
            cd_idx = self._register_call_desc(call_descs, arg_slots, last_multret, num_results)
            out.append((VMAOp.A_CALL, dst, fn_slot, cd_idx, None))

        elif op == IROp.VARARG:
            (num_results,) = inst.args
            enc_res = 0xFFFF if num_results == -1 else num_results
            out.append((VMAOp.A_VARARG, dst, enc_res, 0, None))

        elif op == IROp.PREP_ITER:
            s0, s1, s2 = inst.args
            cd_idx = self._register_call_desc(call_descs, (s0, s1, s2), False, 3)
            out.append((VMAOp.A_PREPITER, dst, cd_idx, 0, None))

        elif op == IROp.JUMP:
            (target_id,) = inst.args
            out.append((VMAOp.A_JMP, 0, 0, 0, target_id))

        elif op == IROp.BRANCH:
            cond_slot, t_id, f_id = inst.args
            out.append((VMAOp.A_JMPTRUE, cond_slot, 0, 0, t_id))
            out.append((VMAOp.A_JMP, 0, 0, 0, f_id))

        elif op == IROp.RETURN:
            ret_slots, last_multret = inst.args
            cd_idx = self._register_call_desc(call_descs, ret_slots, last_multret, 0)
            out.append((VMAOp.A_RET, 0, cd_idx, 1 if last_multret else 0, None))
