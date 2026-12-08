from collections import deque
from dataclasses import dataclass, replace

from wraithbyte.compiler.analysis import LivenessAnalysis
from wraithbyte.compiler.constpool import ConstPoolPermutationPlan, WraithConstantPoolPlanner
from wraithbyte.compiler.ir import (
    IRBasicBlock,
    IRConstantKind,
    IRFunctionProto,
    IRInstruction,
    IROp,
    IRValueType,
)
from wraithbyte.compiler.stackalloc import (
    StackAllocationPlan,
    WraithStackScheduler,
    _ordered_operand_slots,
)
from wraithbyte.diversification import WraithDRBG
from wraithbyte.virtualization.vm_a.ir import (
    compute_envguard_step_delta,
    compute_expected_live_guard_tag,
)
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


GENERIC_BIN_TO_VMB: dict[str, VMBOp] = {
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

NUMERIC_FAST_BIN_TO_VMB: dict[str, VMBOp] = {
    "ADD": VMBOp.B_ADD_NUM,
    "SUB": VMBOp.B_SUB_NUM,
    "MUL": VMBOp.B_MUL_NUM,
    "LT": VMBOp.B_LT_NUM,
    "LE": VMBOp.B_LE_NUM,
}

UN_OP_TO_VMB: dict[str, VMBOp] = {
    "NEG": VMBOp.B_NEG,
    "NOT": VMBOp.B_NOT,
    "LEN": VMBOp.B_LEN,
}

_PRIMITIVE_TYPES = frozenset({
    IRValueType.NIL,
    IRValueType.BOOL,
    IRValueType.NUMBER,
    IRValueType.STRING,
    "nil",
    "boolean",
    "number",
    "string",
})


@dataclass
class StackIRBlock:
    block_id: int
    entry_skey: int
    raw_insts: list[tuple[VMBOp, tuple[int, ...], int | None]]


class WraithStackIRBuilder:
    def __init__(
        self,
        enable_superinstructions: bool = True,
        enable_type_specialization: bool = True,
        master_seed: bytes | None = None,
    ) -> None:
        self.enable_superinstructions = enable_superinstructions
        self.enable_type_specialization = enable_type_specialization
        self.master_seed = master_seed
        self._scheduler = WraithStackScheduler()
        self._cpool_planner = WraithConstantPoolPlanner(
            master_seed=master_seed,
            inject_decoys=(master_seed is not None),
        )

    def lower_prototype(self, ir_proto: IRFunctionProto, is_guardian: bool = False) -> VMBPrototype:
        reachable_blocks = self._collect_reachable_blocks(ir_proto)
        pruned_proto = replace(ir_proto, blocks=reachable_blocks)

        seed_bytes = self.master_seed or b"WRAITH_VMB_DEFAULT_CFG_SEED"
        stack_plan = self._scheduler.schedule(pruned_proto, seed=seed_bytes)

        raw_logical_consts = [c.value if c.kind != IRConstantKind.NIL else None for c in pruned_proto.constants]
        cpool_plan = self._cpool_planner.plan_prototype_pool(
            proto_id=pruned_proto.func_id,
            logical_constants=raw_logical_consts,
            domain_prefix="VMB",
        )
        constants = self._encode_constants(cpool_plan)
        captured_set = set(pruned_proto.captured_locals)
        liveness_map = LivenessAnalysis().compute(pruned_proto)
        cell_slots: set[int] = set(captured_set)
        for b_scan in reachable_blocks:
            for ins_scan in b_scan.instructions:
                if ins_scan.op in (IROp.BOX_CELL, IROp.GET_CELL, IROp.SET_CELL):
                    cell_slots.add(int(ins_scan.args[0]))
                elif ins_scan.op == IROp.CLOSE_SCOPE:
                    cell_slots.update(int(x) for x in ins_scan.args[0])
        pinned_locals = {
            stack_plan.slot_to_local[s]
            for s in cell_slots
            if s in stack_plan.slot_to_local
        }

        cfg_drbg = WraithDRBG(seed_bytes, f"VMB_CFG_SHUFFLE_{pruned_proto.func_id}")
        block_order = list(reachable_blocks)
        if len(block_order) > 2:
            tail = cfg_drbg.shuffle(block_order[1:])
            block_order = [block_order[0]] + tail

        stack_blocks: list[StackIRBlock] = []
        block_id_to_phys_idx: dict[int, int] = {}

        for phys_b_idx, blk in enumerate(block_order):
            block_id_to_phys_idx[blk.block_id] = phys_b_idx
            entry_skey = cfg_drbg.rand_u32() | 0x02020201
            b_sched = stack_plan.block_schedules[blk.block_id]
            active_slots = b_sched.stackified_slots

            raw_list: list[tuple[VMBOp, tuple[int, ...], int | None]] = []
            if phys_b_idx == 0 or len(blk.predecessors) >= 2:
                has_leading_guard = bool(blk.instructions and blk.instructions[0].op == IROp.ENV_GUARD)
                if not has_leading_guard:
                    gsalt = cfg_drbg.rand_range(1, 0xFFFE)
                    gtag = (compute_expected_live_guard_tag(gsalt) ^ compute_envguard_step_delta(gsalt)) & 0xFFFF
                    raw_list.append((VMBOp.B_ENVGUARD, (gtag, gsalt), None))
            for inst in blk.instructions:
                self._lower_inst_treegraph(
                    inst=inst,
                    active_slots=active_slots,
                    stack_plan=stack_plan,
                    cpool_plan=cpool_plan,
                    proto=pruned_proto,
                    captured_set=captured_set,
                    out=raw_list,
                )

            if self.enable_superinstructions:
                _, live_out_slots = liveness_map[blk.block_id]
                live_out_locals = set(pinned_locals)
                for s_lo in live_out_slots:
                    if s_lo in stack_plan.slot_to_local:
                        live_out_locals.add(stack_plan.slot_to_local[s_lo])
                raw_list = self._peephole_block(raw_list, live_out_locals)

            stack_blocks.append(
                StackIRBlock(
                    block_id=blk.block_id,
                    entry_skey=entry_skey,
                    raw_insts=raw_list,
                )
            )

        final_insts: list[VMBInstruction] = []
        block_ranges: list[tuple[int, int, int]] = []
        jump_edge_targets: list[int] = []

        for sblk in stack_blocks:
            start_idx = len(final_insts)
            for op, operands, target_bid in sblk.raw_insts:
                if target_bid is not None:
                    edge_id = len(jump_edge_targets)
                    jump_edge_targets.append(block_id_to_phys_idx[target_bid])
                    final_insts.append(VMBInstruction(op=op, operands=(edge_id,)))
                else:
                    final_insts.append(VMBInstruction(op=op, operands=operands))
            end_idx = len(final_insts)
            block_ranges.append((start_idx, end_idx, sblk.entry_skey))

        max_stack = self._verify_and_measure_stack(final_insts, block_ranges)
        upvalues = tuple((0x01 if u.in_stack else 0x02, u.parent_slot) for u in pruned_proto.upvalues)
        mapped_captured = tuple(stack_plan.slot_to_local.get(s, s) for s in pruned_proto.captured_locals)

        return VMBPrototype(
            proto_id=pruned_proto.func_id,
            debug_name=pruned_proto.debug_name,
            num_params=pruned_proto.num_params,
            is_vararg=pruned_proto.is_vararg,
            num_locals=max(1, stack_plan.num_locals),
            max_stack_depth=max_stack,
            constants=constants,
            upvalues=upvalues,
            captured_locals=mapped_captured,
            instructions=final_insts,
            entry_skey=stack_blocks[0].entry_skey if stack_blocks else 0x85EBCA6B,
            block_inst_ranges=tuple(block_ranges),
            jump_edge_targets=tuple(jump_edge_targets),
            is_guardian=(is_guardian or pruned_proto.is_guardian),
        )

    @staticmethod
    def _collect_reachable_blocks(proto: IRFunctionProto) -> list[IRBasicBlock]:
        if not proto.blocks:
            return []
        by_id = {b.block_id: b for b in proto.blocks}
        start_id = proto.blocks[0].block_id
        visited: set[int] = {start_id}
        q: deque[int] = deque([start_id])
        while q:
            bid = q.popleft()
            blk = by_id.get(bid)
            if blk is None or not blk.instructions:
                continue
            term = blk.instructions[-1]
            succs: tuple[int, ...] = ()
            if term.op == IROp.JUMP:
                succs = (int(term.args[0]),)
            elif term.op == IROp.BRANCH:
                succs = (int(term.args[1]), int(term.args[2]))
            for s in succs:
                if s in by_id and s not in visited:
                    visited.add(s)
                    q.append(s)
        return [b for b in proto.blocks if b.block_id in visited]

    @staticmethod
    def _encode_constants(plan: ConstPoolPermutationPlan) -> list[VMBConstant]:
        out: list[VMBConstant] = []
        for val in plan.constants:
            if val is None:
                out.append(VMBConstant(tag=VMB_TAG_NIL))
            elif isinstance(val, bool):
                out.append(VMBConstant(tag=VMB_TAG_BOOL_T if val else VMB_TAG_BOOL_F, value=val))
            elif isinstance(val, (int, float)):
                out.append(VMBConstant(tag=VMB_TAG_F64_BE, value=float(val)))
            elif isinstance(val, str):
                out.append(VMBConstant(tag=VMB_TAG_UTF8, value=val))
            else:
                out.append(VMBConstant(tag=VMB_TAG_UTF8, value=str(val)))
        return out

    @staticmethod
    def _loc(plan: StackAllocationPlan, slot: int) -> int:
        return plan.slot_to_local.get(slot, slot)

    @staticmethod
    def _slot_type(slot: int, proto: IRFunctionProto) -> str:
        val = proto.slot_types.get(slot, IRValueType.UNKNOWN)
        return (val.value if isinstance(val, IRValueType) else str(val)).lower()

    def _select_binary_opcode(self, op_name: str, lhs: int, rhs: int, proto: IRFunctionProto) -> VMBOp:
        if not self.enable_type_specialization:
            return GENERIC_BIN_TO_VMB[op_name]
        lt = self._slot_type(lhs, proto)
        rt = self._slot_type(rhs, proto)
        if lt == "number" and rt == "number" and op_name in NUMERIC_FAST_BIN_TO_VMB:
            return NUMERIC_FAST_BIN_TO_VMB[op_name]
        if op_name == "CONCAT" and lt == "string" and rt == "string":
            return VMBOp.B_CONCAT_STR
        if op_name == "EQ" and lt == rt and lt in _PRIMITIVE_TYPES:
            return VMBOp.B_EQ_PRIM
        return GENERIC_BIN_TO_VMB[op_name]

    def _emit_operands(
        self,
        inst: IRInstruction,
        active_slots: frozenset[int],
        stack_plan: StackAllocationPlan,
        out: list[tuple[VMBOp, tuple[int, ...], int | None]],
    ) -> None:
        ord_ops = _ordered_operand_slots(inst)
        if not ord_ops:
            return
        if len(ord_ops) == 2 and ord_ops[0] not in active_slots and ord_ops[1] in active_slots:
            out.append((VMBOp.B_LOADL, (self._loc(stack_plan, ord_ops[0]),), None))
            out.append((VMBOp.B_SWAP, (), None))
            return
        for u in ord_ops:
            if u not in active_slots:
                out.append((VMBOp.B_LOADL, (self._loc(stack_plan, u),), None))

    def _sink(
        self,
        dst: int,
        active_slots: frozenset[int],
        stack_plan: StackAllocationPlan,
        out: list[tuple[VMBOp, tuple[int, ...], int | None]],
    ) -> None:
        if dst not in active_slots:
            out.append((VMBOp.B_STOREL, (self._loc(stack_plan, dst),), None))

    def _lower_inst_treegraph(
        self,
        inst: IRInstruction,
        active_slots: frozenset[int],
        stack_plan: StackAllocationPlan,
        cpool_plan: ConstPoolPermutationPlan,
        proto: IRFunctionProto,
        captured_set: set[int],
        out: list[tuple[VMBOp, tuple[int, ...], int | None]],
    ) -> None:
        op = inst.op
        dst = inst.dst if inst.dst is not None else 0
        loc = lambda s: self._loc(stack_plan, int(s))

        if op == IROp.LOAD_CONST:
            (k_idx,) = inst.args
            c = proto.constants[int(k_idx)]
            if c.kind == IRConstantKind.NIL:
                out.append((VMBOp.B_PUSHNIL, (), None))
            elif c.kind == IRConstantKind.BOOL:
                out.append((VMBOp.B_PUSHTRUE if c.value else VMBOp.B_PUSHFALSE, (), None))
            else:
                phys_k = cpool_plan.logical_to_physical[int(k_idx)]
                out.append((VMBOp.B_PUSHK, (phys_k,), None))
            self._sink(dst, active_slots, stack_plan, out)

        elif op == IROp.MOVE:
            (src,) = inst.args
            src_i = int(src)
            if dst not in active_slots and src_i not in active_slots and loc(dst) == loc(src_i):
                return
            self._emit_operands(inst, active_slots, stack_plan, out)
            self._sink(dst, active_slots, stack_plan, out)

        elif op == IROp.BOX_CELL:
            (slot,) = inst.args
            out.append((VMBOp.B_BOXCELL, (loc(slot),), None))

        elif op == IROp.GET_CELL:
            (slot,) = inst.args
            out.append((VMBOp.B_LOADCELL, (loc(slot),), None))
            self._sink(dst, active_slots, stack_plan, out)

        elif op == IROp.SET_CELL:
            slot, _src = inst.args
            self._emit_operands(inst, active_slots, stack_plan, out)
            out.append((VMBOp.B_STORECELL, (loc(slot),), None))

        elif op == IROp.CLOSE_SCOPE:
            (slots_tup,) = inst.args
            for s in slots_tup:
                if int(s) in captured_set:
                    out.append((VMBOp.B_CLOSESCOPE, (loc(s),), None))

        elif op == IROp.ENV_GUARD:
            salt16 = int(inst.args[0]) & 0xFFFF
            exp_tag = (compute_expected_live_guard_tag(salt16) ^ compute_envguard_step_delta(salt16)) & 0xFFFF
            out.append((VMBOp.B_ENVGUARD, (exp_tag, salt16), None))

        elif op == IROp.GET_UPVAL:
            (u_idx,) = inst.args
            out.append((VMBOp.B_LOADUP, (int(u_idx),), None))
            self._sink(dst, active_slots, stack_plan, out)

        elif op == IROp.SET_UPVAL:
            u_idx, _src = inst.args
            self._emit_operands(inst, active_slots, stack_plan, out)
            out.append((VMBOp.B_STOREUP, (int(u_idx),), None))

        elif op == IROp.GET_GLOBAL:
            (k_idx,) = inst.args
            phys_k = cpool_plan.logical_to_physical[int(k_idx)]
            out.append((VMBOp.B_LOADENV, (phys_k,), None))
            self._sink(dst, active_slots, stack_plan, out)

        elif op == IROp.SET_GLOBAL:
            k_idx, _src = inst.args
            phys_k = cpool_plan.logical_to_physical[int(k_idx)]
            self._emit_operands(inst, active_slots, stack_plan, out)
            out.append((VMBOp.B_STOREENV, (phys_k,), None))

        elif op == IROp.NEW_TABLE:
            arr_h, hash_h = inst.args
            out.append((VMBOp.B_NEWTBL, (max(0, int(arr_h)), max(0, int(hash_h))), None))
            self._sink(dst, active_slots, stack_plan, out)

        elif op == IROp.GET_TABLE:
            self._emit_operands(inst, active_slots, stack_plan, out)
            out.append((VMBOp.B_GETTBL, (), None))
            self._sink(dst, active_slots, stack_plan, out)

        elif op == IROp.SET_TABLE:
            self._emit_operands(inst, active_slots, stack_plan, out)
            out.append((VMBOp.B_SETTBL, (), None))

        elif op == IROp.APPEND_ARRAY:
            _tbl, start_idx, _val, expand = inst.args
            self._emit_operands(inst, active_slots, stack_plan, out)
            out.append((VMBOp.B_APPARR, (int(start_idx), 1 if expand else 0), None))

        elif op == IROp.BINARY_OP:
            bin_code, lhs, rhs = inst.args
            self._emit_operands(inst, active_slots, stack_plan, out)
            vmb_op = self._select_binary_opcode(str(bin_code), int(lhs), int(rhs), proto)
            out.append((vmb_op, (), None))
            self._sink(dst, active_slots, stack_plan, out)

        elif op == IROp.UNARY_OP:
            un_code, _operand = inst.args
            self._emit_operands(inst, active_slots, stack_plan, out)
            out.append((UN_OP_TO_VMB[str(un_code)], (), None))
            self._sink(dst, active_slots, stack_plan, out)

        elif op == IROp.CLOSURE:
            (child_id,) = inst.args
            out.append((VMBOp.B_CLOSURE, (int(child_id),), None))
            self._sink(dst, active_slots, stack_plan, out)

        elif op == IROp.CALL:
            _fn_slot, arg_slots, last_mr, num_res = inst.args
            self._emit_operands(inst, active_slots, stack_plan, out)
            packed_a = (len(arg_slots) << 1) | (1 if last_mr else 0)
            nres = int(num_res)
            enc_r = 0xFFFF if nres == -1 else nres
            out.append((VMBOp.B_CALL, (packed_a, enc_r), None))
            if nres == -1 or nres == 1:
                self._sink(dst, active_slots, stack_plan, out)
            elif nres > 1:
                for r_off in range(nres - 1, -1, -1):
                    out.append((VMBOp.B_STOREL, (loc(dst + r_off),), None))

        elif op == IROp.VARARG:
            (num_res,) = inst.args
            nres = int(num_res)
            enc_r = 0xFFFF if nres == -1 else nres
            out.append((VMBOp.B_VARARG, (enc_r,), None))
            if nres == -1 or nres == 1:
                self._sink(dst, active_slots, stack_plan, out)
            elif nres > 1:
                for r_off in range(nres - 1, -1, -1):
                    out.append((VMBOp.B_STOREL, (loc(dst + r_off),), None))

        elif op == IROp.PREP_ITER:
            self._emit_operands(inst, active_slots, stack_plan, out)
            out.append((VMBOp.B_PREPITER, (), None))
            out.append((VMBOp.B_STOREL, (loc(dst + 2),), None))
            out.append((VMBOp.B_STOREL, (loc(dst + 1),), None))
            out.append((VMBOp.B_STOREL, (loc(dst),), None))

        elif op == IROp.JUMP:
            (target_id,) = inst.args
            out.append((VMBOp.B_JMP, (), int(target_id)))

        elif op == IROp.BRANCH:
            _cond, t_id, f_id = inst.args
            self._emit_operands(inst, active_slots, stack_plan, out)
            out.append((VMBOp.B_JMPT, (), int(t_id)))
            out.append((VMBOp.B_JMP, (), int(f_id)))

        elif op == IROp.RETURN:
            ret_slots, last_mr = inst.args
            self._emit_operands(inst, active_slots, stack_plan, out)
            out.append((VMBOp.B_RET, (len(ret_slots), 1 if last_mr else 0), None))

        else:
            raise ValueError(f"Unsupported IR opcode in WraithStackIR: {op}")

    @staticmethod
    def _is_local_dead_after(
        seq: list[tuple[VMBOp, tuple[int, ...], int | None]],
        start_idx: int,
        loc: int,
        live_out_locals: set[int],
    ) -> bool:
        for idx in range(start_idx, len(seq)):
            op, ops, _ = seq[idx]
            if op in (
                VMBOp.B_LOADL,
                VMBOp.B_BOXCELL,
                VMBOp.B_LOADCELL,
                VMBOp.B_STORECELL,
                VMBOp.B_CLOSESCOPE,
                VMBOp.B_INC_LOCAL_K,
            ):
                if ops[0] == loc:
                    return False
            elif op in (VMBOp.B_LOAD2, VMBOp.B_LOAD2_ADD, VMBOp.B_LOAD2_SUB):
                if ops[0] == loc or ops[1] == loc:
                    return False
            elif op in (
                VMBOp.B_STOREL,
                VMBOp.B_ADD_STOREL,
                VMBOp.B_SUB_STOREL,
                VMBOp.B_MUL_STOREL,
            ):
                if ops[0] == loc:
                    return True
            elif op == VMBOp.B_LOADK_STOREL:
                if ops[1] == loc:
                    return True
            elif op in (
                VMBOp.B_JMPT,
                VMBOp.B_JMPF,
                VMBOp.B_EQ_JMPT,
                VMBOp.B_LT_JMPT,
                VMBOp.B_NE_JMPT,
                VMBOp.B_LE_JMPT,
            ):
                if loc in live_out_locals:
                    return False
        return loc not in live_out_locals

    def _peephole_block(
        self,
        raw_insts: list[tuple[VMBOp, tuple[int, ...], int | None]],
        live_out_locals: set[int] | None = None,
    ) -> list[tuple[VMBOp, tuple[int, ...], int | None]]:
        live_out = live_out_locals if live_out_locals is not None else set()
        pass1: list[tuple[VMBOp, tuple[int, ...], int | None]] = []
        i = 0
        n = len(raw_insts)
        while i < n:
            op1, ops1, t1 = raw_insts[i]
            if i + 1 < n and t1 is None and raw_insts[i + 1][2] is None:
                op2, ops2, _ = raw_insts[i + 1]
                if op1 == VMBOp.B_PUSHK and op2 == VMBOp.B_STOREL:
                    pass1.append((VMBOp.B_LOADK_STOREL, (ops1[0], ops2[0]), None))
                    i += 2
                    continue
                if op1 in (VMBOp.B_ADD, VMBOp.B_ADD_NUM) and op2 == VMBOp.B_STOREL:
                    pass1.append((VMBOp.B_ADD_STOREL, (ops2[0],), None))
                    i += 2
                    continue
                if op1 in (VMBOp.B_SUB, VMBOp.B_SUB_NUM) and op2 == VMBOp.B_STOREL:
                    pass1.append((VMBOp.B_SUB_STOREL, (ops2[0],), None))
                    i += 2
                    continue
                if op1 in (VMBOp.B_MUL, VMBOp.B_MUL_NUM) and op2 == VMBOp.B_STOREL:
                    pass1.append((VMBOp.B_MUL_STOREL, (ops2[0],), None))
                    i += 2
                    continue
                if op1 == VMBOp.B_DIV and op2 == VMBOp.B_STOREL:
                    pass1.append((VMBOp.B_DIV_STOREL, (ops2[0],), None))
                    i += 2
                    continue
                if op1 == VMBOp.B_STOREL and op2 == VMBOp.B_LOADL and ops1[0] == ops2[0]:
                    pass1.append((VMBOp.B_DUP, (), None))
                    pass1.append((VMBOp.B_STOREL, ops1, None))
                    i += 2
                    continue
            pass1.append(raw_insts[i])
            i += 1

        pass2: list[tuple[VMBOp, tuple[int, ...], int | None]] = []
        j = 0
        m = len(pass1)
        while j < m:
            op1, ops1, t1 = pass1[j]
            if (
                j + 2 < m
                and op1 == VMBOp.B_LOADL
                and pass1[j + 1][0] == VMBOp.B_PUSHK
                and pass1[j + 2][0] == VMBOp.B_ADD_STOREL
                and ops1[0] == pass1[j + 2][1][0]
            ):
                pass2.append((VMBOp.B_INC_LOCAL_K, (ops1[0], pass1[j + 1][1][0]), None))
                j += 3
                continue
            if j + 1 < m and op1 == VMBOp.B_LOADL and pass1[j + 1][0] == VMBOp.B_LOADL:
                op2, ops2, _ = pass1[j + 1]
                pass2.append((VMBOp.B_LOAD2, (ops1[0], ops2[0]), None))
                j += 2
                continue
            if j + 1 < m and t1 is None and pass1[j + 1][0] == VMBOp.B_JMPT and pass1[j + 1][2] is not None:
                t_jmp = pass1[j + 1][2]
                if op1 in (VMBOp.B_EQ, VMBOp.B_EQ_PRIM):
                    pass2.append((VMBOp.B_EQ_JMPT, (), t_jmp))
                    j += 2
                    continue
                if op1 in (VMBOp.B_LT, VMBOp.B_LT_NUM):
                    pass2.append((VMBOp.B_LT_JMPT, (), t_jmp))
                    j += 2
                    continue
                if op1 == VMBOp.B_NE:
                    pass2.append((VMBOp.B_NE_JMPT, (), t_jmp))
                    j += 2
                    continue
                if op1 in (VMBOp.B_LE, VMBOp.B_LE_NUM):
                    pass2.append((VMBOp.B_LE_JMPT, (), t_jmp))
                    j += 2
                    continue
            if (
                j + 3 < m
                and t1 is None
                and pass1[j + 1][0] == VMBOp.B_DUP
                and pass1[j + 2][0] == VMBOp.B_STOREL
                and pass1[j + 3][0] == VMBOp.B_JMPT
                and pass1[j + 3][2] is not None
                and self._is_local_dead_after(pass1, j + 4, pass1[j + 2][1][0], live_out)
            ):
                t_jmp = pass1[j + 3][2]
                if op1 in (VMBOp.B_EQ, VMBOp.B_EQ_PRIM):
                    pass2.append((VMBOp.B_EQ_JMPT, (), t_jmp))
                    j += 4
                    continue
                if op1 in (VMBOp.B_LT, VMBOp.B_LT_NUM):
                    pass2.append((VMBOp.B_LT_JMPT, (), t_jmp))
                    j += 4
                    continue
                if op1 == VMBOp.B_NE:
                    pass2.append((VMBOp.B_NE_JMPT, (), t_jmp))
                    j += 4
                    continue
                if op1 in (VMBOp.B_LE, VMBOp.B_LE_NUM):
                    pass2.append((VMBOp.B_LE_JMPT, (), t_jmp))
                    j += 4
                    continue
            pass2.append(pass1[j])
            j += 1

        pass3: list[tuple[VMBOp, tuple[int, ...], int | None]] = []
        k = 0
        p = len(pass2)
        while k < p:
            op1, ops1, t1 = pass2[k]
            if (
                k + 6 < p
                and op1 == VMBOp.B_LOADL
                and pass2[k + 1][0] == VMBOp.B_STOREL
                and pass2[k + 2][0] == VMBOp.B_LOADK_STOREL
                and pass2[k + 3][0] == VMBOp.B_LOAD2
                and pass2[k + 4][0] == VMBOp.B_ADD_STOREL
                and pass2[k + 5][0] == VMBOp.B_LOADL
                and pass2[k + 6][0] == VMBOp.B_STOREL
            ):
                x_loc = ops1[0]
                t1_loc = pass2[k + 1][1][0]
                k_idx, t2_loc = pass2[k + 2][1]
                if (
                    pass2[k + 3][1] == (t1_loc, t2_loc)
                    and pass2[k + 4][1][0] == t1_loc
                    and pass2[k + 5][1][0] == t1_loc
                    and pass2[k + 6][1][0] == x_loc
                    and x_loc != t1_loc
                    and x_loc != t2_loc
                    and t1_loc != t2_loc
                    and self._is_local_dead_after(pass2, k + 7, t1_loc, live_out)
                    and self._is_local_dead_after(pass2, k + 7, t2_loc, live_out)
                ):
                    pass3.append((VMBOp.B_INC_LOCAL_K, (x_loc, k_idx), None))
                    k += 7
                    continue
            if k + 1 < p and op1 == VMBOp.B_LOAD2 and pass2[k + 1][2] is None:
                op2 = pass2[k + 1][0]
                if op2 in (VMBOp.B_ADD, VMBOp.B_ADD_NUM):
                    pass3.append((VMBOp.B_LOAD2_ADD, ops1, None))
                    k += 2
                    continue
                if op2 in (VMBOp.B_SUB, VMBOp.B_SUB_NUM):
                    pass3.append((VMBOp.B_LOAD2_SUB, ops1, None))
                    k += 2
                    continue
                if op2 in (VMBOp.B_MUL, VMBOp.B_MUL_NUM):
                    pass3.append((VMBOp.B_LOAD2_MUL, ops1, None))
                    k += 2
                    continue
            if (
                k + 2 < p
                and op1 == VMBOp.B_LOAD2
                and pass2[k + 2][0] == VMBOp.B_LOADL
                and pass2[k + 1][2] is None
                and pass2[k + 2][2] is None
            ):
                op2, ops2, _ = pass2[k + 1]
                t_loc = pass2[k + 2][1][0]
                if (
                    op2 in (VMBOp.B_ADD_STOREL, VMBOp.B_SUB_STOREL)
                    and ops2[0] == t_loc
                    and self._is_local_dead_after(pass2, k + 3, t_loc, live_out)
                ):
                    sop = VMBOp.B_LOAD2_ADD if op2 == VMBOp.B_ADD_STOREL else VMBOp.B_LOAD2_SUB
                    pass3.append((sop, ops1, None))
                    k += 3
                    continue
            pass3.append(pass2[k])
            k += 1
        return pass3

    @staticmethod
    def _verify_and_measure_stack(
        insts: list[VMBInstruction],
        block_ranges: list[tuple[int, int, int]],
    ) -> int:
        peak = 1
        for start_i, end_i, _ in block_ranges:
            sp = 0
            for idx in range(start_i, end_i):
                inst = insts[idx]
                op = inst.op
                ops = inst.operands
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
                    VMBOp.B_LOAD2_ADD,
                    VMBOp.B_LOAD2_SUB,
                    VMBOp.B_LOAD2_MUL,
                ):
                    sp += 1
                elif op == VMBOp.B_LOAD2:
                    sp += 2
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
                    VMBOp.B_ADD_NUM,
                    VMBOp.B_SUB_NUM,
                    VMBOp.B_MUL_NUM,
                    VMBOp.B_LT_NUM,
                    VMBOp.B_LE_NUM,
                    VMBOp.B_EQ_PRIM,
                    VMBOp.B_CONCAT_STR,
                    VMBOp.B_JMPT,
                    VMBOp.B_JMPF,
                ):
                    sp -= 1
                elif op in (
                    VMBOp.B_APPARR,
                    VMBOp.B_ADD_STOREL,
                    VMBOp.B_SUB_STOREL,
                    VMBOp.B_MUL_STOREL,
                    VMBOp.B_DIV_STOREL,
                    VMBOp.B_EQ_JMPT,
                    VMBOp.B_LT_JMPT,
                    VMBOp.B_NE_JMPT,
                    VMBOp.B_LE_JMPT,
                ):
                    sp -= 2
                elif op == VMBOp.B_SETTBL:
                    sp -= 3
                elif op == VMBOp.B_CALL:
                    nargs = ops[0] >> 1
                    res_enc = ops[1]
                    sp -= nargs + 1
                    if sp < 0:
                        raise ValueError("WraithStackIR stack underflow on B_CALL")
                    sp += 1 if res_enc == 0xFFFF else res_enc
                elif op == VMBOp.B_VARARG:
                    res_enc = ops[0]
                    sp += 1 if res_enc == 0xFFFF else res_enc
                elif op == VMBOp.B_RET:
                    sp -= ops[0]
                elif op in (
                    VMBOp.B_SWAP,
                    VMBOp.B_NEG,
                    VMBOp.B_NOT,
                    VMBOp.B_LEN,
                    VMBOp.B_PREPITER,
                    VMBOp.B_BOXCELL,
                    VMBOp.B_CLOSESCOPE,
                    VMBOp.B_ENVGUARD,
                    VMBOp.B_JMP,
                    VMBOp.B_LOADK_STOREL,
                    VMBOp.B_INC_LOCAL_K,
                ):
                    pass
                if sp < 0:
                    raise ValueError(f"WraithStackIR stack underflow ({sp}) after {op.value}")
                if sp > peak:
                    peak = sp
            if sp != 0:
                raise ValueError(f"WraithStackIR non-zero block exit stack height ({sp})")
        return max(4, peak + 2)
