from collections import deque
from dataclasses import dataclass, replace

from wraithbyte.compiler.analysis import LivenessAnalysis, _inst_defs, _inst_uses
from wraithbyte.compiler.constpool import ConstPoolPermutationPlan, WraithConstantPoolPlanner
from wraithbyte.compiler.ir import (
    IRBasicBlock,
    IRConstantKind,
    IRFunctionProto,
    IRInstruction,
    IROp,
    IRValueType,
)
from wraithbyte.compiler.regalloc import RegisterAllocationPlan, WraithRegisterAllocator
from wraithbyte.diversification import WraithDRBG
from wraithbyte.security.crypto import rotl32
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
    vma_ratchet_ek,
)


GENERIC_BIN_TO_VMA: dict[str, VMAOp] = {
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

NUMERIC_FAST_BIN_TO_VMA: dict[str, VMAOp] = {
    "ADD": VMAOp.A_ADD_NUM,
    "SUB": VMAOp.A_SUB_NUM,
    "MUL": VMAOp.A_MUL_NUM,
    "DIV": VMAOp.A_DIV_NUM,
    "LT": VMAOp.A_LT_NUM,
    "LE": VMAOp.A_LE_NUM,
}

UN_OP_TO_VMA: dict[str, VMAOp] = {
    "NEG": VMAOp.A_NEG,
    "NOT": VMAOp.A_NOT,
    "LEN": VMAOp.A_LEN,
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


def compute_expected_live_guard_tag(salt16: int) -> int:
    return ((salt16 & 0xFFFF) * 0x45D9 + 0x3B71) & 0xFFFF


def compute_envguard_step_delta(salt16: int) -> int:
    return (((salt16 & 0xFFFF) * 40503 + 25913) & 0xFFFF) | 1


@dataclass
class RegIRBlock:
    block_id: int
    entry_ek: int
    raw_insts: list[tuple[VMAOp, int, int, int, int | None]]


class WraithRegIRBuilder:
    def __init__(
        self,
        enable_superinstructions: bool = True,
        enable_type_specialization: bool = True,
        master_seed: bytes | None = None,
        cfg_ratchet_rot: int = 7,
        cfg_ratchet_add: int = 0x9E3779B9,
    ) -> None:
        self.enable_superinstructions = enable_superinstructions
        self.enable_type_specialization = enable_type_specialization
        self.master_seed = master_seed
        self.cfg_ratchet_rot = cfg_ratchet_rot
        self.cfg_ratchet_add = cfg_ratchet_add
        self._reg_alloc = WraithRegisterAllocator()
        self._cpool_planner = WraithConstantPoolPlanner(
            master_seed=master_seed,
            inject_decoys=(master_seed is not None),
        )

    def lower_prototype(self, ir_proto: IRFunctionProto, is_guardian: bool = False) -> VMAPrototype:
        reachable_blocks = self._collect_reachable_blocks(ir_proto)
        pruned_proto = replace(ir_proto, blocks=reachable_blocks)

        seed_bytes = self.master_seed or b"WRAITH_VMA_DEFAULT_CFG_SEED"
        reg_plan = self._reg_alloc.allocate(pruned_proto, seed=seed_bytes)
        raw_logical_consts = [c.value if c.kind != IRConstantKind.NIL else None for c in pruned_proto.constants]
        cpool_plan = self._cpool_planner.plan_prototype_pool(
            proto_id=pruned_proto.func_id,
            logical_constants=raw_logical_consts,
            domain_prefix="VMA",
        )
        constants = self._encode_constants(cpool_plan)

        live_out_per_block = self._compute_inst_live_out(pruned_proto)
        captured_set = set(pruned_proto.captured_locals)

        cfg_drbg = WraithDRBG(seed_bytes, f"VMA_CFG_SHUFFLE_{pruned_proto.func_id}")
        block_order = list(reachable_blocks)
        if len(block_order) > 2:
            tail = cfg_drbg.shuffle(block_order[1:])
            block_order = [block_order[0]] + tail

        entry_eks: dict[int, int] = {}
        for blk in block_order:
            entry_eks[blk.block_id] = cfg_drbg.rand_u32() | 0x01010101

        call_descs: list[VMACallDescriptor] = []
        reg_blocks: list[RegIRBlock] = []

        chaff_ops = (
            VMAOp.A_ADD,
            VMAOp.A_SUB,
            VMAOp.A_MUL,
            VMAOp.A_MOVE,
            VMAOp.A_EQ,
            VMAOp.A_LT,
            VMAOp.A_NEG,
        )
        max_r_bound = max(1, reg_plan.max_regs)

        for blk_pos, blk in enumerate(block_order):
            b_insts: list[tuple[VMAOp, int, int, int, int | None]] = []
            if blk_pos == 0 or len(blk.predecessors) >= 2:
                has_leading_guard = bool(blk.instructions and blk.instructions[0].op == IROp.ENV_GUARD)
                if not has_leading_guard:
                    gsalt = cfg_drbg.rand_range(1, 0xFFFE)
                    gtag = (compute_expected_live_guard_tag(gsalt) ^ compute_envguard_step_delta(gsalt)) & 0xFFFF
                    b_insts.append((VMAOp.A_ENVGUARD, 0, gtag, gsalt, None))
            inst_list = blk.instructions
            live_after_list = live_out_per_block.get(blk.block_id, [set() for _ in inst_list])
            idx = 0
            n_inst = len(inst_list)
            while idx < n_inst:
                if self.enable_superinstructions and idx + 2 < n_inst:
                    if self._try_fuse_triple(
                        inst_list[idx],
                        inst_list[idx + 1],
                        inst_list[idx + 2],
                        live_after_list[idx + 2],
                        reg_plan,
                        b_insts,
                    ):
                        idx += 3
                        continue
                if self.enable_superinstructions and idx + 1 < n_inst:
                    if self._try_fuse_pair(
                        inst_list[idx],
                        inst_list[idx + 1],
                        live_after_list[idx + 1],
                        reg_plan,
                        cpool_plan,
                        pruned_proto,
                        b_insts,
                    ):
                        idx += 2
                        continue
                self._lower_single(
                    inst_list[idx],
                    reg_plan,
                    cpool_plan,
                    pruned_proto,
                    captured_set,
                    b_insts,
                    call_descs,
                )
                idx += 1

            reg_blocks.append(
                RegIRBlock(
                    block_id=blk.block_id,
                    entry_ek=entry_eks[blk.block_id],
                    raw_insts=b_insts,
                )
            )

        chaff_per_block: list[list[tuple[VMAInstruction, int]]] = []
        block_start_pc: dict[int, int] = {}
        cursor_pc = 0
        n_rblks = len(reg_blocks)
        for rb_i, rblk in enumerate(reg_blocks):
            block_start_pc[rblk.block_id] = cursor_pc
            cursor_pc += len(rblk.raw_insts)
            blk_chaff: list[tuple[VMAInstruction, int]] = []
            if rb_i + 1 < n_rblks and rblk.raw_insts and rblk.raw_insts[-1][0] in (VMAOp.A_JMP, VMAOp.A_RET):
                n_ch = cfg_drbg.rand_range(3, 8)
                for _ in range(n_ch):
                    cop = chaff_ops[cfg_drbg.rand_range(0, len(chaff_ops))]
                    ca = cfg_drbg.rand_range(0, max_r_bound)
                    cb = cfg_drbg.rand_range(0, max_r_bound)
                    cc = 0 if cop in (VMAOp.A_MOVE, VMAOp.A_NEG) else cfg_drbg.rand_range(0, max_r_bound)
                    cek = cfg_drbg.rand_u32() | 0x05050505
                    blk_chaff.append((VMAInstruction(op=cop, a=ca, b=cb, c=cc), cek))
                cursor_pc += n_ch
            chaff_per_block.append(blk_chaff)

        final_insts: list[VMAInstruction] = []
        ek_schedule: list[int] = []
        jump_deltas: list[int] = []

        for rb_i, rblk in enumerate(reg_blocks):
            cur_ek = rblk.entry_ek & 0xFFFFFFFF
            for op, a, b, c, target_blk in rblk.raw_insts:
                ek_schedule.append(cur_ek)
                next_ek = vma_ratchet_ek(cur_ek, self.cfg_ratchet_rot, self.cfg_ratchet_add)
                if op == VMAOp.A_ENVGUARD:
                    step_d = (compute_expected_live_guard_tag(c) ^ b) & 0xFFFF
                    next_ek = (next_ek ^ rotl32(step_d, 11)) & 0xFFFFFFFF
                if target_blk is not None:
                    target_pc = block_start_pc[target_blk]
                    target_ek = entry_eks[target_blk] & 0xFFFFFFFF
                    edge_id = len(jump_deltas)
                    jump_deltas.append((next_ek ^ target_ek) & 0xFFFFFFFF)
                    final_insts.append(VMAInstruction(op=op, a=a, b=target_pc, c=edge_id))
                else:
                    final_insts.append(VMAInstruction(op=op, a=a, b=b, c=c))
                cur_ek = next_ek
            for c_inst, c_ek in chaff_per_block[rb_i]:
                ek_schedule.append(c_ek)
                final_insts.append(c_inst)

        upvalues = tuple((1 if u.in_stack else 0, u.parent_slot) for u in pruned_proto.upvalues)
        mapped_captured = tuple(reg_plan.slot_to_reg.get(s, s) for s in pruned_proto.captured_locals)

        return VMAPrototype(
            proto_id=pruned_proto.func_id,
            debug_name=pruned_proto.debug_name,
            num_params=pruned_proto.num_params,
            is_vararg=pruned_proto.is_vararg,
            max_regs=max(1, reg_plan.max_regs),
            upvalues=upvalues,
            captured_locals=mapped_captured,
            constants=constants,
            call_descriptors=call_descs,
            instructions=final_insts,
            entry_ek=reg_blocks[0].entry_ek if reg_blocks else 0x9E3779B9,
            inst_ek_schedule=tuple(ek_schedule),
            jump_key_deltas=tuple(jump_deltas),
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
    def _encode_constants(plan: ConstPoolPermutationPlan) -> list[VMAConstant]:
        out: list[VMAConstant] = []
        for val in plan.constants:
            if val is None:
                out.append(VMAConstant(tag=VMA_TAG_NIL))
            elif isinstance(val, bool):
                out.append(VMAConstant(tag=VMA_TAG_TRUE if val else VMA_TAG_FALSE, value=val))
            elif isinstance(val, (int, float)):
                out.append(VMAConstant(tag=VMA_TAG_F64, value=float(val)))
            elif isinstance(val, str):
                out.append(VMAConstant(tag=VMA_TAG_STR, value=val))
            else:
                out.append(VMAConstant(tag=VMA_TAG_STR, value=str(val)))
        return out

    @staticmethod
    def _compute_inst_live_out(proto: IRFunctionProto) -> dict[int, list[set[int]]]:
        total = max(1, proto.total_slots)
        blk_liveness = LivenessAnalysis().compute(proto)
        per_inst: dict[int, list[set[int]]] = {}
        for blk in proto.blocks:
            n = len(blk.instructions)
            out_list: list[set[int]] = [set() for _ in range(n)]
            _, live_out = blk_liveness[blk.block_id]
            cur: set[int] = set(live_out)
            for idx in range(n - 1, -1, -1):
                out_list[idx] = set(cur)
                inst = blk.instructions[idx]
                defs = _inst_defs(inst, total)
                uses = _inst_uses(inst)
                for d in defs:
                    cur.discard(d)
                cur.update(uses)
            per_inst[blk.block_id] = out_list
        return per_inst

    @staticmethod
    def _r(plan: RegisterAllocationPlan, slot: int) -> int:
        return plan.slot_to_reg.get(slot, slot)

    def _try_fuse_triple(
        self,
        i1: IRInstruction,
        i2: IRInstruction,
        i3: IRInstruction,
        live_after: set[int],
        reg_plan: RegisterAllocationPlan,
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
                and (t1 == dst3 or t1 not in live_after)
                and (t2 == dst3 or t2 not in live_after)
            ):
                rl1 = self._r(reg_plan, l1)
                rr1 = self._r(reg_plan, r1)
                rsrc = self._r(reg_plan, src_m)
                rdst = self._r(reg_plan, dst3)
                rt1 = self._r(reg_plan, t1)
                fma_op = VMAOp.A_FMA if op3 == "ADD" else (VMAOp.A_FMS if op3 == "SUB" else None)
                if fma_op is not None:
                    if rdst != rr1 and rdst != rsrc:
                        if rdst != rl1:
                            out.append((VMAOp.A_MOVE, rdst, rl1, 0, None))
                        out.append((fma_op, rdst, rr1, rsrc, None))
                        return True
                    if rt1 != rr1 and rt1 != rsrc:
                        if rt1 != rl1:
                            out.append((VMAOp.A_MOVE, rt1, rl1, 0, None))
                        out.append((fma_op, rt1, rr1, rsrc, None))
                        if rdst != rt1:
                            out.append((VMAOp.A_MOVE, rdst, rt1, 0, None))
                        return True
        return False

    def _try_fuse_pair(
        self,
        i1: IRInstruction,
        i2: IRInstruction,
        live_after: set[int],
        reg_plan: RegisterAllocationPlan,
        cpool_plan: ConstPoolPermutationPlan,
        proto: IRFunctionProto,
        out: list[tuple[VMAOp, int, int, int, int | None]],
    ) -> bool:
        if i1.op == IROp.BINARY_OP and i2.op == IROp.BINARY_OP:
            op1, l1, r1 = i1.args
            op2, l2, r2 = i2.args
            t1 = i1.dst
            dst2 = i2.dst
            if (
                t1 is not None
                and dst2 is not None
                and op1 == "MUL"
                and l2 == t1
                and op2 in ("ADD", "SUB")
                and (t1 == dst2 or t1 not in live_after)
            ):
                rl1 = self._r(reg_plan, l1)
                rr1 = self._r(reg_plan, r1)
                rr2 = self._r(reg_plan, r2)
                rdst = self._r(reg_plan, dst2)
                rt1 = self._r(reg_plan, t1)
                fma_op = VMAOp.A_FMA if op2 == "ADD" else VMAOp.A_FMS
                if rdst != rr1 and rdst != rr2:
                    if rdst != rl1:
                        out.append((VMAOp.A_MOVE, rdst, rl1, 0, None))
                    out.append((fma_op, rdst, rr1, rr2, None))
                    return True
                if rt1 != rr1 and rt1 != rr2:
                    if rt1 != rl1:
                        out.append((VMAOp.A_MOVE, rt1, rl1, 0, None))
                    out.append((fma_op, rt1, rr1, rr2, None))
                    if rdst != rt1:
                        out.append((VMAOp.A_MOVE, rdst, rt1, 0, None))
                    return True

        if i1.op == IROp.LOAD_CONST and i2.op == IROp.GET_TABLE:
            (k_idx,) = i1.args
            tbl, key_reg = i2.args
            t1 = i1.dst
            dst2 = i2.dst
            if (
                t1 is not None
                and dst2 is not None
                and key_reg == t1
                and tbl != t1
                and (t1 == dst2 or t1 not in live_after)
            ):
                phys_k = cpool_plan.logical_to_physical[int(k_idx)]
                out.append((VMAOp.A_GETTBLK, self._r(reg_plan, dst2), self._r(reg_plan, tbl), phys_k, None))
                return True

        if i1.op == IROp.LOAD_CONST and i2.op == IROp.SET_TABLE:
            (k_idx,) = i1.args
            tbl, key_reg, val_reg = i2.args
            t1 = i1.dst
            if (
                t1 is not None
                and key_reg == t1
                and tbl != t1
                and val_reg != t1
                and t1 not in live_after
            ):
                phys_k = cpool_plan.logical_to_physical[int(k_idx)]
                out.append((VMAOp.A_SETTBLK, self._r(reg_plan, tbl), phys_k, self._r(reg_plan, val_reg), None))
                return True

        if i1.op == IROp.LOAD_CONST and i2.op == IROp.BINARY_OP:
            (k_idx,) = i1.args
            op_name, lhs, rhs = i2.args
            t1 = i1.dst
            dst2 = i2.dst
            if (
                t1 is not None
                and dst2 is not None
                and (t1 == dst2 or t1 not in live_after)
                and 0 <= int(k_idx) < len(proto.constants)
                and proto.constants[int(k_idx)].kind == IRConstantKind.NUMBER
            ):
                phys_k = cpool_plan.logical_to_physical[int(k_idx)]
                if rhs == t1 and lhs != t1 and op_name in ("ADD", "SUB", "MUL", "DIV") and self._slot_is_number(lhs, proto):
                    if op_name == "ADD":
                        sop = VMAOp.A_ADDK
                    elif op_name == "SUB":
                        sop = VMAOp.A_SUBK
                    elif op_name == "MUL":
                        sop = VMAOp.A_MULK
                    else:
                        sop = VMAOp.A_DIVK
                    out.append((sop, self._r(reg_plan, dst2), self._r(reg_plan, lhs), phys_k, None))
                    return True
                if lhs == t1 and rhs != t1 and op_name in ("ADD", "MUL") and self._slot_is_number(rhs, proto):
                    sop = VMAOp.A_ADDK if op_name == "ADD" else VMAOp.A_MULK
                    out.append((sop, self._r(reg_plan, dst2), self._r(reg_plan, rhs), phys_k, None))
                    return True

        if i1.op == IROp.BINARY_OP and i2.op == IROp.BRANCH:
            op_name, lhs, rhs = i1.args
            cond, t_blk, f_blk = i2.args
            t1 = i1.dst
            if (
                t1 is not None
                and cond == t1
                and t1 not in live_after
                and op_name in ("EQ", "LT", "GT", "LE", "NE")
            ):
                rl = self._r(reg_plan, int(lhs))
                rr = self._r(reg_plan, int(rhs))
                if 0 <= rl < 256 and 0 <= rr < 256:
                    if op_name == "EQ":
                        packed_a = (rl & 0xFF) | ((rr & 0xFF) << 8)
                        out.append((VMAOp.A_EQJMP, packed_a, 0, 0, int(t_blk)))
                        out.append((VMAOp.A_JMP, 0, 0, 0, int(f_blk)))
                        return True
                    if op_name == "LT":
                        packed_a = (rl & 0xFF) | ((rr & 0xFF) << 8)
                        out.append((VMAOp.A_LTJMP, packed_a, 0, 0, int(t_blk)))
                        out.append((VMAOp.A_JMP, 0, 0, 0, int(f_blk)))
                        return True
                    if op_name == "GT":
                        packed_a = (rr & 0xFF) | ((rl & 0xFF) << 8)
                        out.append((VMAOp.A_LTJMP, packed_a, 0, 0, int(t_blk)))
                        out.append((VMAOp.A_JMP, 0, 0, 0, int(f_blk)))
                        return True
                    if op_name == "LE":
                        packed_a = (rl & 0xFF) | ((rr & 0xFF) << 8)
                        out.append((VMAOp.A_LEJMP, packed_a, 0, 0, int(t_blk)))
                        out.append((VMAOp.A_JMP, 0, 0, 0, int(f_blk)))
                        return True
                    if op_name == "NE":
                        packed_a = (rl & 0xFF) | ((rr & 0xFF) << 8)
                        out.append((VMAOp.A_NEJMP, packed_a, 0, 0, int(t_blk)))
                        out.append((VMAOp.A_JMP, 0, 0, 0, int(f_blk)))
                        return True

        return False

    @staticmethod
    def _slot_type(slot: int, proto: IRFunctionProto) -> str:
        val = proto.slot_types.get(slot, IRValueType.UNKNOWN)
        return (val.value if isinstance(val, IRValueType) else str(val)).lower()

    def _slot_is_number(self, slot: int, proto: IRFunctionProto) -> bool:
        return self._slot_type(slot, proto) == "number"

    def _select_binary_opcode(self, op_name: str, lhs: int, rhs: int, inst: IRInstruction, proto: IRFunctionProto) -> VMAOp:
        if not self.enable_type_specialization:
            return GENERIC_BIN_TO_VMA[op_name]
        lt = self._slot_type(lhs, proto)
        rt = self._slot_type(rhs, proto)
        if lt == "number" and rt == "number" and op_name in NUMERIC_FAST_BIN_TO_VMA:
            return NUMERIC_FAST_BIN_TO_VMA[op_name]
        if op_name == "CONCAT" and lt == "string" and rt == "string":
            return VMAOp.A_CONCAT_STR
        if op_name == "EQ" and lt == rt and lt in _PRIMITIVE_TYPES:
            return VMAOp.A_EQ_PRIM
        return GENERIC_BIN_TO_VMA[op_name]

    def _lower_single(
        self,
        inst: IRInstruction,
        reg_plan: RegisterAllocationPlan,
        cpool_plan: ConstPoolPermutationPlan,
        proto: IRFunctionProto,
        captured_set: set[int],
        out: list[tuple[VMAOp, int, int, int, int | None]],
        call_descs: list[VMACallDescriptor],
    ) -> None:
        op = inst.op
        r = lambda s: self._r(reg_plan, s)

        if op == IROp.LOAD_CONST:
            (k_idx,) = inst.args
            phys_k = cpool_plan.logical_to_physical[int(k_idx)]
            out.append((VMAOp.A_LOADK, r(inst.dst or 0), phys_k, 0, None))
        elif op == IROp.MOVE:
            (src,) = inst.args
            rd = r(inst.dst or 0)
            rs = r(int(src))
            if rd != rs:
                out.append((VMAOp.A_MOVE, rd, rs, 0, None))
        elif op == IROp.BOX_CELL:
            (slot,) = inst.args
            out.append((VMAOp.A_BOXCELL, r(int(slot)), 0, 0, None))
        elif op == IROp.GET_CELL:
            (cell_slot,) = inst.args
            out.append((VMAOp.A_GETCELL, r(inst.dst or 0), r(int(cell_slot)), 0, None))
        elif op == IROp.SET_CELL:
            cell_slot, val_slot = inst.args
            out.append((VMAOp.A_SETCELL, r(int(cell_slot)), r(int(val_slot)), 0, None))
        elif op == IROp.CLOSE_SCOPE:
            (slots_tup,) = inst.args
            for s in slots_tup:
                if int(s) in captured_set:
                    out.append((VMAOp.A_CLOSESCOPE, r(int(s)), 1, 0, None))
        elif op == IROp.ENV_GUARD:
            salt16 = int(inst.args[0]) & 0xFFFF
            exp_tag = (compute_expected_live_guard_tag(salt16) ^ compute_envguard_step_delta(salt16)) & 0xFFFF
            out.append((VMAOp.A_ENVGUARD, 0, exp_tag, salt16, None))
        elif op == IROp.GET_UPVAL:
            (uv_idx,) = inst.args
            out.append((VMAOp.A_GETUPVAL, r(inst.dst or 0), int(uv_idx), 0, None))
        elif op == IROp.SET_UPVAL:
            uv_idx, val_slot = inst.args
            out.append((VMAOp.A_SETUPVAL, int(uv_idx), r(int(val_slot)), 0, None))
        elif op == IROp.GET_GLOBAL:
            (k_idx,) = inst.args
            phys_k = cpool_plan.logical_to_physical[int(k_idx)]
            out.append((VMAOp.A_GETENV, r(inst.dst or 0), phys_k, 0, None))
        elif op == IROp.SET_GLOBAL:
            k_idx, val_slot = inst.args
            phys_k = cpool_plan.logical_to_physical[int(k_idx)]
            out.append((VMAOp.A_SETENV, r(int(val_slot)), phys_k, 0, None))
        elif op == IROp.NEW_TABLE:
            out.append((VMAOp.A_NEWTBL, r(inst.dst or 0), 0, 0, None))
        elif op == IROp.GET_TABLE:
            tbl, key = inst.args
            out.append((VMAOp.A_GETTBL, r(inst.dst or 0), r(int(tbl)), r(int(key)), None))
        elif op == IROp.SET_TABLE:
            tbl, key, val = inst.args
            out.append((VMAOp.A_SETTBL, r(int(tbl)), r(int(key)), r(int(val)), None))
        elif op == IROp.APPEND_ARRAY:
            tbl, start_idx, val, expand = inst.args
            packed_c = (int(start_idx) << 1) | (1 if expand else 0)
            out.append((VMAOp.A_APPARR, r(int(tbl)), r(int(val)), packed_c, None))
        elif op == IROp.BINARY_OP:
            op_name, lhs, rhs = inst.args
            vma_op = self._select_binary_opcode(str(op_name), int(lhs), int(rhs), inst, proto)
            out.append((vma_op, r(inst.dst or 0), r(int(lhs)), r(int(rhs)), None))
        elif op == IROp.UNARY_OP:
            op_name, operand = inst.args
            out.append((UN_OP_TO_VMA[str(op_name)], r(inst.dst or 0), r(int(operand)), 0, None))
        elif op == IROp.CLOSURE:
            (child_proto_id,) = inst.args
            out.append((VMAOp.A_CLOSURE, r(inst.dst or 0), int(child_proto_id), 0, None))
        elif op == IROp.CALL:
            fn_slot, arg_slots, last_is_multret, num_results = inst.args
            mapped_args = tuple(r(int(s)) for s in arg_slots)
            cd_idx = self._register_call_desc(call_descs, mapped_args, bool(last_is_multret), int(num_results))
            dst_reg = r(inst.dst) if inst.dst is not None else 0
            out.append((VMAOp.A_CALL, dst_reg, r(int(fn_slot)), cd_idx, None))
        elif op == IROp.VARARG:
            (num_results,) = inst.args
            enc_b = 0xFFFF if int(num_results) == -1 else (int(num_results) & 0x7FFF)
            out.append((VMAOp.A_VARARG, r(inst.dst or 0), enc_b, 0, None))
        elif op == IROp.PREP_ITER:
            r0, r1, r2 = inst.args
            cd_idx = self._register_call_desc(call_descs, (r(int(r0)), r(int(r1)), r(int(r2))), False, 3)
            out.append((VMAOp.A_PREPITER, r(inst.dst or 0), cd_idx, 0, None))
        elif op == IROp.JUMP:
            (target_blk,) = inst.args
            out.append((VMAOp.A_JMP, 0, 0, 0, int(target_blk)))
        elif op == IROp.BRANCH:
            cond, t_blk, f_blk = inst.args
            out.append((VMAOp.A_JMPTRUE, r(int(cond)), 0, 0, int(t_blk)))
            out.append((VMAOp.A_JMP, 0, 0, 0, int(f_blk)))
        elif op == IROp.RETURN:
            val_slots, last_is_multret = inst.args
            mapped_vals = tuple(r(int(s)) for s in val_slots)
            cd_idx = self._register_call_desc(call_descs, mapped_vals, bool(last_is_multret), 0)
            out.append((VMAOp.A_RET, 0, cd_idx, 1 if last_is_multret else 0, None))
        else:
            raise ValueError(f"Unsupported IR opcode in WraithRegIR: {op}")

    @staticmethod
    def _register_call_desc(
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
        call_descs.append(desc)
        return len(call_descs) - 1
