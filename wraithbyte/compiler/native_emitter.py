from collections import deque
from dataclasses import replace
import math

from wraithbyte.compiler.ir import IRBasicBlock, IRConstantKind, IRFunctionProto, IRInstruction, IROp
from wraithbyte.compiler.regalloc import WraithRegisterAllocator
from wraithbyte.diversification import WraithDRBG
from wraithbyte.security.crypto import (
    WraithCipherSpec,
    derive_env_bound_keys,
    encode_proto_capability,
    mask_upval_descriptor,
)
from wraithbyte.serialization import OpaqueRuntimeLayout
from wraithbyte.virtualization.vm_a.ir import compute_expected_live_guard_tag


_LUAU_BIN_OPS: dict[str, str] = {
    "ADD": "+",
    "SUB": "-",
    "MUL": "*",
    "DIV": "/",
    "IDIV": "//",
    "MOD": "%",
    "POW": "^",
    "CONCAT": "..",
    "EQ": "==",
    "NE": "~=",
    "LT": "<",
    "LE": "<=",
    "GT": ">",
    "GE": ">=",
}


class WraithNativeFunctionEmitter:
    def __init__(self, master_seed: bytes = b"WRAITH_NATIVE_V3") -> None:
        self.master_seed = master_seed
        self._reg_alloc = WraithRegisterAllocator()

    def emit_native_table(
        self,
        native_protos: list[IRFunctionProto],
        layout: OpaqueRuntimeLayout,
        env_keys: tuple[int, int] = (0, 0),
    ) -> str:
        if not native_protos:
            return ""

        lines: list[str] = []
        cspec = layout.cipher_spec or WraithCipherSpec.from_seed(self.master_seed)
        for proto in native_protos:
            cap_id = encode_proto_capability(proto.func_id, cspec.cap_k0, cspec.cap_k1)
            lines.append(self._emit_single_function(proto, cap_id, layout, cspec, env_keys))
        return "\n".join(lines)

    def _emit_single_function(
        self,
        ir_proto: IRFunctionProto,
        cap_id: int,
        layout: OpaqueRuntimeLayout,
        cspec: WraithCipherSpec,
        env_keys: tuple[int, int] = (0, 0),
    ) -> str:
        reachable = self._collect_reachable_blocks(ir_proto)
        proto = replace(ir_proto, blocks=reachable)
        reg_plan = self._reg_alloc.allocate(proto, seed=self.master_seed)
        max_r = max(1, reg_plan.max_regs)
        drbg = WraithDRBG(self.master_seed, f"NATIVE_EMIT_{proto.func_id}")

        t_tag = layout.tuple_tag_key
        t_len = layout.tuple_len_key
        pk_lo = drbg.rand_u32() | 1
        pk_hi = drbg.rand_u32() | 1
        eff_lo, eff_hi = derive_env_bound_keys(pk_lo, pk_hi, env_keys[0], env_keys[1], cspec)

        udescs: list[str] = []
        for u_idx, u in enumerate(proto.upvalues):
            enc_u = mask_upval_descriptor(u.in_stack, u.parent_slot, u_idx, eff_lo, eff_hi)
            udescs.append(str(enc_u))
        upv_lit = "{ " + ", ".join(udescs) + " }"

        str_helpers: list[str] = []
        const_exprs: list[str] = []
        s_key_mask = eff_hi & 0xFF
        for k_idx, c in enumerate(proto.constants):
            if c.kind == IRConstantKind.NIL:
                const_exprs.append("nil")
            elif c.kind == IRConstantKind.BOOL:
                const_exprs.append("true" if c.value else "false")
            elif c.kind == IRConstantKind.NUMBER:
                fval = float(c.value)
                if math.isnan(fval):
                    const_exprs.append("(0/0)")
                elif math.isinf(fval):
                    const_exprs.append("(1/0)" if fval > 0 else "(-1/0)")
                elif fval == 0.0 and math.copysign(1.0, fval) < 0.0:
                    const_exprs.append("(-0.0)")
                elif float(int(fval)) == fval and -100000000 <= int(fval) <= 100000000:
                    ival = int(fval)
                    mask = drbg.rand_range(1000, 65000)
                    if ival >= 0 and ival < 65535:
                        const_exprs.append(f"_wb_bxor({ival ^ mask}, {mask})")
                    else:
                        off = drbg.rand_range(17, 9000)
                        const_exprs.append(f"({ival + off} - {off})")
                else:
                    const_exprs.append(repr(fval))
            elif c.kind == IRConstantKind.STRING:
                s_bytes = str(c.value).encode("utf-8")
                s_key = drbg.rand_range(19, 241)
                enc_arr = ", ".join(str((b ^ ((s_key + i * 13) & 0xFF))) for i, b in enumerate(s_bytes))
                cname = f"_nk_{k_idx}"
                masked_skey = s_key ^ s_key_mask
                str_helpers.append(
                    f"        local function {cname}()\n"
                    f"            local a = {{ {enc_arr} }}\n"
                    f"            local o = {{}}\n"
                    f"            local na = #a\n"
                    f"            local sk = _wb_bxor({masked_skey}, _wb_band(_ks1, 255))\n"
                    f"            for i = 1, na do o[i] = _wb_bxor(a[i], _wb_band(sk + (i - 1) * 13, 255)) end\n"
                    f"            return _wb_buf_str(o, na)\n"
                    f"        end"
                )
                const_exprs.append(f"{cname}()")

        reg_names = [f"_r{i}" for i in range(max_r)]
        reg_decl = f"        local {', '.join(reg_names)}" if max_r <= 40 else "        local _R = {}"

        def r_ref(slot: int) -> str:
            pr = reg_plan.slot_to_reg.get(slot, slot)
            return f"_r{pr}" if max_r <= 40 else f"_R[{pr}]"

        param_inits: list[str] = []
        for p_i in range(proto.num_params):
            param_inits.append(f"        {r_ref(p_i)} = _pin[{p_i + 1}]")

        entry_guard_salt = drbg.rand_range(1, 65530)
        entry_exp_tag = compute_expected_live_guard_tag(entry_guard_salt)
        entry_delta = drbg.rand_range(1025, 65000) | 1

        block_states: dict[int, int] = {}
        used_states: set[int] = {0}
        for blk in proto.blocks:
            st_val = drbg.rand_range(10001, 999999)
            while st_val in used_states:
                st_val = drbg.rand_range(10001, 999999)
            used_states.add(st_val)
            block_states[blk.block_id] = st_val

        decoy_st_1 = drbg.rand_range(10001, 999999)
        while decoy_st_1 in used_states:
            decoy_st_1 = drbg.rand_range(10001, 999999)
        used_states.add(decoy_st_1)

        shuffled_blocks = list(proto.blocks)
        if len(shuffled_blocks) > 1:
            shuffled_blocks = drbg.shuffle(shuffled_blocks)

        captured_set = set(proto.captured_locals)
        block_branches: list[str] = []
        for b_idx, blk in enumerate(shuffled_blocks):
            kw = "if" if b_idx == 0 else "elseif"
            b_lines: list[str] = [f"                {kw} _bst == {block_states[blk.block_id]} then"]
            for inst in blk.instructions:
                b_lines.extend(
                    self._emit_inst_luau(
                        inst=inst,
                        r_ref=r_ref,
                        const_exprs=const_exprs,
                        block_states=block_states,
                        entry_delta=entry_delta,
                        captured_set=captured_set,
                        reg_plan=reg_plan,
                        cspec=cspec,
                        t_tag=t_tag,
                        t_len=t_len,
                        max_r=max_r,
                    )
                )
            block_branches.append("\n".join(b_lines))

        block_branches.append(
            f"                elseif _bst == {decoy_st_1} then\n"
            f"                    _bst = _wb_bxor(_bst, _ks2)"
        )
        cff_body = "\n".join(block_branches) + "\n                else\n                    return\n                end"
        entry_st = block_states[proto.blocks[0].block_id]
        masked_entry_st = entry_st ^ (eff_lo & 0xFFFFF) ^ entry_delta
        str_init_code = ("\n".join(str_helpers) + "\n") if str_helpers else ""

        return (
            f"NATIVE_PROTOS[{cap_id}] = {{\n"
            f"    [1] = {upv_lit},\n"
            f"    [2] = function(upvals, env, Bridge, ...)\n"
            f"        local _elo, _ehi = _wb_eff_pk({pk_lo}, {pk_hi}, false)\n"
            f"        local _ks0, _ks1, _ks2 = _wb_kspine(_elo, _ehi, {pk_lo}, {pk_hi})\n"
            f"{str_init_code}"
            f"        local _pin = _wb_pack(...)\n"
            f"        local _nin = _pin.n\n"
            f"        local _cells = {{}}\n"
            f"{reg_decl}\n"
            + ("\n".join(param_inits) + "\n" if param_inits else "")
            + f"        local _vargs = {{ [{t_len}] = 0 }}\n"
            f"        if {'true' if proto.is_vararg else 'false'} and _nin > {proto.num_params} then\n"
            f"            local _vc = _nin - {proto.num_params}\n"
            f"            _vargs[{t_len}] = _vc\n"
            f"            for _vi = 1, _vc do _vargs[_vi] = _pin[{proto.num_params} + _vi] end\n"
            f"        end\n"
            f"        local _bgate = _wb_bxor(_wb_live_guard({entry_guard_salt}), {entry_exp_tag ^ entry_delta})\n"
            f"        local _bst = _wb_bxor({masked_entry_st}, _wb_band(_ks0, 1048575), _bgate)\n"
            f"        repeat\n"
            f"            if _wb_band(_wb_mul32(_wb_bor(_bst, 1), _wb_bor(_bst, 1)), 3) ~= 1 then continue end\n"
            f"            repeat\n"
            f"{cff_body}\n"
            f"            until true\n"
            f"        until false\n"
            f"    end,\n"
            f"    [3] = {pk_lo},\n"
            f"    [4] = {pk_hi},\n"
            f"}}"
        )

    def _emit_inst_luau(
        self,
        inst: IRInstruction,
        r_ref,
        const_exprs: list[str],
        block_states: dict[int, int],
        entry_delta: int,
        captured_set: set[int],
        reg_plan,
        cspec: WraithCipherSpec,
        t_tag: int,
        t_len: int,
        max_r: int,
    ) -> list[str]:
        ind = "                    "
        op = inst.op
        dst = inst.dst if inst.dst is not None else 0

        if op == IROp.LOAD_CONST:
            (k_idx,) = inst.args
            return [f"{ind}{r_ref(dst)} = {const_exprs[int(k_idx)]}"]
        if op == IROp.MOVE:
            (src,) = inst.args
            if r_ref(dst) == r_ref(int(src)):
                return []
            return [f"{ind}{r_ref(dst)} = {r_ref(int(src))}"]
        if op == IROp.BOX_CELL:
            (slot,) = inst.args
            pr = reg_plan.slot_to_reg.get(int(slot), int(slot))
            return [f"{ind}_cells[{pr}] = _wb_cell_new({r_ref(int(slot))})"]
        if op == IROp.GET_CELL:
            (slot,) = inst.args
            pr = reg_plan.slot_to_reg.get(int(slot), int(slot))
            return [f"{ind}{r_ref(dst)} = if _cells[{pr}] ~= nil then _wb_cell_get(_cells[{pr}]) else {r_ref(int(slot))}"]
        if op == IROp.SET_CELL:
            slot, val = inst.args
            pr = reg_plan.slot_to_reg.get(int(slot), int(slot))
            return [
                f"{ind}if _cells[{pr}] ~= nil then _wb_cell_set(_cells[{pr}], {r_ref(int(val))}) else _cells[{pr}] = _wb_cell_new({r_ref(int(val))}) end"
            ]
        if op == IROp.CLOSE_SCOPE:
            (slots_tup,) = inst.args
            out_s: list[str] = []
            for s in slots_tup:
                if int(s) in captured_set:
                    pr = reg_plan.slot_to_reg.get(int(s), int(s))
                    out_s.append(f"{ind}_cells[{pr}] = nil")
            return out_s
        if op == IROp.ENV_GUARD:
            salt16 = int(inst.args[0]) & 0xFFFF
            exp_tag = compute_expected_live_guard_tag(salt16)
            return [f"{ind}_bgate = _wb_bxor(_bgate, _wb_bxor(_wb_live_guard({salt16}), {exp_tag}))"]
        if op == IROp.GET_UPVAL:
            (u_idx,) = inst.args
            return [f"{ind}{r_ref(dst)} = _wb_cell_get(upvals[{int(u_idx) + 1}])"]
        if op == IROp.SET_UPVAL:
            u_idx, val = inst.args
            return [f"{ind}_wb_cell_set(upvals[{int(u_idx) + 1}], {r_ref(int(val))})"]
        if op == IROp.GET_GLOBAL:
            (k_idx,) = inst.args
            return [f"{ind}{r_ref(dst)} = env[{const_exprs[int(k_idx)]}]"]
        if op == IROp.SET_GLOBAL:
            k_idx, val = inst.args
            return [f"{ind}env[{const_exprs[int(k_idx)]}] = {r_ref(int(val))}"]
        if op == IROp.NEW_TABLE:
            return [f"{ind}{r_ref(dst)} = {{}}"]
        if op == IROp.GET_TABLE:
            tbl, key = inst.args
            return [f"{ind}{r_ref(dst)} = {r_ref(int(tbl))}[{r_ref(int(key))}]"]
        if op == IROp.SET_TABLE:
            tbl, key, val = inst.args
            return [f"{ind}{r_ref(int(tbl))}[{r_ref(int(key))}] = {r_ref(int(val))}"]
        if op == IROp.APPEND_ARRAY:
            tbl, start_idx, val, expand = inst.args
            if expand:
                return [
                    f"{ind}do local _tv = {r_ref(int(val))}; if _wb_type(_tv) == _wb_str_tbl and _tv[{t_tag}] then for _ti = 1, _tv[{t_len}] do {r_ref(int(tbl))}[{int(start_idx)} + _ti - 1] = _tv[_ti] end else {r_ref(int(tbl))}[{int(start_idx)}] = _tv end end"
                ]
            return [f"{ind}{r_ref(int(tbl))}[{int(start_idx)}] = {r_ref(int(val))}"]
        if op == IROp.BINARY_OP:
            bname, lhs, rhs = inst.args
            op_sym = _LUAU_BIN_OPS[str(bname)]
            return [f"{ind}{r_ref(dst)} = ({r_ref(int(lhs))} {op_sym} {r_ref(int(rhs))})"]
        if op == IROp.UNARY_OP:
            uname, operand = inst.args
            u_str = str(uname)
            if u_str == "NEG":
                return [f"{ind}{r_ref(dst)} = (-{r_ref(int(operand))})"]
            if u_str == "NOT":
                return [f"{ind}{r_ref(dst)} = (not {r_ref(int(operand))})"]
            return [f"{ind}{r_ref(dst)} = (#{r_ref(int(operand))})"]
        if op == IROp.CLOSURE:
            (child_id,) = inst.args
            child_cap = encode_proto_capability(int(child_id), cspec.cap_k0, cspec.cap_k1)
            slot_tbl = "{ " + ", ".join(f"[{i}] = _r{i}" for i in range(max_r)) + " }" if max_r <= 40 else "_R"
            return [f"{ind}{r_ref(dst)} = Bridge[3]({child_cap}, {slot_tbl}, _cells, upvals)"]
        if op == IROp.CALL:
            fn_slot, arg_slots, last_mr, num_res = inst.args
            nres = int(num_res)
            slot_tbl = "{ " + ", ".join(f"[{a}] = {r_ref(int(a))}" for a in set(arg_slots)) + " }"
            arg_idx_lit = "{ " + ", ".join(str(int(a)) for a in arg_slots) + " }"
            lines = [
                f"{ind}do",
                f"{ind}    local _ca, _cn = Bridge[1]({slot_tbl}, {arg_idx_lit}, {len(arg_slots)}, {'true' if last_mr else 'false'})",
                f"{ind}    local _cres = _wb_pack({r_ref(int(fn_slot))}(_wb_unpack(_ca, 1, _cn)))",
            ]
            if nres == -1:
                lines.append(f"{ind}    _cres[{t_tag}] = true; _cres[{t_len}] = _cres.n; {r_ref(dst)} = _cres")
            elif nres > 0:
                for ro in range(nres):
                    lines.append(f"{ind}    {r_ref(dst + ro)} = _cres[{ro + 1}]")
            lines.append(f"{ind}end")
            return lines
        if op == IROp.VARARG:
            (num_res,) = inst.args
            nres = int(num_res)
            if nres == -1:
                return [
                    f"{ind}do local _vn = _vargs[{t_len}]; local _vt = {{ [{t_tag}] = true, [{t_len}] = _vn }}; for _i = 1, _vn do _vt[_i] = _vargs[_i] end; {r_ref(dst)} = _vt end"
                ]
            return [f"{ind}{r_ref(dst + ro)} = _vargs[{ro + 1}]" for ro in range(max(0, nres))]
        if op == IROp.PREP_ITER:
            r0, r1, r2 = inst.args
            return [
                f"{ind}{r_ref(dst)}, {r_ref(dst + 1)}, {r_ref(dst + 2)} = Bridge[4]({r_ref(int(r0))}, {r_ref(int(r1))}, {r_ref(int(r2))})"
            ]
        if op == IROp.JUMP:
            (target_id,) = inst.args
            t_masked = block_states[int(target_id)] ^ entry_delta
            return [f"{ind}_bst = _wb_bxor({t_masked}, _bgate)"]
        if op == IROp.BRANCH:
            cond, t_id, f_id = inst.args
            t_m = block_states[int(t_id)] ^ entry_delta
            f_m = block_states[int(f_id)] ^ entry_delta
            return [
                f"{ind}_bst = _wb_bxor(if {r_ref(int(cond))} then {t_m} else {f_m}, _bgate)"
            ]
        if op == IROp.RETURN:
            ret_slots, last_mr = inst.args
            if not ret_slots:
                return [f"{ind}return"]
            slot_tbl = "{ " + ", ".join(f"[{s}] = {r_ref(int(s))}" for s in set(ret_slots)) + " }"
            ret_idx_lit = "{ " + ", ".join(str(int(s)) for s in ret_slots) + " }"
            return [
                f"{ind}do local _rv, _rn = Bridge[1]({slot_tbl}, {ret_idx_lit}, {len(ret_slots)}, {'true' if last_mr else 'false'}); return _wb_unpack(_rv, 1, _rn) end"
            ]
        raise ValueError(f"Unsupported IR opcode in WraithNativeFunctionEmitter: {op}")

    @staticmethod
    def _collect_reachable_blocks(proto: IRFunctionProto) -> list[IRBasicBlock]:
        if not proto.blocks:
            return []
        by_id = {b.block_id: b for b in proto.blocks}
        start = proto.blocks[0].block_id
        visited: set[int] = {start}
        q: deque[int] = deque([start])
        while q:
            bid = q.popleft()
            blk = by_id.get(bid)
            if blk is None or not blk.instructions:
                continue
            term = blk.instructions[-1]
            succs = (int(term.args[0]),) if term.op == IROp.JUMP else (
                (int(term.args[1]), int(term.args[2])) if term.op == IROp.BRANCH else ()
            )
            for s in succs:
                if s in by_id and s not in visited:
                    visited.add(s)
                    q.append(s)
        return [b for b in proto.blocks if b.block_id in visited]
