from wraithbyte.diversification import VMADiversificationProfile
from wraithbyte.serialization import OpaqueRuntimeLayout, encode_encrypted_base85_blob
from wraithbyte.virtualization.vm_a.bytecode import LAYOUT_PERMUTATIONS, VMAOp


class VMARuntimeGenerator:
    @classmethod
    def generate_luau_runtime(
        cls,
        profile: VMADiversificationProfile,
        wb1a_blob: bytes,
        layout: OpaqueRuntimeLayout,
        blob_hash: int = 0,
    ) -> str:
        b85_payload = encode_encrypted_base85_blob(
            raw_blob=wb1a_blob,
            initial_key=layout.b85_init_a,
            mult_key=layout.b85_mult_a,
            add_key=layout.b85_add_a,
            fallback_key=layout.b85_fall_a,
            feistel_k1=layout.feistel_k1_a,
            feistel_k2=layout.feistel_k2_a,
        )

        p0, p1, p2 = LAYOUT_PERMUTATIONS[profile.layout_permutation_id]
        k_op, k_a, k_b, k_c = layout.vma_inst_perm
        slot_keys = [k_a, k_b, k_c]
        s0, s1, s2 = slot_keys[p0], slot_keys[p1], slot_keys[p2]

        pa = layout.proto_a_keys
        handler_table = cls._build_handler_table(profile.handler_shuffle, layout, indent="    ")

        return f"""
local WB1A_B85 = [=======[{b85_payload}]=======]
local VMA_PROTOS = {{}}
local VMA_DISPATCH = {{}}

local function vma_decode_blob(raw_b85)
    if #raw_b85 == 0 then return end
    local enc_bytes = _wb_b85_dec(raw_b85)
    local feistel_out = _wb_rolling_unmask(enc_bytes, {layout.b85_mult_a}, {layout.b85_add_a}, {layout.b85_fall_a}, {layout.feistel_k1_a}, {layout.feistel_k2_a})
    if #feistel_out == 0 then return end
    local xiv, xmult, xadd = {layout.outer_xor_iv_a}, {layout.outer_xor_mult_a}, {layout.outer_xor_add_a}
    local xstate = _wb_band(xiv, 255)
    local n_fo = #feistel_out
    local bytes = {{}}
    for xi = 1, n_fo do
        bytes[xi] = _wb_bxor(feistel_out[xi], xstate)
        xstate = _wb_band(xstate * xmult + xadd, 255)
    end
    local expected_hash = {blob_hash}
    if expected_hash ~= 0 then
        local h = 2166136261
        for hi = 1, n_fo do
            local b = bytes[hi]
            local lo = _wb_band(_wb_lshift(h, 5), 4294967295)
            local hb = _wb_band(_wb_rshift(h, 27), 4294967295)
            h = _wb_band(_wb_bxor(_wb_bor(lo, hb), b), 4294967295)
        end
        if h ~= expected_hash then return end
    end
    local pos = 1
    if bytes[pos] ~= 87 or bytes[pos+1] ~= 66 or bytes[pos+2] ~= 77 or bytes[pos+3] ~= 68 then
        return
    end
    pos += 36
    local function read_u8()
        local v = bytes[pos]
        pos += 1
        return v
    end
    local function read_u16()
        local b0, b1 = bytes[pos], bytes[pos + 1]
        pos += 2
        return b0 + b1 * 256
    end
    local function read_u32()
        local b0, b1, b2, b3 = bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]
        pos += 4
        return b0 + b1 * 256 + b2 * 65536 + b3 * 16777216
    end

    local m0, m1, m2, m3 = read_u8(), read_u8(), read_u8(), read_u8()
    if m0 ~= 87 or m1 ~= 66 or m2 ~= 49 or m3 ~= 65 then
        return
    end
    local ver = read_u8()
    local _hoa = read_u8()
    local layout_id = read_u8()
    local salt = read_u32()
    local n_dispatch = read_u8()
    for _ = 1, n_dispatch do
        local code = read_u8()
        local hidx = read_u8()
        VMA_DISPATCH[code] = hidx
    end
    if ver ~= 3 or layout_id ~= {profile.layout_permutation_id} then
        return
    end

    local pool_count = read_u16()
    local pool = {{}}
    for pi = 0, pool_count - 1 do
        local slen = read_u32()
        local chars = {{}}
        local pool_key = _wb_bxor({profile.const_xor_key}, _wb_band(pi * 55 + 19, 255))
        for j = 0, slen - 1 do
            local eb = read_u8()
            local kb = _wb_band(pool_key + j * {profile.const_stride}, 255)
            chars[j + 1] = _wb_char(_wb_bxor(eb, kb))
        end
        pool[pi] = _wb_concat(chars)
    end

    local proto_count = read_u16()

    for _ = 1, proto_count do
        local proto_id, num_params, is_vararg_b, max_regs
        if {layout.header_order_a} == 0 then
            proto_id = read_u16()
            num_params = read_u8()
            is_vararg_b = read_u8()
            max_regs = read_u16()
        elseif {layout.header_order_a} == 1 then
            max_regs = read_u16()
            proto_id = read_u16()
            is_vararg_b = read_u8()
            num_params = read_u8()
        elseif {layout.header_order_a} == 2 then
            num_params = read_u8()
            max_regs = read_u16()
            proto_id = read_u16()
            is_vararg_b = read_u8()
        else
            is_vararg_b = read_u8()
            num_params = read_u8()
            max_regs = read_u16()
            proto_id = read_u16()
        end
        local is_vararg = (is_vararg_b == 1)
        local num_upvals = read_u16()
        local num_captured = read_u16()
        local num_consts = read_u16()
        local proto_key = read_u32()

        local upvals = {{}}
        for u = 1, num_upvals do
            local in_stack = (read_u8() == 1)
            local p_slot = read_u16()
            upvals[u] = {{ [{layout.upval_mode_key}] = in_stack, [{layout.upval_slot_key}] = p_slot }}
        end

        local captured = {{}}
        for c = 1, num_captured do
            captured[c] = read_u16()
        end

        local consts = {{}}
        for k = 0, num_consts - 1 do
            local tag = read_u8()
            if tag == 160 then
                consts[k] = nil
            elseif tag == 161 then
                consts[k] = false
            elseif tag == 162 then
                consts[k] = true
            elseif tag == 163 then
                local enc = {{}}
                local f64_iv = _wb_band(proto_id * {profile.str_iv_lo} + k * {profile.str_iv_hi}, 255)
                local eff_key = _wb_bxor({profile.const_xor_key}, f64_iv)
                for j = 0, 7 do
                    enc[j + 1] = read_u8()
                end
                consts[k] = {{false, enc, eff_key, {profile.const_stride}}}
            elseif tag == 165 then
                local pi = read_u16()
                consts[k] = pool[pi]
            else
                return
            end
        end

        local num_cd = read_u16()
        local call_descs = {{}}
        for ci = 0, num_cd - 1 do
            local flags = read_u8()
            local res_enc = read_u16()
            local nargs = read_u16()
            local aregs = {{}}
            for ai = 1, nargs do
                aregs[ai] = read_u16()
            end
            call_descs[ci] = {{
                [{layout.cd_flag_key}] = (_wb_band(flags, 1) == 1),
                [{layout.cd_res_key}] = if res_enc == 65535 then -1 else res_enc,
                [{layout.cd_args_key}] = aregs,
                [{layout.cd_nargs_key}] = nargs,
            }}
        end

        local num_insts = read_u32()
        local insts = {{}}
        local p_mul1 = _wb_band((proto_id + 1) * {profile.inst_pmix_lo}, 4294967295)
        local p_mul2 = _wb_band((proto_id + 7) * {profile.inst_pmix_hi}, 4294967295)
        local proto_key_shr = _wb_rshift(proto_key, 1)

        for idx = 0, num_insts - 1 do
            local enc_lo = read_u32()
            local enc_hi = read_u32()
            local m_lo = _wb_bxor(proto_key, p_mul1, _wb_band((idx + 1) * {profile.inst_imix_lo}, 4294967295))
            local m_hi = _wb_bxor(proto_key_shr, p_mul2, _wb_band((idx + 3) * {profile.inst_imix_hi}, 4294967295))
            local w_lo = _wb_bxor(enc_lo, m_lo)
            local w_hi = _wb_bxor(enc_hi, m_hi)

            local op = _wb_band(w_lo, 255)
            local f0 = _wb_band(_wb_rshift(w_lo, 8), 65535)
            local f1 = _wb_bor(_wb_rshift(w_lo, 24), _wb_lshift(_wb_band(w_hi, 255), 8))
            local f2 = _wb_band(_wb_rshift(w_hi, 8), 65535)
            local chk = _wb_band(_wb_rshift(w_hi, 24), 255)
            local exp_chk = _wb_band(op * 31 + f0 + f1 * 7 + f2 * 13, 255)
            if chk ~= exp_chk then
                return
            end
            insts[idx + 1] = {{ [{k_op}] = op, [{s0}] = f0, [{s1}] = f1, [{s2}] = f2 }}
        end

        local _crc = read_u32()
        VMA_PROTOS[proto_id] = {{
            [{pa[0]}] = proto_id,
            [{pa[1]}] = num_params,
            [{pa[2]}] = is_vararg,
            [{pa[3]}] = max_regs,
            [{pa[4]}] = upvals,
            [{pa[5]}] = captured,
            [{pa[6]}] = consts,
            [{pa[7]}] = call_descs,
            [{pa[8]}] = insts,
        }}
    end
end

local function vma_execute(proto, upvals, env, Bridge, ...)
    local R = {{}}
    local cells = {{}}
    local packed_in = _wb_pack(...)
    local n_in = packed_in.n
    local n_params = proto[{pa[1]}]
    for i = 1, n_params do
        R[i - 1] = packed_in[i]
    end
    local varargs = {{ [{layout.tuple_len_key}] = 0 }}
    if proto[{pa[2]}] and n_in > n_params then
        local vc = n_in - n_params
        varargs[{layout.tuple_len_key}] = vc
        for i = 1, vc do
            varargs[i] = packed_in[n_params + i]
        end
    end

    local insts = proto[{pa[8]}]
    local consts = proto[{pa[6]}]
    local call_descs = proto[{pa[7]}]
    local pc = 1
    local _vma_ret = {{}}
    local vma_h = {{}}
{handler_table}
    while true do
        local inst = insts[pc]
        pc += 1
        local np = vma_h[VMA_DISPATCH[inst[{k_op}]]](inst)
        if np then
            if np == 0 then break end
            pc = np
        end
    end
    return _wb_unpack(_vma_ret[1], 1, _vma_ret[2])
end
"""

    @classmethod
    def _build_handler_table(
        cls,
        handler_shuffle: tuple[str, ...],
        layout: OpaqueRuntimeLayout,
        indent: str = "    ",
    ) -> str:
        if not handler_shuffle:
            return ""
        lines: list[str] = []
        for i, mnem_str in enumerate(handler_shuffle):
            h_idx = i + 1
            try:
                mnem = VMAOp(mnem_str)
            except ValueError:
                continue
            body = cls._handler_body(mnem, layout, indent + "    ", for_ft=True)
            lines.append(f"{indent}vma_h[{h_idx}] = function(inst)")
            lines.append(body)
            lines.append(f"{indent}end")
        return "\n".join(lines)

    @classmethod
    def _build_handler_idx_dispatch(
        cls,
        handler_shuffle: tuple[str, ...],
        layout: OpaqueRuntimeLayout,
        indent: str,
    ) -> str:
        if not handler_shuffle:
            return f"{indent}return"
        lines: list[str] = []
        for i, mnem_str in enumerate(handler_shuffle):
            h_idx = i + 1
            try:
                mnem = VMAOp(mnem_str)
            except ValueError:
                continue
            body = cls._handler_body(mnem, layout, indent + "    ")
            kw = "if" if i == 0 else "elseif"
            lines.append(f"{indent}{kw} h_idx == {h_idx} then\n{body}")
        if not lines:
            return f"{indent}return"
        return "\n".join(lines) + f"\n{indent}end"

    @classmethod
    def _handler_body(cls, mnem: VMAOp, layout: OpaqueRuntimeLayout, ind: str, for_ft: bool = False) -> str:
        _, k_a, k_b, k_c = layout.vma_inst_perm
        uv_k = layout.upval_val_key
        t_tag = layout.tuple_tag_key
        t_len = layout.tuple_len_key
        cd_f = layout.cd_flag_key
        cd_r = layout.cd_res_key
        cd_a = layout.cd_args_key
        cd_n = layout.cd_nargs_key

        if mnem == VMAOp.A_LOADK:
            return (
                f"{ind}local c = consts[inst[{k_b}]]\n"
                f"{ind}if _wb_type(c) == _wb_str_tbl then\n"
                f"{ind}    local enc, fk, cs = c[1][2], c[1][3], c[1][4]\n"
                f"{ind}    local chars = {{}}\n"
                f"{ind}    for j = 0, 7 do chars[j+1] = _wb_char(_wb_bxor(enc[j+1], _wb_band(fk + j*cs, 255))) end\n"
                f"{ind}    c = _wb_unpack_f(_wb_str_f64_le, _wb_concat(chars))\n"
                f"{ind}    consts[inst[{k_b}]] = c\n"
                f"{ind}end\n"
                f"{ind}R[inst[{k_a}]] = c"
            )
        if mnem == VMAOp.A_MOVE:
            return f"{ind}R[inst[{k_a}]] = R[inst[{k_b}]]"
        if mnem == VMAOp.A_BOXCELL:
            return f"{ind}cells[inst[{k_a}]] = {{ [{uv_k}] = R[inst[{k_a}]] }}"
        if mnem == VMAOp.A_GETCELL:
            return f"{ind}local c = cells[inst[{k_b}]]\n{ind}R[inst[{k_a}]] = if c then c[{uv_k}] else R[inst[{k_b}]]"
        if mnem == VMAOp.A_SETCELL:
            return f"{ind}local c = cells[inst[{k_a}]]\n{ind}if c then c[{uv_k}] = R[inst[{k_b}]] else cells[inst[{k_a}]] = {{ [{uv_k}] = R[inst[{k_b}]] }} end"
        if mnem == VMAOp.A_GETUPVAL:
            return f"{ind}R[inst[{k_a}]] = upvals[inst[{k_b}] + 1][{uv_k}]"
        if mnem == VMAOp.A_SETUPVAL:
            return f"{ind}upvals[inst[{k_a}] + 1][{uv_k}] = R[inst[{k_b}]]"
        if mnem == VMAOp.A_GETENV:
            return f"{ind}R[inst[{k_a}]] = env[consts[inst[{k_b}]]]"
        if mnem == VMAOp.A_SETENV:
            return f"{ind}env[consts[inst[{k_b}]]] = R[inst[{k_a}]]"
        if mnem == VMAOp.A_NEWTBL:
            return f"{ind}R[inst[{k_a}]] = {{}}"
        if mnem == VMAOp.A_GETTBL:
            return f"{ind}R[inst[{k_a}]] = R[inst[{k_b}]][R[inst[{k_c}]]]"
        if mnem == VMAOp.A_SETTBL:
            return f"{ind}R[inst[{k_a}]][R[inst[{k_b}]]] = R[inst[{k_c}]]"
        if mnem == VMAOp.A_APPARR:
            return (
                f"{ind}local tbl = R[inst[{k_a}]]\n"
                f"{ind}local val = R[inst[{k_b}]]\n"
                f"{ind}local s_idx = _wb_rshift(inst[{k_c}], 1)\n"
                f"{ind}local expand = (_wb_band(inst[{k_c}], 1) == 1)\n"
                f"{ind}if expand and _wb_type(val) == _wb_str_tbl and val[{t_tag}] then\n"
                f"{ind}    for ti = 1, val[{t_len}] do tbl[s_idx + ti - 1] = val[ti] end\n"
                f"{ind}else\n"
                f"{ind}    tbl[s_idx] = val\n"
                f"{ind}end"
            )
        if mnem == VMAOp.A_ADD:
            return f"{ind}R[inst[{k_a}]] = R[inst[{k_b}]] + R[inst[{k_c}]]"
        if mnem == VMAOp.A_SUB:
            return f"{ind}R[inst[{k_a}]] = R[inst[{k_b}]] - R[inst[{k_c}]]"
        if mnem == VMAOp.A_MUL:
            return f"{ind}R[inst[{k_a}]] = R[inst[{k_b}]] * R[inst[{k_c}]]"
        if mnem == VMAOp.A_DIV:
            return f"{ind}R[inst[{k_a}]] = R[inst[{k_b}]] / R[inst[{k_c}]]"
        if mnem == VMAOp.A_IDIV:
            return f"{ind}R[inst[{k_a}]] = R[inst[{k_b}]] // R[inst[{k_c}]]"
        if mnem == VMAOp.A_MOD:
            return f"{ind}R[inst[{k_a}]] = R[inst[{k_b}]] % R[inst[{k_c}]]"
        if mnem == VMAOp.A_POW:
            return f"{ind}R[inst[{k_a}]] = R[inst[{k_b}]] ^ R[inst[{k_c}]]"
        if mnem == VMAOp.A_CONCAT:
            return f"{ind}R[inst[{k_a}]] = R[inst[{k_b}]] .. R[inst[{k_c}]]"
        if mnem == VMAOp.A_EQ:
            return f"{ind}R[inst[{k_a}]] = (R[inst[{k_b}]] == R[inst[{k_c}]])"
        if mnem == VMAOp.A_NE:
            return f"{ind}R[inst[{k_a}]] = (R[inst[{k_b}]] ~= R[inst[{k_c}]])"
        if mnem == VMAOp.A_LT:
            return f"{ind}R[inst[{k_a}]] = (R[inst[{k_b}]] < R[inst[{k_c}]])"
        if mnem == VMAOp.A_LE:
            return f"{ind}R[inst[{k_a}]] = (R[inst[{k_b}]] <= R[inst[{k_c}]])"
        if mnem == VMAOp.A_GT:
            return f"{ind}R[inst[{k_a}]] = (R[inst[{k_b}]] > R[inst[{k_c}]])"
        if mnem == VMAOp.A_GE:
            return f"{ind}R[inst[{k_a}]] = (R[inst[{k_b}]] >= R[inst[{k_c}]])"
        if mnem == VMAOp.A_NEG:
            return f"{ind}R[inst[{k_a}]] = -R[inst[{k_b}]]"
        if mnem == VMAOp.A_NOT:
            return f"{ind}R[inst[{k_a}]] = not R[inst[{k_b}]]"
        if mnem == VMAOp.A_LEN:
            return f"{ind}R[inst[{k_a}]] = #R[inst[{k_b}]]"
        if mnem == VMAOp.A_JMP:
            if for_ft:
                return f"{ind}return inst[{k_b}]"
            return f"{ind}pc = inst[{k_b}]"
        if mnem == VMAOp.A_JMPTRUE:
            if for_ft:
                return f"{ind}if R[inst[{k_a}]] then return inst[{k_b}] end"
            return f"{ind}if R[inst[{k_a}]] then pc = inst[{k_b}] end"
        if mnem == VMAOp.A_JMPFALSE:
            if for_ft:
                return f"{ind}if not R[inst[{k_a}]] then return inst[{k_b}] end"
            return f"{ind}if not R[inst[{k_a}]] then pc = inst[{k_b}] end"
        if mnem == VMAOp.A_CLOSURE:
            return f"{ind}R[inst[{k_a}]] = Bridge[3](inst[{k_b}], R, cells, upvals)"
        if mnem == VMAOp.A_CALL:
            return (
                f"{ind}local cd = call_descs[inst[{k_c}]]\n"
                f"{ind}local fn = R[inst[{k_b}]]\n"
                f"{ind}local args, nargs = Bridge[1](R, cd[{cd_a}], cd[{cd_n}], cd[{cd_f}])\n"
                f"{ind}local res = _wb_pack(fn(_wb_unpack(args, 1, nargs)))\n"
                f"{ind}if cd[{cd_r}] == -1 then\n"
                f"{ind}    res[{t_tag}] = true\n"
                f"{ind}    res[{t_len}] = res.n\n"
                f"{ind}    R[inst[{k_a}]] = res\n"
                f"{ind}elseif cd[{cd_r}] > 0 then\n"
                f"{ind}    for ri = 1, cd[{cd_r}] do R[inst[{k_a}] + ri - 1] = res[ri] end\n"
                f"{ind}end"
            )
        if mnem == VMAOp.A_VARARG:
            return (
                f"{ind}if inst[{k_b}] == 65535 then\n"
                f"{ind}    local vn = varargs[{t_len}]\n"
                f"{ind}    local t = {{ [{t_tag}] = true, [{t_len}] = vn }}\n"
                f"{ind}    for vi = 1, vn do t[vi] = varargs[vi] end\n"
                f"{ind}    R[inst[{k_a}]] = t\n"
                f"{ind}else\n"
                f"{ind}    for vi = 1, inst[{k_b}] do R[inst[{k_a}] + vi - 1] = varargs[vi] end\n"
                f"{ind}end"
            )
        if mnem == VMAOp.A_PREPITER:
            return (
                f"{ind}local cd = call_descs[inst[{k_b}]]\n"
                f"{ind}local r0 = R[cd[{cd_a}][1]]\n"
                f"{ind}local r1 = R[cd[{cd_a}][2]]\n"
                f"{ind}local r2 = R[cd[{cd_a}][3]]\n"
                f"{ind}local f, s, c = Bridge[4](r0, r1, r2)\n"
                f"{ind}R[inst[{k_a}]], R[inst[{k_a}] + 1], R[inst[{k_a}] + 2] = f, s, c"
            )
        if mnem == VMAOp.A_RET:
            if for_ft:
                return (
                    f"{ind}local cd = call_descs[inst[{k_b}]]\n"
                    f"{ind}local rvals, nret = Bridge[1](R, cd[{cd_a}], cd[{cd_n}], inst[{k_c}] == 1)\n"
                    f"{ind}_vma_ret[1] = rvals; _vma_ret[2] = nret\n"
                    f"{ind}return 0"
                )
            return (
                f"{ind}local cd = call_descs[inst[{k_b}]]\n"
                f"{ind}local rvals, nret = Bridge[1](R, cd[{cd_a}], cd[{cd_n}], inst[{k_c}] == 1)\n"
                f"{ind}return _wb_unpack(rvals, 1, nret)"
            )
        if mnem == VMAOp.A_FMA:
            return f"{ind}R[inst[{k_a}]] = R[inst[{k_a}]] * R[inst[{k_b}]] + R[inst[{k_c}]]"
        if mnem == VMAOp.A_FMS:
            return f"{ind}R[inst[{k_a}]] = R[inst[{k_a}]] * R[inst[{k_b}]] - R[inst[{k_c}]]"
        if mnem == VMAOp.A_GETTBLK:
            return f"{ind}R[inst[{k_a}]] = R[inst[{k_b}]][consts[inst[{k_c}]]]"
        if mnem == VMAOp.A_SETTBLK:
            return f"{ind}R[inst[{k_a}]][consts[inst[{k_b}]]] = R[inst[{k_c}]]"
        if mnem == VMAOp.A_NEZERO:
            return f"{ind}R[inst[{k_a}]] = (R[inst[{k_b}]] ~= 0)"
        if mnem == VMAOp.A_JMPNZ:
            if for_ft:
                return f"{ind}if R[inst[{k_a}]] ~= 0 then return inst[{k_b}] end"
            return f"{ind}if R[inst[{k_a}]] ~= 0 then pc = inst[{k_b}] end"
        if mnem == VMAOp.A_INCR:
            return f"{ind}R[inst[{k_a}]] = R[inst[{k_b}]] + 1"
        if mnem == VMAOp.A_DECR:
            return f"{ind}R[inst[{k_a}]] = R[inst[{k_b}]] - 1"
        if mnem == VMAOp.A_ADD_K:
            return (
                f"{ind}local ck = consts[inst[{k_c}]]\n"
                f"{ind}if _wb_type(ck) == _wb_str_tbl then\n"
                f"{ind}    local enc, fk, cs = ck[1][2], ck[1][3], ck[1][4]\n"
                f"{ind}    local chars = {{}}\n"
                f"{ind}    for j = 0, 7 do chars[j+1] = _wb_char(_wb_bxor(enc[j+1], _wb_band(fk + j*cs, 255))) end\n"
                f"{ind}    ck = _wb_unpack_f(_wb_str_f64_le, _wb_concat(chars))\n"
                f"{ind}    consts[inst[{k_c}]] = ck\n"
                f"{ind}end\n"
                f"{ind}R[inst[{k_a}]] = R[inst[{k_b}]] + ck"
            )
        if mnem == VMAOp.A_MUL_K:
            return (
                f"{ind}local ck = consts[inst[{k_c}]]\n"
                f"{ind}if _wb_type(ck) == _wb_str_tbl then\n"
                f"{ind}    local enc, fk, cs = ck[1][2], ck[1][3], ck[1][4]\n"
                f"{ind}    local chars = {{}}\n"
                f"{ind}    for j = 0, 7 do chars[j+1] = _wb_char(_wb_bxor(enc[j+1], _wb_band(fk + j*cs, 255))) end\n"
                f"{ind}    ck = _wb_unpack_f(_wb_str_f64_le, _wb_concat(chars))\n"
                f"{ind}    consts[inst[{k_c}]] = ck\n"
                f"{ind}end\n"
                f"{ind}R[inst[{k_a}]] = R[inst[{k_b}]] * ck"
            )
        if mnem == VMAOp.A_EQ_K:
            return (
                f"{ind}local ck = consts[inst[{k_c}]]\n"
                f"{ind}if _wb_type(ck) == _wb_str_tbl then\n"
                f"{ind}    local enc, fk, cs = ck[1][2], ck[1][3], ck[1][4]\n"
                f"{ind}    local chars = {{}}\n"
                f"{ind}    for j = 0, 7 do chars[j+1] = _wb_char(_wb_bxor(enc[j+1], _wb_band(fk + j*cs, 255))) end\n"
                f"{ind}    ck = _wb_unpack_f(_wb_str_f64_le, _wb_concat(chars))\n"
                f"{ind}    consts[inst[{k_c}]] = ck\n"
                f"{ind}end\n"
                f"{ind}R[inst[{k_a}]] = (R[inst[{k_b}]] == ck)"
            )
        if mnem == VMAOp.A_NEQ_K:
            return (
                f"{ind}local ck = consts[inst[{k_c}]]\n"
                f"{ind}if _wb_type(ck) == _wb_str_tbl then\n"
                f"{ind}    local enc, fk, cs = ck[1][2], ck[1][3], ck[1][4]\n"
                f"{ind}    local chars = {{}}\n"
                f"{ind}    for j = 0, 7 do chars[j+1] = _wb_char(_wb_bxor(enc[j+1], _wb_band(fk + j*cs, 255))) end\n"
                f"{ind}    ck = _wb_unpack_f(_wb_str_f64_le, _wb_concat(chars))\n"
                f"{ind}    consts[inst[{k_c}]] = ck\n"
                f"{ind}end\n"
                f"{ind}R[inst[{k_a}]] = (R[inst[{k_b}]] ~= ck)"
            )
        raise ValueError(f"Unhandled VMAOp {mnem}")
