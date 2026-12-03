from wraithbyte.diversification import VMBDiversificationProfile
from wraithbyte.serialization import OpaqueRuntimeLayout, encode_encrypted_base85_blob
from wraithbyte.virtualization.vm_b.bytecode import VMBOp


class VMBRuntimeGenerator:
    @classmethod
    def generate_luau_runtime(
        cls,
        profile: VMBDiversificationProfile,
        wb1b_blob: bytes,
        layout: OpaqueRuntimeLayout,
        blob_hash: int = 0,
    ) -> str:
        b85_payload = encode_encrypted_base85_blob(
            raw_blob=wb1b_blob,
            initial_key=layout.b85_init_b,
            mult_key=layout.b85_mult_b,
            add_key=layout.b85_add_b,
            fallback_key=layout.b85_fall_b,
            feistel_k1=layout.feistel_k1_b,
            feistel_k2=layout.feistel_k2_b,
        )

        k_op, k_u1, k_u2 = layout.vmb_inst_perm
        pb = layout.proto_b_keys
        handlers_chain = cls._build_handler_idx_dispatch(profile.handler_shuffle, layout)

        return f"""
local WB1B_B85 = [=======[{b85_payload}]=======]
local VMB_PROTOS = {{}}
local VMB_DISPATCH = {{}}
local VMB_ARITY = {{}}

local function vmb_decode_blob(raw_b85)
    if #raw_b85 == 0 then return end
    local enc_bytes = _wb_b85_dec(raw_b85)
    local feistel_out = _wb_rolling_unmask(enc_bytes, {layout.b85_mult_b}, {layout.b85_add_b}, {layout.b85_fall_b}, {layout.feistel_k1_b}, {layout.feistel_k2_b})
    if #feistel_out == 0 then return end
    local xiv, xmult, xadd = {layout.outer_xor_iv_b}, {layout.outer_xor_mult_b}, {layout.outer_xor_add_b}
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
    local function read_u32_be()
        local b0, b1, b2, b3 = bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]
        pos += 4
        return b0 * 16777216 + b1 * 65536 + b2 * 256 + b3
    end
    local function read_uleb()
        local res = 0
        local mult = 1
        while true do
            local b = bytes[pos]
            pos += 1
            res += _wb_band(b, 127) * mult
            if _wb_band(b, 128) == 0 then
                return res
            end
            mult *= 128
        end
    end

    local m0, m1, m2, m3 = read_u8(), read_u8(), read_u8(), read_u8()
    if m0 ~= 87 or m1 ~= 66 or m2 ~= 49 or m3 ~= 66 then
        return
    end
    local ver = read_u8()
    local _hob = read_u8()
    local stream_iv = read_u32_be()
    if ver ~= 4 then
        return
    end
    local n_dispatch = read_u8()
    for _ = 1, n_dispatch do
        local code = read_u8()
        local hidx = read_u8()
        VMB_DISPATCH[code] = hidx
    end
    local n_arity = read_u8()
    for _ = 1, n_arity do
        local hidx = read_u8()
        local ar = read_u8()
        VMB_ARITY[hidx] = ar
    end

    local pool_count = read_uleb()
    local pool = {{}}
    for pi = 0, pool_count - 1 do
        local slen = read_uleb()
        local chars = {{}}
        local pool_key = _wb_band({profile.const_add_key} + pi * 37 + 11, 255)
        for j = 0, slen - 1 do
            local eb = read_u8()
            local db = (eb - pool_key - j * {profile.const_stride}) % 256
            chars[j + 1] = _wb_char(db)
        end
        pool[pi] = _wb_concat(chars)
    end

    local proto_count = read_uleb()

    for _ = 1, proto_count do
        local proto_id = read_uleb()
        local proto_stream_iv = read_u32_be()
        local flags = read_u8()
        local is_vararg = (_wb_band(flags, 1) == 1)
        local num_params, num_locals, max_stack
        if {layout.header_order_b} == 0 then
            num_params = read_uleb()
            num_locals = read_uleb()
            max_stack = read_uleb()
        elseif {layout.header_order_b} == 1 then
            num_locals = read_uleb()
            max_stack = read_uleb()
            num_params = read_uleb()
        elseif {layout.header_order_b} == 2 then
            max_stack = read_uleb()
            num_params = read_uleb()
            num_locals = read_uleb()
        else
            num_locals = read_uleb()
            num_params = read_uleb()
            max_stack = read_uleb()
        end

        local num_consts = read_uleb()
        local consts = {{}}
        for k = 0, num_consts - 1 do
            local tag = read_u8()
            if tag == 16 then
                consts[k] = nil
            elseif tag == 32 then
                consts[k] = false
            elseif tag == 33 then
                consts[k] = true
            elseif tag == 48 then
                local enc = {{}}
                local f64_iv = _wb_band(proto_id * {profile.str_iv_lo} + k * {profile.str_iv_hi}, 255)
                for j = 0, 7 do
                    enc[j + 1] = read_u8()
                end
                consts[k] = {{false, enc, {profile.const_add_key}, {profile.const_stride}, f64_iv}}
            elseif tag == 65 then
                local pi = read_uleb()
                consts[k] = pool[pi]
            else
                return
            end
        end

        local num_upvals = read_uleb()
        local upvals = {{}}
        for u = 1, num_upvals do
            local mode = read_u8()
            local p_slot = read_uleb()
            upvals[u] = {{ [{layout.upval_mode_key}] = (mode == 1), [{layout.upval_slot_key}] = p_slot }}
        end

        local num_cap = read_uleb()
        local captured = {{}}
        for c = 1, num_cap do
            captured[c] = read_uleb()
        end

        local num_insts = read_uleb()
        local stream_len = read_uleb()
        local raw_stream = {{}}
        local state = _wb_band(_wb_bxor(proto_stream_iv, (proto_id + 11) * 73244475), 255)
        for si = 0, stream_len - 1 do
            local enc = read_u8()
            local k = _wb_band(state + si * {profile.stream_step} + {profile.stream_add}, 255)
            raw_stream[si + 1] = _wb_bxor(enc, k)
            state = _wb_band(_wb_bxor(enc, k, (si + 1) * 7), 255)
        end
        local _tag = read_u32_be()

        local spos = 1
        local function s_uleb()
            local res = 0
            local mult = 1
            while true do
                local b = raw_stream[spos]
                spos += 1
                res += _wb_band(b, 127) * mult
                if _wb_band(b, 128) == 0 then
                    return res
                end
                mult *= 128
            end
        end

        local insts = {{}}
        for ii = 1, num_insts do
            local op = raw_stream[spos]
            spos += 1
            local h_idx = VMB_DISPATCH[op]
            local ar = if h_idx then VMB_ARITY[h_idx] else nil
            if ar == nil then
                return
            end
            local u1, u2 = 0, 0
            if ar >= 1 then u1 = s_uleb() end
            if ar >= 2 then u2 = s_uleb() end
            insts[ii] = {{ [{k_op}] = op, [{k_u1}] = u1, [{k_u2}] = u2 }}
        end

        VMB_PROTOS[proto_id] = {{
            [{pb[0]}] = proto_id,
            [{pb[1]}] = num_params,
            [{pb[2]}] = is_vararg,
            [{pb[3]}] = num_locals,
            [{pb[4]}] = max_stack,
            [{pb[5]}] = consts,
            [{pb[6]}] = upvals,
            [{pb[7]}] = captured,
            [{pb[8]}] = insts,
        }}
    end
end

local function vmb_execute(proto, upvals, env, Bridge, ...)
    local S = {{}}
    local sp = 0
    local L = {{}}
    local cells = {{}}
    local packed_in = _wb_pack(...)
    local n_in = packed_in.n
    local n_params = proto[{pb[1]}]
    for i = 1, n_params do
        L[i - 1] = packed_in[i]
    end
    local varargs = {{ [{layout.tuple_len_key}] = 0 }}
    if proto[{pb[2]}] and n_in > n_params then
        local vc = n_in - n_params
        varargs[{layout.tuple_len_key}] = vc
        for i = 1, vc do
            varargs[i] = packed_in[n_params + i]
        end
    end

    local insts = proto[{pb[8]}]
    local consts = proto[{pb[5]}]
    local ip = 1

    while true do
        local inst = insts[ip]
        ip += 1
        local op = inst[{k_op}]
        local h_idx = VMB_DISPATCH[op]
{handlers_chain}
    end
end
"""

    @classmethod
    def _build_handler_idx_dispatch(
        cls,
        handler_shuffle: tuple[str, ...],
        layout: OpaqueRuntimeLayout,
        indent: str = "        ",
    ) -> str:
        if not handler_shuffle:
            return f"{indent}return"
        lines: list[str] = []
        for i, mnem_str in enumerate(handler_shuffle):
            h_idx = i + 1
            try:
                mnem = VMBOp(mnem_str)
            except ValueError:
                continue
            body = cls._handler_body(mnem, layout, indent=indent + "    ")
            kw = "if" if i == 0 else "elseif"
            lines.append(f"{indent}{kw} h_idx == {h_idx} then\n{body}")
        if not lines:
            return f"{indent}return"
        return "\n".join(lines) + f"\n{indent}end"

    @classmethod
    def _handler_body(cls, mnem: VMBOp, layout: OpaqueRuntimeLayout, indent: str) -> str:
        i = indent
        _, k_u1, k_u2 = layout.vmb_inst_perm
        uv_k = layout.upval_val_key
        t_tag = layout.tuple_tag_key
        t_len = layout.tuple_len_key

        def _lazy_f64_be(var: str, const_expr: str) -> str:
            return (
                f"{i}local {var} = {const_expr}\n"
                f"{i}if _wb_type({var}) == _wb_str_tbl then\n"
                f"{i}    local enc, ck, cs, fiv = {var}[1][2], {var}[1][3], {var}[1][4], {var}[1][5]\n"
                f"{i}    local chars = {{}}\n"
                f"{i}    for j = 0, 7 do chars[j+1] = _wb_char((enc[j+1] - ck - j*cs - fiv) % 256) end\n"
                f"{i}    {var} = _wb_unpack_f(_wb_str_f64_be, _wb_concat(chars))\n"
                f"{i}    consts[inst[{k_u1}]] = {var}\n"
                f"{i}end"
            )

        if mnem == VMBOp.B_PUSHK:
            return (
                _lazy_f64_be("kv", f"consts[inst[{k_u1}]]") + "\n"
                f"{i}sp += 1; S[sp] = kv"
            )
        if mnem == VMBOp.B_PUSHNIL:
            return f"{i}sp += 1; S[sp] = nil"
        if mnem == VMBOp.B_PUSHTRUE:
            return f"{i}sp += 1; S[sp] = true"
        if mnem == VMBOp.B_PUSHFALSE:
            return f"{i}sp += 1; S[sp] = false"
        if mnem == VMBOp.B_POP:
            return f"{i}S[sp] = nil; sp -= 1"
        if mnem == VMBOp.B_DUP:
            return f"{i}sp += 1; S[sp] = S[sp - 1]"
        if mnem == VMBOp.B_LOADL:
            return f"{i}sp += 1; S[sp] = L[inst[{k_u1}]]"
        if mnem == VMBOp.B_STOREL:
            return f"{i}L[inst[{k_u1}]] = S[sp]; S[sp] = nil; sp -= 1"
        if mnem == VMBOp.B_BOXCELL:
            return f"{i}cells[inst[{k_u1}]] = {{ [{uv_k}] = L[inst[{k_u1}]] }}"
        if mnem == VMBOp.B_LOADCELL:
            return f"{i}local c = cells[inst[{k_u1}]]\n{i}sp += 1; S[sp] = if c then c[{uv_k}] else L[inst[{k_u1}]]"
        if mnem == VMBOp.B_STORECELL:
            return (
                f"{i}local val = S[sp]; S[sp] = nil; sp -= 1\n"
                f"{i}local c = cells[inst[{k_u1}]]\n"
                f"{i}if c then c[{uv_k}] = val else cells[inst[{k_u1}]] = {{ [{uv_k}] = val }} end"
            )
        if mnem == VMBOp.B_LOADUP:
            return f"{i}sp += 1; S[sp] = upvals[inst[{k_u1}] + 1][{uv_k}]"
        if mnem == VMBOp.B_STOREUP:
            return f"{i}upvals[inst[{k_u1}] + 1][{uv_k}] = S[sp]; S[sp] = nil; sp -= 1"
        if mnem == VMBOp.B_LOADENV:
            return f"{i}sp += 1; S[sp] = env[consts[inst[{k_u1}]]]"
        if mnem == VMBOp.B_STOREENV:
            return f"{i}env[consts[inst[{k_u1}]]] = S[sp]; S[sp] = nil; sp -= 1"
        if mnem == VMBOp.B_NEWTBL:
            return f"{i}sp += 1; S[sp] = {{}}"
        if mnem == VMBOp.B_GETTBL:
            return f"{i}local k = S[sp]; S[sp] = nil; sp -= 1; S[sp] = S[sp][k]"
        if mnem == VMBOp.B_SETTBL:
            return (
                f"{i}local v = S[sp]; local k = S[sp - 1]; local t = S[sp - 2]\n"
                f"{i}S[sp], S[sp - 1], S[sp - 2] = nil, nil, nil; sp -= 3\n"
                f"{i}t[k] = v"
            )
        if mnem == VMBOp.B_APPARR:
            return (
                f"{i}local val = S[sp]; local tbl = S[sp - 1]\n"
                f"{i}S[sp], S[sp - 1] = nil, nil; sp -= 2\n"
                f"{i}local s_idx = inst[{k_u1}]\n"
                f"{i}if inst[{k_u2}] == 1 and _wb_type(val) == _wb_str_tbl and val[{t_tag}] then\n"
                f"{i}    for ti = 1, val[{t_len}] do tbl[s_idx + ti - 1] = val[ti] end\n"
                f"{i}else\n"
                f"{i}    tbl[s_idx] = val\n"
                f"{i}end"
            )
        if mnem == VMBOp.B_ADD:
            return f"{i}local b = S[sp]; S[sp] = nil; sp -= 1; S[sp] = S[sp] + b"
        if mnem == VMBOp.B_SUB:
            return f"{i}local b = S[sp]; S[sp] = nil; sp -= 1; S[sp] = S[sp] - b"
        if mnem == VMBOp.B_MUL:
            return f"{i}local b = S[sp]; S[sp] = nil; sp -= 1; S[sp] = S[sp] * b"
        if mnem == VMBOp.B_DIV:
            return f"{i}local b = S[sp]; S[sp] = nil; sp -= 1; S[sp] = S[sp] / b"
        if mnem == VMBOp.B_IDIV:
            return f"{i}local b = S[sp]; S[sp] = nil; sp -= 1; S[sp] = S[sp] // b"
        if mnem == VMBOp.B_MOD:
            return f"{i}local b = S[sp]; S[sp] = nil; sp -= 1; S[sp] = S[sp] % b"
        if mnem == VMBOp.B_POW:
            return f"{i}local b = S[sp]; S[sp] = nil; sp -= 1; S[sp] = S[sp] ^ b"
        if mnem == VMBOp.B_CONCAT:
            return f"{i}local b = S[sp]; S[sp] = nil; sp -= 1; S[sp] = S[sp] .. b"
        if mnem == VMBOp.B_EQ:
            return f"{i}local b = S[sp]; S[sp] = nil; sp -= 1; S[sp] = (S[sp] == b)"
        if mnem == VMBOp.B_NE:
            return f"{i}local b = S[sp]; S[sp] = nil; sp -= 1; S[sp] = (S[sp] ~= b)"
        if mnem == VMBOp.B_LT:
            return f"{i}local b = S[sp]; S[sp] = nil; sp -= 1; S[sp] = (S[sp] < b)"
        if mnem == VMBOp.B_LE:
            return f"{i}local b = S[sp]; S[sp] = nil; sp -= 1; S[sp] = (S[sp] <= b)"
        if mnem == VMBOp.B_GT:
            return f"{i}local b = S[sp]; S[sp] = nil; sp -= 1; S[sp] = (S[sp] > b)"
        if mnem == VMBOp.B_GE:
            return f"{i}local b = S[sp]; S[sp] = nil; sp -= 1; S[sp] = (S[sp] >= b)"
        if mnem == VMBOp.B_NEG:
            return f"{i}S[sp] = -S[sp]"
        if mnem == VMBOp.B_NOT:
            return f"{i}S[sp] = not S[sp]"
        if mnem == VMBOp.B_LEN:
            return f"{i}S[sp] = #S[sp]"
        if mnem == VMBOp.B_JMP:
            return f"{i}ip = inst[{k_u1}]"
        if mnem == VMBOp.B_JMPT:
            return f"{i}local c = S[sp]; S[sp] = nil; sp -= 1; if c then ip = inst[{k_u1}] end"
        if mnem == VMBOp.B_JMPF:
            return f"{i}local c = S[sp]; S[sp] = nil; sp -= 1; if not c then ip = inst[{k_u1}] end"
        if mnem == VMBOp.B_CLOSURE:
            return f"{i}sp += 1; S[sp] = Bridge[3](inst[{k_u1}], L, cells, upvals)"
        if mnem == VMBOp.B_CALL:
            return (
                f"{i}local nargs = _wb_rshift(inst[{k_u1}], 1)\n"
                f"{i}local last_mr = (_wb_band(inst[{k_u1}], 1) == 1)\n"
                f"{i}local res_enc = inst[{k_u2}]\n"
                f"{i}local base = sp - nargs\n"
                f"{i}local fn = S[base]\n"
                f"{i}local args, total_args = Bridge[2](S, base, nargs, last_mr)\n"
                f"{i}sp = base - 1\n"
                f"{i}local res = _wb_pack(fn(_wb_unpack(args, 1, total_args)))\n"
                f"{i}if res_enc == 65535 then\n"
                f"{i}    res[{t_tag}] = true\n"
                f"{i}    res[{t_len}] = res.n\n"
                f"{i}    sp += 1; S[sp] = res\n"
                f"{i}elseif res_enc > 0 then\n"
                f"{i}    for ri = 1, res_enc do sp += 1; S[sp] = res[ri] end\n"
                f"{i}end"
            )
        if mnem == VMBOp.B_VARARG:
            return (
                f"{i}local res_enc = inst[{k_u1}]\n"
                f"{i}if res_enc == 65535 then\n"
                f"{i}    local vn = varargs[{t_len}]\n"
                f"{i}    local t = {{ [{t_tag}] = true, [{t_len}] = vn }}\n"
                f"{i}    for vi = 1, vn do t[vi] = varargs[vi] end\n"
                f"{i}    sp += 1; S[sp] = t\n"
                f"{i}else\n"
                f"{i}    for vi = 1, res_enc do sp += 1; S[sp] = varargs[vi] end\n"
                f"{i}end"
            )
        if mnem == VMBOp.B_PREPITER:
            return (
                f"{i}local r2 = S[sp]; local r1 = S[sp - 1]; local r0 = S[sp - 2]\n"
                f"{i}local f, s, c = Bridge[4](r0, r1, r2)\n"
                f"{i}S[sp - 2], S[sp - 1], S[sp] = f, s, c"
            )
        if mnem == VMBOp.B_RET:
            return (
                f"{i}local nret_raw = inst[{k_u1}]\n"
                f"{i}local last_mr = (inst[{k_u2}] == 1)\n"
                f"{i}local base = sp - nret_raw\n"
                f"{i}local rvals, total_ret = Bridge[2](S, base, nret_raw, last_mr)\n"
                f"{i}sp = base\n"
                f"{i}return _wb_unpack(rvals, 1, total_ret)"
            )
        if mnem == VMBOp.B_LOAD2:
            return f"{i}sp += 2; S[sp - 1] = L[inst[{k_u1}]]; S[sp] = L[inst[{k_u2}]]"
        if mnem == VMBOp.B_LOADK_STOREL:
            return (
                _lazy_f64_be("kv", f"consts[inst[{k_u1}]]") + "\n"
                f"{i}L[inst[{k_u2}]] = kv"
            )
        if mnem == VMBOp.B_ADD_STOREL:
            return f"{i}local b = S[sp]; local a = S[sp - 1]; S[sp], S[sp - 1] = nil, nil; sp -= 2; L[inst[{k_u1}]] = a + b"
        if mnem == VMBOp.B_SUB_STOREL:
            return f"{i}local b = S[sp]; local a = S[sp - 1]; S[sp], S[sp - 1] = nil, nil; sp -= 2; L[inst[{k_u1}]] = a - b"
        if mnem == VMBOp.B_MUL_STOREL:
            return f"{i}local b = S[sp]; local a = S[sp - 1]; S[sp], S[sp - 1] = nil, nil; sp -= 2; L[inst[{k_u1}]] = a * b"
        if mnem == VMBOp.B_DIV_STOREL:
            return f"{i}local b = S[sp]; local a = S[sp - 1]; S[sp], S[sp - 1] = nil, nil; sp -= 2; L[inst[{k_u1}]] = a / b"
        if mnem == VMBOp.B_MOD_STOREL:
            return f"{i}local b = S[sp]; local a = S[sp - 1]; S[sp], S[sp - 1] = nil, nil; sp -= 2; L[inst[{k_u1}]] = a % b"
        if mnem == VMBOp.B_POW_STOREL:
            return f"{i}local b = S[sp]; local a = S[sp - 1]; S[sp], S[sp - 1] = nil, nil; sp -= 2; L[inst[{k_u1}]] = a ^ b"
        if mnem == VMBOp.B_CONCAT_STOREL:
            return f"{i}local b = S[sp]; local a = S[sp - 1]; S[sp], S[sp - 1] = nil, nil; sp -= 2; L[inst[{k_u1}]] = a .. b"
        if mnem == VMBOp.B_NEG_STOREL:
            return f"{i}L[inst[{k_u2}]] = -L[inst[{k_u1}]]"
        if mnem == VMBOp.B_NOT_STOREL:
            return f"{i}L[inst[{k_u2}]] = not L[inst[{k_u1}]]"
        if mnem == VMBOp.B_LEN_STOREL:
            return f"{i}L[inst[{k_u2}]] = #L[inst[{k_u1}]]"
        if mnem == VMBOp.B_GETENV_STOREL:
            return f"{i}L[inst[{k_u2}]] = env[consts[inst[{k_u1}]]]"
        raise ValueError(f"Unhandled VMBOp {mnem}")
