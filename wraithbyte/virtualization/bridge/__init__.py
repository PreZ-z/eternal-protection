from __future__ import annotations
from typing import TYPE_CHECKING

from wraithbyte.serialization import OpaqueRuntimeLayout
from wraithbyte.virtualization.assignment import ModuleAssignmentPlan, VMTarget

if TYPE_CHECKING:
    from wraithbyte.security import AntiTamperConfig


class CrossVMBridgeGenerator:
    @classmethod
    def generate_luau_prelude(cls, layout: OpaqueRuntimeLayout) -> str:
        m1 = layout.probe_m1
        m2 = layout.probe_m2
        exp_sum = m1 + m2
        return f"""
local _wb_str_tbl = _wb_char(116, 97, 98, 108, 101)
local _wb_str_fn = _wb_char(102, 117, 110, 99, 116, 105, 111, 110)
local _wb_str_iter = _wb_char(95, 95, 105, 116, 101, 114)
local _wb_str_call = _wb_char(95, 95, 99, 97, 108, 108)
local _wb_str_f64_le = _wb_char(60, 100)
local _wb_str_f64_be = _wb_char(62, 100)
local _wb_str_ts = _wb_char(95, 95, 116, 111, 115, 116, 114, 105, 110, 103)
local _wb_str_ni = _wb_char(95, 95, 110, 101, 119, 105, 110, 100, 101, 120)

local _wb_probe_acc = {m1}
if _wb_type(_wb_byte) == _wb_str_fn and _wb_type(_wb_char) == _wb_str_fn then
    _wb_probe_acc += {m2}
end
local _wb_poison = _wb_probe_acc - {exp_sum}

local _wb_trap_mt = {{
    [_wb_str_ts] = function() while true do end end,
    [_wb_str_ni] = function() while true do end end,
}}

local function _wb_b85_dec(raw)
    local out = {{}}
    local n_out = 0
    local cnt = 0
    local acc = 0
    local rlen = #raw
    for idx = 1, rlen do
        local b = _wb_byte(raw, idx)
        if b >= 33 and b <= 117 then
            acc = acc * 85 + (b - 33)
            cnt += 1
            if cnt == 5 then
                out[n_out + 1] = _wb_floor(acc / 16777216) % 256
                out[n_out + 2] = _wb_floor(acc / 65536) % 256
                out[n_out + 3] = _wb_floor(acc / 256) % 256
                out[n_out + 4] = acc % 256
                n_out += 4
                cnt = 0
                acc = 0
            end
        end
    end
    if cnt >= 2 then
        for _ = cnt + 1, 5 do
            acc = acc * 85 + 84
        end
        if cnt >= 2 then
            n_out += 1
            out[n_out] = _wb_floor(acc / 16777216) % 256
        end
        if cnt >= 3 then
            n_out += 1
            out[n_out] = _wb_floor(acc / 65536) % 256
        end
        if cnt >= 4 then
            n_out += 1
            out[n_out] = _wb_floor(acc / 256) % 256
        end
    end
    return out
end

local function _wb_rolling_unmask(arr, mult_k, add_k, fall_k, fk1, fk2)
    local alen = #arr
    if alen < 2 then
        return {{}}
    end
    local st = (arr[1] + _wb_poison) % 256
    if st == 0 then
        st = fall_k
    end
    local out = {{}}
    local dlen = alen - 1
    for idx = 1, dlen do
        if st == 0 then
            st = fall_k
        end
        local eb = arr[idx + 1]
        local fb = (eb - st) % 256
        local pos0 = idx - 1
        local L = _wb_rshift(fb, 4)
        local R = _wb_band(fb, 15)
        local r2 = (L * fk2 + _wb_rshift(st, 4) + _wb_band(_wb_rshift(pos0, 4), 15)) % 16
        local pL = (R - r2) % 16
        local pR = L
        local r1 = (pL * fk1 + _wb_band(st, 15) + _wb_band(pos0, 15)) % 16
        local oL = (pR - r1) % 16
        local oR = pL
        out[idx] = oL * 16 + oR
        st = (st * mult_k + add_k + eb) % 256
    end
    return out
end
"""

    @classmethod
    def generate_luau_bridge(
        cls,
        plan: ModuleAssignmentPlan,
        entry_func_id: int,
        layout: OpaqueRuntimeLayout,
        at_cfg: "AntiTamperConfig | None" = None,
    ) -> str:
        route_entries: list[str] = []
        for fid, decision in sorted(plan.decisions.items()):
            tag = 1 if decision.target_vm == VMTarget.VM_A else 2
            route_entries.append(f"[{fid}] = {tag}")
        route_table = "{ " + ", ".join(route_entries) + " }"

        t_tag = layout.tuple_tag_key
        t_len = layout.tuple_len_key
        uv_k = layout.upval_val_key
        um_k = layout.upval_mode_key
        us_k = layout.upval_slot_key
        pa_upv = layout.proto_a_keys[4]
        pb_upv = layout.proto_b_keys[6]
        entry_seq = (
            f"local entry_closure = Bridge[3]({entry_func_id}, {{}}, {{}}, {{}})\n"
            "return entry_closure(...)"
        )
        if layout.entry_style == 1:
            entry_seq = (
                f"local entry_pack = {{ [false] = Bridge[3], [true] = {entry_func_id} }}\n"
                "local entry_closure = entry_pack[false](entry_pack[true], {}, {}, {})\n"
                "return entry_closure(...)"
            )
        elif layout.entry_style == 2:
            entry_seq = (
                f"local entry_fn = function(...) return Bridge[3]({entry_func_id}, {{}}, {{}}, {{}})(...) end\n"
                "return entry_fn(...)"
            )
        elif layout.entry_style == 3:
            entry_seq = (
                f"local entry_arr = _wb_pack(Bridge[3], {entry_func_id}, {{}}, {{}}, {{}})\n"
                "return entry_arr[1](entry_arr[2], entry_arr[3], entry_arr[4], entry_arr[5])(...)"
            )

        watermark_snippet = ""
        if at_cfg is not None:
            from wraithbyte.security import AntiTamperInjector
            watermark_snippet = AntiTamperInjector.generate_prelude_watermark(at_cfg)

        return f"""
local WB_VM_ROUTES = {route_table}
local H_ENV = (_wb_type(_wb_getfenv) == _wb_str_fn and _wb_getfenv()) or _ENV or _G
{watermark_snippet}

local Bridge = {{}}

Bridge[1] = function(R, arg_regs, num_args, last_is_multret)
    if num_args == 0 then
        return {{}}, 0
    end
    local out = {{}}
    local limit = if last_is_multret then (num_args - 1) else num_args
    for i = 1, limit do
        out[i] = R[arg_regs[i]]
    end
    local total = limit
    if last_is_multret then
        local last_val = R[arg_regs[num_args]]
        if _wb_type(last_val) == _wb_str_tbl and last_val[{t_tag}] then
            local tn = last_val[{t_len}]
            for ti = 1, tn do
                total += 1
                out[total] = last_val[ti]
            end
        else
            total += 1
            out[total] = last_val
        end
    end
    return out, total
end

Bridge[2] = function(S, base, num_args, last_is_multret)
    if num_args == 0 then
        return {{}}, 0
    end
    local out = {{}}
    local limit = if last_is_multret then (num_args - 1) else num_args
    for i = 1, limit do
        out[i] = S[base + i]
        S[base + i] = nil
    end
    local total = limit
    if last_is_multret then
        local last_val = S[base + num_args]
        S[base + num_args] = nil
        if _wb_type(last_val) == _wb_str_tbl and last_val[{t_tag}] then
            local tn = last_val[{t_len}]
            for ti = 1, tn do
                total += 1
                out[total] = last_val[ti]
            end
        else
            total += 1
            out[total] = last_val
        end
    end
    return out, total
end

Bridge[4] = function(r0, r1, r2)
    if _wb_type(r0) == _wb_str_fn then
        return r0, r1, r2
    end
    local mt = _wb_getmt(r0)
    if _wb_type(mt) == _wb_str_tbl then
        local it_fn = mt[_wb_str_iter]
        if _wb_type(it_fn) == _wb_str_fn then
            return it_fn(r0)
        end
        if _wb_type(mt[_wb_str_call]) == _wb_str_fn then
            return r0, r1, r2
        end
    end
    if _wb_type(r0) == _wb_str_tbl then
        return _wb_next, r0, nil
    end
    return r0, r1, r2
end

Bridge[3] = function(proto_id, parent_slots, parent_cells, parent_upvals)
    local vm_tag = WB_VM_ROUTES[proto_id]
    if vm_tag == 1 then
        local proto = VMA_PROTOS[proto_id]
        if not proto then
            return function() end
        end
        local udescs = proto[{pa_upv}]
        local bound = {{}}
        for i = 1, #udescs do
            local d = udescs[i]
            if d[{um_k}] then
                local ps = d[{us_k}]
                local c = parent_cells[ps]
                if not c then
                    c = {{ [{uv_k}] = parent_slots[ps] }}
                    parent_cells[ps] = c
                end
                bound[i] = c
            else
                bound[i] = parent_upvals[d[{us_k}] + 1]
            end
        end
        return function(...)
            return vma_execute(proto, bound, H_ENV, Bridge, ...)
        end
    elseif vm_tag == 2 then
        local proto = VMB_PROTOS[proto_id]
        if not proto then
            return function() end
        end
        local udescs = proto[{pb_upv}]
        local bound = {{}}
        for i = 1, #udescs do
            local d = udescs[i]
            if d[{um_k}] then
                local ps = d[{us_k}]
                local c = parent_cells[ps]
                if not c then
                    c = {{ [{uv_k}] = parent_slots[ps] }}
                    parent_cells[ps] = c
                end
                bound[i] = c
            else
                bound[i] = parent_upvals[d[{us_k}] + 1]
            end
        end
        return function(...)
            return vmb_execute(proto, bound, H_ENV, Bridge, ...)
        end
    else
        return function() end
    end
end

vma_decode_blob(WB1A_B85)
vmb_decode_blob(WB1B_B85)
_wb_setmt(VMA_PROTOS, _wb_trap_mt)
_wb_setmt(VMB_PROTOS, _wb_trap_mt)
_wb_setmt(WB_VM_ROUTES, _wb_trap_mt)
{entry_seq}
"""
