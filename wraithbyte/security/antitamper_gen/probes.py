from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from wraithbyte.security.antitamper_gen.models import CheckFusionProfile, ProbeDomain, ProbeSpec
from wraithbyte.security.antitamper_gen.naming_constants import (
    PolymorphicConstantSynthesizer,
    PolymorphicIdentifierSynthesizer,
    PolymorphicLiteralVault,
)
from wraithbyte.security.antitamper_gen.state_emitter import PolymorphicStateEngineEmitter
from wraithbyte.security.crypto import rotl32

if TYPE_CHECKING:
    from wraithbyte.diversification import WraithDRBG


def derive_probe_challenge_params(
    drbg: "WraithDRBG",
    domain: ProbeDomain,
    variant: int,
) -> tuple[int, ...]:
    if domain == ProbeDomain.DBG_REFLECTION:
        return (drbg.rand_range(11, 97), drbg.rand_range(101, 397))
    if domain == ProbeDomain.BINARY_PACK_CODEC:
        b0 = drbg.rand_range(3, 249)
        b1 = drbg.rand_range(3, 119)
        b2 = drbg.rand_range(3, 121)
        b3 = drbg.rand_range(3, 115)
        return (b0, b1, b2, b3)
    if domain == ProbeDomain.METATABLE_RAW_SEMANTICS:
        return (
            drbg.rand_range(7, 29),
            drbg.rand_range(5, 43),
            drbg.rand_range(5, 19),
            drbg.rand_range(11, 31),
            drbg.rand_range(4, 15),
            drbg.rand_range(3, 17),
            drbg.rand_range(211, 991),
        )
    if domain == ProbeDomain.IMMUTABLE_TABLE_FREEZE:
        return (drbg.rand_range(11, 89), drbg.rand_range(91, 179), drbg.rand_range(181, 251))
    if domain == ProbeDomain.ERROR_PCALL_PROPAGATION:
        return (drbg.rand_range(19, 127), drbg.rand_range(131, 251))
    if domain == ProbeDomain.ASSERT_MULTI_RETURN:
        return (
            drbg.rand_range(17, 89),
            drbg.rand_range(91, 173),
            drbg.rand_range(175, 249),
            drbg.rand_range(251, 389),
        )
    if domain == ProbeDomain.COROUTINE_STATE_MACHINE:
        return (drbg.rand_range(21, 79), drbg.rand_range(11, 37), drbg.rand_range(5, 23))
    if domain == ProbeDomain.NATIVE_VECTOR_BUFFER_IEEE:
        return (drbg.rand_range(13, 89), drbg.rand_range(97, 223))
    if domain == ProbeDomain.HOST_ENV_ANTI_HOOK:
        return (
            drbg.rand_range(13, 47),
            drbg.rand_range(19, 59),
            drbg.rand_range(53, 149),
            drbg.rand_range(0, 100000),
        )
    if domain == ProbeDomain.IEEE754_NUMERIC_CALIBRATION:
        return (drbg.rand_range(37, 293), drbg.rand_range(5, 19))
    if domain == ProbeDomain.BIT32_ALGEBRAIC_IDENTITIES:
        return (
            drbg.rand_range(0x1020304, 0x7EADBEEF) | 1,
            drbg.rand_range(0x05060708, 0x6F0F0F0F) | 1,
            drbg.rand_range(3, 27),
        )
    if domain == ProbeDomain.CLOSURE_UPVALUE_ISOLATION:
        return (drbg.rand_range(7, 43), drbg.rand_range(11, 53), drbg.rand_range(3, 17))
    if domain == ProbeDomain.STRING_PATTERN_BYTE_COHERENCE:
        return tuple(drbg.rand_range(65, 90) for _ in range(6))
    if domain == ProbeDomain.TASK_LIB_HOOK_CHECK:
        return (
            drbg.rand_range(11, 53),
            drbg.rand_range(57, 131),
            drbg.rand_range(0, 100000),
        )
    if domain == ProbeDomain.GLOBAL_HOOK_IDENTITY_SWEEP:
        return (
            drbg.rand_range(7, 43),
            drbg.rand_range(47, 113),
            drbg.rand_range(0, 100000),
        )
    return (drbg.rand_range(19, 97), drbg.rand_range(103, 199), drbg.rand_range(211, 307))


class PolymorphicProbeSynthesizer:
    def __init__(
        self,
        drbg: "WraithDRBG",
        ident: PolymorphicIdentifierSynthesizer,
        const: PolymorphicConstantSynthesizer,
        vault: PolymorphicLiteralVault,
        engine: PolymorphicStateEngineEmitter,
        fusion_profile: CheckFusionProfile = CheckFusionProfile.BALANCED_TRIAD,
    ) -> None:
        self.drbg = drbg
        self.ident = ident
        self.const = const
        self.vault = vault
        self.engine = engine
        self.fusion_profile = fusion_profile
        self._fusion_step = 0

    def emit_probe_function(self, fn_name: str, spec: ProbeSpec) -> str:
        vst = self.ident.fresh("st")
        body = self.emit_probe_body(vst, spec)
        return f"local function {fn_name}({vst})\n{body}\n    return {vst}\nend"

    def emit_probe_body(self, vst: str, spec: ProbeSpec) -> str:
        dom = spec.domain
        if dom == ProbeDomain.DBG_REFLECTION:
            return self._emit_dbg_reflection(vst, spec)
        if dom == ProbeDomain.BINARY_PACK_CODEC:
            return self._emit_binary_pack(vst, spec)
        if dom == ProbeDomain.METATABLE_RAW_SEMANTICS:
            return self._emit_metatable_raw(vst, spec)
        if dom == ProbeDomain.IMMUTABLE_TABLE_FREEZE:
            return self._emit_table_freeze(vst, spec)
        if dom == ProbeDomain.ERROR_PCALL_PROPAGATION:
            return self._emit_error_pcall(vst, spec)
        if dom == ProbeDomain.ASSERT_MULTI_RETURN:
            return self._emit_assert_multi(vst, spec)
        if dom == ProbeDomain.COROUTINE_STATE_MACHINE:
            return self._emit_coroutine_sm(vst, spec)
        if dom == ProbeDomain.NATIVE_VECTOR_BUFFER_IEEE:
            return self._emit_vector_buffer(vst, spec)
        if dom == ProbeDomain.HOST_ENV_ANTI_HOOK:
            return self._emit_host_env_antihook(vst, spec)
        if dom == ProbeDomain.IEEE754_NUMERIC_CALIBRATION:
            return self._emit_ieee754_calibration(vst, spec)
        if dom == ProbeDomain.BIT32_ALGEBRAIC_IDENTITIES:
            return self._emit_bit32_identities(vst, spec)
        if dom == ProbeDomain.CLOSURE_UPVALUE_ISOLATION:
            return self._emit_closure_upvalue(vst, spec)
        if dom == ProbeDomain.STRING_PATTERN_BYTE_COHERENCE:
            return self._emit_string_coherence(vst, spec)
        if dom == ProbeDomain.TASK_LIB_HOOK_CHECK:
            return self._emit_task_lib_hook_check(vst, spec)
        if dom == ProbeDomain.GLOBAL_HOOK_IDENTITY_SWEEP:
            return self._emit_global_hook_identity_sweep(vst, spec)
        return self._emit_table_iteration(vst, spec)

    def _veq(self, vst: str, grp: int, actual_expr: str, expected_expr: str, tag: int) -> str:
        b = self.engine.bindings
        self._fusion_step += 1
        if (
            self.fusion_profile == CheckFusionProfile.HASH_CENTRIC
            and expected_expr == "true"
            and (self._fusion_step % 4) != 1
        ):
            exp_h = self.engine.sim_verify_hash(grp, True, tag)
            return f"    {vst} = {b.fn_verify_hash}({vst}, {grp}, {actual_expr}, {self.const.emit_u32(exp_h)}, {tag})"
        self.engine.sim_verify_eq(grp, True, tag)
        line = f"    {vst} = {b.fn_verify_eq}({vst}, {grp}, {actual_expr}, {expected_expr}, {tag})"
        if self.fusion_profile == CheckFusionProfile.INTERLEAVED_RATCHET_FUSION and (self._fusion_step % 2) == 0:
            salt = (tag * 131 + 97) & 0xFFFFF
            self.engine.sim_checkpoint_group(grp, salt)
            line += f"\n    {vst} = {b.fn_ckpt_group}({vst}, {grp}, {salt})"
        return line

    def _vhsh(self, vst: str, grp: int, actual_expr: str, clean_val: object, tag: int) -> str:
        b = self.engine.bindings
        self._fusion_step += 1
        if (
            self.fusion_profile == CheckFusionProfile.ALGEBRAIC_FOLD_CENTRIC
            and isinstance(clean_val, int)
            and not isinstance(clean_val, bool)
            and (self._fusion_step % 3) != 1
        ):
            self.engine.sim_verify_eq(grp, True, tag)
            self.engine.sim_fold_obs(grp, clean_val, tag + 11)
            return (
                f"    {vst} = {b.fn_verify_eq}({vst}, {grp}, {actual_expr}, {clean_val}, {tag})\n"
                f"    {vst} = {b.fn_fold_obs}({vst}, {grp}, {actual_expr}, {tag + 11})"
            )
        exp_h = self.engine.sim_verify_hash(grp, clean_val, tag)
        return f"    {vst} = {b.fn_verify_hash}({vst}, {grp}, {actual_expr}, {self.const.emit_u32(exp_h)}, {tag})"

    def _fobs(self, vst: str, grp: int, obs_expr: str, clean_val: object, tag: int) -> str:
        b = self.engine.bindings
        self._fusion_step += 1
        if self.fusion_profile == CheckFusionProfile.HASH_CENTRIC and (self._fusion_step % 3) != 1:
            exp_h = self.engine.sim_verify_hash(grp, clean_val, tag)
            return f"    {vst} = {b.fn_verify_hash}({vst}, {grp}, {obs_expr}, {self.const.emit_u32(exp_h)}, {tag})"
        self.engine.sim_fold_obs(grp, clean_val, tag)
        line = f"    {vst} = {b.fn_fold_obs}({vst}, {grp}, {obs_expr}, {tag})"
        if self.fusion_profile == CheckFusionProfile.ALGEBRAIC_FOLD_CENTRIC and isinstance(clean_val, int):
            self.engine.sim_fold_obs(grp, clean_val ^ 0x55AA, tag + 7)
            line += f"\n    {vst} = {b.fn_fold_obs}({vst}, {grp}, _wb_bxor({obs_expr}, 21930), {tag + 7})"
        return line

    def _emit_dbg_reflection(self, vst: str, spec: ProbeSpec) -> str:
        g = spec.group_index
        tg = spec.step_tag
        e_dinfo = self.vault.field_expr("debug", "info")
        v_di = self.ident.fresh("di")
        v_ok = self.ident.fresh("ok")

        if spec.variant == 0:
            s_ss = self.vault.dbg_opt_expr("ss")
            s_ff = self.vault.dbg_opt_expr("ff")
            s_flsna = self.vault.dbg_opt_expr("flsna")
            s_fls = self.vault.dbg_opt_expr("fls")
            s_s = self.vault.dbg_opt_expr("s")
            s_empty = self.vault.dbg_opt_expr("")
            v_fn = self.ident.fresh("fn")
            va1, va2, va3 = self.ident.fresh("a"), self.ident.fresh("b"), self.ident.fresh("c")
            vd1, vd2 = self.ident.fresh("d1"), self.ident.fresh("d2")
            vo1, vr1, vr2, vr3, vr4, vr5, vr6 = [self.ident.fresh("r") for _ in range(7)]
            vo2, vc1, vc2, vc3, vc4, vc5, vc6 = [self.ident.fresh("c") for _ in range(7)]
            vol, vl1, vl2, vl3 = [self.ident.fresh("l") for _ in range(4)]
            vot, vts = self.ident.fresh("ot"), self.ident.fresh("ts")
            eq_c3 = self.vault.hash_eq_expr(f"{vc3}_x", "[C]")
            eq_l3 = self.vault.hash_eq_expr(vl3, "[C]")
            eq_ts = self.vault.hash_eq_expr(vts, "[C]")
            lines = [
                f"    local {v_ok} = false",
                f"    local {vc3} = {s_empty}",
                f"    local {vr5} = 0",
                f"    local {vc2} = 0",
                f"    local {v_di} = if _wb_type(debug) == _wb_str_tbl then {e_dinfo} else nil",
                f"    if _wb_type({v_di}) == _wb_str_fn then",
                f"        local {v_fn} = function({va1}, {va2}, {va3}, ...) return {va1}, {va2}, {va3} end",
                f"        local {vd1} = _wb_pcall({v_di}, {v_fn}, {s_ss})",
                f"        local {vd2} = _wb_pcall({v_di}, {v_di}, {s_ff})",
                f"        local {vo1}, {vr1}, {vr2}, {vr3}, {vr4}, {vr5}_x, {vr6} = _wb_pcall({v_di}, {v_fn}, {s_flsna})",
                f"        local {vo2}, {vc1}, {vc2}_x, {vc3}_x, {vc4}, {vc5}, {vc6} = _wb_pcall({v_di}, _wb_byte, {s_flsna})",
                f"        local {vol}, {vl1}, {vl2}, {vl3} = _wb_pcall({v_di}, 0, {s_fls})",
                f"        local {vot}, {vts} = _wb_pcall({v_di}, _wb_type, {s_s})",
                f"        if (not {vd1}) and (not {vd2}) and {vo1} and _wb_raweq({vr1}, {v_fn}) and _wb_type({vr2}) == _wb_str_num and _wb_type({vr3}) == _wb_type(_wb_str_fn) and _wb_type({vr4}) == _wb_type(_wb_str_fn) and {vr5}_x == 3 and {vr6} == true and {vo2} and _wb_raweq({vc1}, _wb_byte) and {vc2}_x == -1 and {eq_c3} and _wb_type({vc4}) == _wb_type(_wb_str_fn) and {vc5} == 0 and {vc6} == true and {vol} and _wb_raweq({vl1}, {v_di}) and {vl2} == -1 and {eq_l3} and {vot} and {eq_ts} then",
                f"            {v_ok} = true",
                f"            {vc3} = {vc3}_x",
                f"            {vr5} = {vr5}_x",
                f"            {vc2} = {vc2}_x",
                f"        end",
                f"    end",
                self._veq(vst, g, v_ok, "true", tg + 1),
                self._vhsh(vst, g, vc3, "[C]", tg + 3),
                self._fobs(vst, g, f"({vr5} * 17 + {vc2})", 3 * 17 - 1, tg + 5),
            ]
            return "\n".join(lines)

        s_ll = self.vault.dbg_opt_expr("ll")
        s_aa = self.vault.dbg_opt_expr("aa")
        s_nafls = self.vault.dbg_opt_expr("nafls")
        s_sla = self.vault.dbg_opt_expr("sla")
        s_fls = self.vault.dbg_opt_expr("fls")
        vf_in = self.ident.fresh("fi")
        vf_out = self.ident.fresh("fo")
        vp1, vp2 = self.ident.fresh("p1"), self.ident.fresh("p2")
        vd1, vd2 = self.ident.fresh("d1"), self.ident.fresh("d2")
        vq1, vn1, va1, vv1, vf1, vl1, vs1 = [self.ident.fresh("q") for _ in range(7)]
        vq2, vs2, vl2, va2, vv2 = [self.ident.fresh("w") for _ in range(5)]
        vq3, vf3, vl3, vs3 = [self.ident.fresh("z") for _ in range(4)]
        vs_out = self.ident.fresh("so")
        var_sum = self.ident.fresh("sm")
        s_empty = self.vault.dbg_opt_expr("")
        eq_s2 = self.vault.hash_eq_expr(vs2, "[C]")
        eq_s3 = self.vault.hash_eq_expr(vs3, "[C]")
        lines = [
            f"    local {v_ok} = false",
            f"    local {vs_out} = {s_empty}",
            f"    local {var_sum} = 0",
            f"    local {v_di} = if _wb_type(debug) == _wb_str_tbl then {e_dinfo} else nil",
            f"    if _wb_type({v_di}) == _wb_str_fn then",
            f"        local {vf_in} = function({vp1}, {vp2}) return {v_di}(0, {s_fls}) end",
            f"        local {vf_out} = function() return {vf_in}(10, 20) end",
            f"        local {vd1} = _wb_pcall({v_di}, {vf_in}, {s_ll})",
            f"        local {vd2} = _wb_pcall({v_di}, _wb_pcall, {s_aa})",
            f"        local {vq1}, {vn1}, {va1}, {vv1}, {vf1}, {vl1}, {vs1} = _wb_pcall({v_di}, {vf_in}, {s_nafls})",
            f"        local {vq2}, {vs2}, {vl2}, {va2}, {vv2} = _wb_pcall({v_di}, _wb_byte, {s_sla})",
            f"        local {vq3}, {vf3}, {vl3}, {vs3} = _wb_pcall({vf_out})",
            f"        if (not {vd1}) and (not {vd2}) and {vq1} and _wb_type({vn1}) == _wb_type(_wb_str_fn) and {va1} == 2 and {vv1} == false and _wb_raweq({vf1}, {vf_in}) and _wb_type({vl1}) == _wb_str_num and _wb_type({vs1}) == _wb_type(_wb_str_fn) and {vq2} and {eq_s2} and {vl2} == -1 and {va2} == 0 and {vv2} == true and {vq3} and _wb_raweq({vf3}, {v_di}) and {vl3} == -1 and {eq_s3} then",
            f"            {v_ok} = true",
            f"            {vs_out} = {vs2}",
            f"            {var_sum} = {va1} * 31 + {vl2}",
            f"        end",
            f"    end",
            self._veq(vst, g, v_ok, "true", tg + 2),
            self._vhsh(vst, g, vs_out, "[C]", tg + 4),
            self._fobs(vst, g, var_sum, 2 * 31 - 1, tg + 6),
        ]
        return "\n".join(lines)

    def _emit_binary_pack(self, vst: str, spec: ProbeSpec) -> str:
        g = spec.group_index
        tg = spec.step_tag
        b0, b1, b2, b3 = spec.challenge_params
        s_short2 = self.vault.expr("ab")
        s_short4 = self.vault.expr("1234")
        s_bad = self.vault.expr("?")
        vo1, vo2, vo3, vo4 = [self.ident.fresh("ou") for _ in range(4)]

        if spec.variant == 0:
            s_i4 = self.vault.expr("<I4")
            s_d = self.vault.expr(">d")
            s_i2b = self.vault.expr("<I2B")
            s_raw3 = self.vault.expr(bytes([b0, b1, b2]).decode("latin1"))
            u16_exp = b0 + b1 * 256
            vu1, vu2, vpos = self.ident.fresh("u1"), self.ident.fresh("u2"), self.ident.fresh("ps")
            lines = [
                f"    local {vo1} = _wb_pcall(_wb_unpack_f, {s_i4}, {s_short2})",
                f"    local {vo2} = _wb_pcall(_wb_unpack_f, {s_d}, {s_short4})",
                f"    local {vo3} = _wb_pcall(_wb_unpack_f, {s_bad}, {s_short2})",
                f"    local {vo4}, {vu1}, {vu2}, {vpos} = _wb_pcall(_wb_unpack_f, {s_i2b}, {s_raw3})",
                self._veq(vst, g, f"((not {vo1}) and (not {vo2}) and (not {vo3}) and {vo4})", "true", tg + 1),
                self._vhsh(vst, g, f"(if {vo4} then {vu1} else -1)", u16_exp, tg + 3),
                self._fobs(vst, g, f"(if {vo4} then ({vu2} * 13 + {vpos}) else 0)", b2 * 13 + 4, tg + 5),
            ]
            return "\n".join(lines)

        s_bi4 = self.vault.expr(">I4")
        s_ld = self.vault.expr("<d")
        s_bhi = self.vault.expr(">BHI1")
        s_123 = self.vault.expr("\x01\x02\x03")
        s_raw4 = self.vault.expr(bytes([b0, b1, b2, b3]).decode("latin1"))
        u16_be = b1 * 256 + b2
        vv1, vv2, vv3, vpos = [self.ident.fresh("v") for _ in range(4)]
        lines = [
            f"    local {vo1} = _wb_pcall(_wb_unpack_f, {s_bi4}, {s_123})",
            f"    local {vo2} = _wb_pcall(_wb_unpack_f, {s_ld}, {s_short4})",
            f"    local {vo3} = _wb_pcall(_wb_unpack_f, {s_bad}, {s_short2})",
            f"    local {vo4}, {vv1}, {vv2}, {vv3}, {vpos} = _wb_pcall(_wb_unpack_f, {s_bhi}, {s_raw4})",
            self._veq(vst, g, f"((not {vo1}) and (not {vo2}) and (not {vo3}) and {vo4})", "true", tg + 2),
            self._vhsh(vst, g, f"(if {vo4} then {vv2} else -1)", u16_be, tg + 4),
            self._fobs(vst, g, f"(if {vo4} then ({vv1} + {vv3} * 7 + {vpos}) else 0)", b0 + b3 * 7 + 5, tg + 6),
        ]
        return "\n".join(lines)

    def _emit_metatable_raw(self, vst: str, spec: ProbeSpec) -> str:
        g = spec.group_index
        tg = spec.step_tag
        m_idx, a_idx, k_pr, m_call, ag1, ag2, unm_v = spec.challenge_params
        exp_idx = k_pr * m_idx + a_idx
        exp_call = ag1 * m_call + ag2
        s_unm = self.vault.expr("__unm")
        k_byte_expr = self.vault.key_of_expr("string", "byte")

        vmt = self.ident.fresh("mt")
        vtbl = self.ident.fresh("tb")
        vs1, vk = self.ident.fresh("s"), self.ident.fresh("k")
        vs2, vx, vy = self.ident.fresh("s"), self.ident.fresh("x"), self.ident.fresh("y")
        vs3 = self.ident.fresh("s")
        vkb = self.ident.fresh("kb")
        vokc, vrc = self.ident.fresh("oc"), self.ident.fresh("rc")
        voku, vru = self.ident.fresh("ou"), self.ident.fresh("ru")
        vorg1, vorg2 = self.ident.fresh("rg"), self.ident.fresh("rg")

        lines = [
            f"    local {vmt} = {{}}",
            f"    local {vtbl} = _wb_setmt({{}}, {vmt})",
            f"    _wb_rawset({vmt}, _wb_str_idx, function({vs1}, {vk}) return if _wb_raweq({vs1}, {vtbl}) then ({vk} * {m_idx} + {a_idx}) else 0 end)",
            f"    _wb_rawset({vmt}, _wb_str_call, function({vs2}, {vx}, {vy}) return if _wb_raweq({vs2}, {vtbl}) then ({vx} * {m_call} + {vy}) else 0 end)",
            f"    _wb_rawset({vmt}, {s_unm}, function({vs3}) return if _wb_raweq({vs3}, {vtbl}) then {unm_v} else 0 end)",
            f"    local {vkb} = {k_byte_expr}",
            f"    local {vokc}, {vrc} = _wb_pcall({vtbl}, {ag1}, {ag2})",
            f"    local {voku}, {vru} = _wb_pcall(function() return -{vtbl} end)",
            f"    local {vorg1} = _wb_pcall(_wb_rawget, _wb_setmt, 1)",
            f"    local {vorg2} = _wb_pcall(_wb_rawget, _wb_byte, 1)",
        ]

        if spec.variant == 0:
            lines.extend([
                self._veq(
                    vst,
                    g,
                    f"(_wb_raweq(_wb_getmt({vtbl}), {vmt}) and (not {vorg1}) and (not {vorg2}) and ({vkb} ~= nil and _wb_raweq(_wb_byte, (_wb_str_num)[{vkb}])) and _wb_rawget({vtbl}, {k_pr}) == nil)",
                    "true",
                    tg + 1,
                ),
                self._vhsh(vst, g, f"{vtbl}[{k_pr}]", exp_idx, tg + 3),
                self._fobs(vst, g, f"(if ({vokc} and {voku}) then ({vrc} + {vru}) else -1)", exp_call + unm_v, tg + 5),
            ])
            return "\n".join(lines)

        s_add = self.vault.expr("__add")
        vs4, vrhs = self.ident.fresh("s"), self.ident.fresh("rh")
        voka, vra = self.ident.fresh("oa"), self.ident.fresh("ra")
        exp_add = unm_v + k_pr * 3
        lines.extend([
            f"    _wb_rawset({vmt}, {s_add}, function({vs4}, {vrhs}) return if _wb_raweq({vs4}, {vtbl}) then ({unm_v} + {vrhs} * 3) else 0 end)",
            f"    local {voka}, {vra} = _wb_pcall(function() return {vtbl} + {k_pr} end)",
            self._veq(
                vst,
                g,
                f"(_wb_raweq(_wb_getmt({vtbl}), {vmt}) and (not {vorg1}) and (not {vorg2}) and ({vkb} ~= nil and _wb_raweq(_wb_byte, (_wb_str_num)[{vkb}])) and {voka})",
                "true",
                tg + 2,
            ),
            self._vhsh(vst, g, f"(if {voka} then {vra} else -1)", exp_add, tg + 4),
            self._fobs(vst, g, f"({vtbl}[{k_pr}] + (if {vokc} then {vrc} else 0) + (if {voku} then {vru} else 0))", exp_idx + exp_call + unm_v, tg + 6),
        ])
        return "\n".join(lines)

    def _emit_table_freeze(self, vst: str, spec: ProbeSpec) -> str:
        g = spec.group_index
        tg = spec.step_tag
        c1, c2, c3 = spec.challenge_params
        e_freeze = self.vault.field_expr("table", "freeze")
        vfrz = self.ident.fresh("fz")
        vok = self.ident.fresh("ok")
        vsum = self.ident.fresh("sm")
        fk1 = self.ident.fresh("fa")
        fk2 = self.ident.fresh("fb")
        fk3 = self.ident.fresh("fc")

        if spec.variant == 0:
            vft = self.ident.fresh("ft")
            vo1, ve1 = self.ident.fresh("o1"), self.ident.fresh("e1")
            vo2, ve2 = self.ident.fresh("o2"), self.ident.fresh("e2")
            ro_e1 = self.vault.substr_hash_expr(ve1, "readonly")
            ro_e2 = self.vault.substr_hash_expr(ve2, "readonly")
            lines = [
                f"    local {vok} = false",
                f"    local {vsum} = 0",
                f"    local {vfrz} = if _wb_type(table) == _wb_str_tbl then {e_freeze} else nil",
                f"    if _wb_type({vfrz}) == _wb_str_fn then",
                f"        local {vft} = {vfrz}({{ {fk1} = {c1}, {fk2} = {c2}, {fk3} = {c3} }})",
                f"        local {vo1}, {ve1} = _wb_pcall(function() {vft}.{fk1} = 99 end)",
                f"        local {vo2}, {ve2} = _wb_pcall(function() {vft}.{fk2} = 99 end)",
                f"        if (not {vo1}) and (not {vo2}) and {ro_e1} and {ro_e2} then",
                f"            {vok} = true",
                f"            {vsum} = {vft}.{fk1} + {vft}.{fk2} * 3 + {vft}.{fk3} * 5",
                f"        end",
                f"    end",
                self._veq(vst, g, vok, "true", tg + 1),
                self._vhsh(vst, g, vsum, c1 + c2 * 3 + c3 * 5, tg + 3),
            ]
            return "\n".join(lines)

        vraw = self.ident.fresh("rw")
        vft = self.ident.fresh("ft")
        vo1, ve1 = self.ident.fresh("o1"), self.ident.fresh("e1")
        vo2, ve2 = self.ident.fresh("o2"), self.ident.fresh("e2")
        vo3 = self.ident.fresh("o3")
        ro_e1 = self.vault.substr_hash_expr(ve1, "readonly")
        ro_e2 = self.vault.substr_hash_expr(ve2, "readonly")
        lines = [
            f"    local {vok} = false",
            f"    local {vsum} = 0",
            f"    local {vfrz} = if _wb_type(table) == _wb_str_tbl then {e_freeze} else nil",
            f"    if _wb_type({vfrz}) == _wb_str_fn then",
            f"        local {vraw} = {{ {c1}, {c2}, {fk1} = {c3} }}",
            f"        local {vft} = {vfrz}({vraw})",
            f"        local {vo1}, {ve1} = _wb_pcall(function() {vft}[1] = 0 end)",
            f"        local {vo2}, {ve2} = _wb_pcall(function() {vft}.{fk1} = 0 end)",
            f"        local {vo3} = _wb_pcall(_wb_setmt, {vft}, {{}})",
            f"        if _wb_raweq({vft}, {vraw}) and (not {vo1}) and (not {vo2}) and (not {vo3}) and {ro_e1} and {ro_e2} then",
            f"            {vok} = true",
            f"            {vsum} = {vft}[1] * 7 + {vft}[2] * 11 + {vft}.{fk1}",
            f"        end",
            f"    end",
            self._veq(vst, g, vok, "true", tg + 2),
            self._fobs(vst, g, vsum, c1 * 7 + c2 * 11 + c3, tg + 4),
        ]
        return "\n".join(lines)

    def _emit_error_pcall(self, vst: str, spec: ProbeSpec) -> str:
        g = spec.group_index
        tg = spec.step_tag
        c1, c2 = spec.challenge_params
        s_inv = self.vault.expr("invalid argument #1 to 'f'")
        s_nil = self.vault.expr("attempt to call a nil value")
        s_dco = self.vault.expr("cannot resume dead coroutine")
        vo1, ve1 = self.ident.fresh("o1"), self.ident.fresh("e1")
        vo2, ve2 = self.ident.fresh("o2"), self.ident.fresh("e2")
        vo3 = self.ident.fresh("o3")
        vo4 = self.ident.fresh("o4")

        if spec.variant == 0:
            lines = [
                f"    local {vo1}, {ve1} = _wb_pcall(_wb_err, {{ {c1}, {c2} }}, 0)",
                f"    local {vo2}, {ve2} = _wb_pcall(function() _wb_err({s_inv}, 1) end)",
                f"    local {vo3} = _wb_pcall(_wb_err, {s_nil}, 0)",
                f"    local {vo4} = _wb_pcall(_wb_err, {s_dco}, 0)",
                self._veq(
                    vst,
                    g,
                    f"((not {vo1}) and _wb_type({ve1}) == _wb_str_tbl and (not {vo2}) and _wb_type({ve2}) == _wb_type({s_inv}) and {ve2} ~= {s_inv} and (not {vo3}) and (not {vo4}))",
                    "true",
                    tg + 1,
                ),
                self._vhsh(vst, g, f"(if (_wb_type({ve1}) == _wb_str_tbl) then ({ve1}[1] * 257 + {ve1}[2]) else -1)", c1 * 257 + c2, tg + 3),
            ]
            return "\n".join(lines)

        vmk = self.ident.fresh("mk")
        fk_t = self.ident.fresh("kt")
        fk_c = self.ident.fresh("kc")
        lines = [
            f"    local {vmk} = function() return {c2} end",
            f"    local {vo1}, {ve1} = _wb_pcall(_wb_err, {{ {fk_t} = {vmk}, {fk_c} = {c1} }}, 0)",
            f"    local {vo2}, {ve2} = _wb_pcall(function() _wb_err({s_inv}, 1) end)",
            f"    local {vo3} = _wb_pcall(_wb_err, {s_nil}, 0)",
            f"    local {vo4} = _wb_pcall(_wb_err, {s_dco}, 0)",
            self._veq(
                vst,
                g,
                f"((not {vo1}) and _wb_type({ve1}) == _wb_str_tbl and _wb_raweq({ve1}.{fk_t}, {vmk}) and (not {vo2}) and _wb_type({ve2}) == _wb_type({s_inv}) and {ve2} ~= {s_inv} and (not {vo3}) and (not {vo4}))",
                "true",
                tg + 2,
            ),
            self._fobs(vst, g, f"(if (_wb_type({ve1}) == _wb_str_tbl) then ({ve1}.{fk_c} + {vmk}()) else -1)", c1 + c2, tg + 4),
        ]
        return "\n".join(lines)

    def _emit_assert_multi(self, vst: str, spec: ProbeSpec) -> str:
        g = spec.group_index
        tg = spec.step_tag
        c1, c2, c3, c4 = spec.challenge_params
        s_meow = self.vault.expr("meow")
        s_lum = self.vault.expr("lumina")
        va1 = self.ident.fresh("a1")
        va2 = self.ident.fresh("a2")

        if spec.variant == 0:
            va3, vr1, vr2, vr3 = [self.ident.fresh("r") for _ in range(4)]
            lines = [
                f"    local {va1} = _wb_pcall(_wb_assert, false, {s_meow})",
                f"    local {va2} = _wb_pcall(_wb_assert, false, {s_lum})",
                f"    local {va3}, {vr1}, {vr2}, {vr3} = _wb_pcall(_wb_assert, {c1}, {c2}, {c3})",
                self._veq(vst, g, f"((not {va1}) and (not {va2}) and {va3})", "true", tg + 1),
                self._vhsh(vst, g, f"(if {va3} then ({vr1} + {vr2} * 3 + {vr3} * 7) else -1)", c1 + c2 * 3 + c3 * 7, tg + 3),
            ]
            return "\n".join(lines)

        va3, ve3 = self.ident.fresh("a3"), self.ident.fresh("e3")
        va4, vr1, vr2, vr3, vr4 = [self.ident.fresh("r") for _ in range(5)]
        lines = [
            f"    local {va1} = _wb_pcall(_wb_assert, false, {s_meow})",
            f"    local {va2} = _wb_pcall(_wb_assert, false, {s_lum})",
            f"    local {va3}, {ve3} = _wb_pcall(_wb_assert, nil, _wb_tostr({c4}))",
            f"    local {va4}, {vr1}, {vr2}, {vr3}, {vr4} = _wb_pcall(_wb_assert, {c1}, true, {c2}, {c3})",
            self._veq(
                vst,
                g,
                f"((not {va1}) and (not {va2}) and (not {va3}) and _wb_type({ve3}) == _wb_type(_wb_str_fn) and {va4} and {vr2} == true)",
                "true",
                tg + 2,
            ),
            self._fobs(vst, g, f"(if {va4} then ({vr1} * 5 + {vr3} * 11 + {vr4}) else 0)", c1 * 5 + c2 * 11 + c3, tg + 4),
        ]
        return "\n".join(lines)

    def _emit_coroutine_sm(self, vst: str, spec: ProbeSpec) -> str:
        g = spec.group_index
        tg = spec.step_tag
        c_seed, c_step, c_mul = spec.challenge_params
        e_create = self.vault.field_expr("coroutine", "create")
        e_resume = self.vault.field_expr("coroutine", "resume")
        e_yield = self.vault.field_expr("coroutine", "yield")
        e_status = self.vault.field_expr("coroutine", "status")
        s_nil = self.vault.expr("attempt to call a nil value")

        vcc, vcr, vcy, vcs = [self.ident.fresh("co") for _ in range(4)]
        vok = self.ident.fresh("ok")
        vstat = self.ident.fresh("st")
        vout = self.ident.fresh("vo")

        if spec.variant == 0:
            s_empty = self.vault.dbg_opt_expr("")
            eq_dead = self.vault.hash_eq_expr(vstat, "dead")
            vobj, vin, vy = self.ident.fresh("ob"), self.ident.fresh("in"), self.ident.fresh("yv")
            vr1, vv1, vr2, vr3 = [self.ident.fresh("rv") for _ in range(4)]
            lines = [
                f"    local {vok} = false",
                f"    local {vstat} = {s_empty}",
                f"    local {vout} = 0",
                f"    if _wb_type(coroutine) == _wb_str_tbl then",
                f"        local {vcc} = {e_create}",
                f"        local {vcr} = {e_resume}",
                f"        local {vcy} = {e_yield}",
                f"        local {vcs} = {e_status}",
                f"        if _wb_type({vcc}) == _wb_str_fn and _wb_type({vcr}) == _wb_str_fn and _wb_type({vcy}) == _wb_str_fn and _wb_type({vcs}) == _wb_str_fn then",
                f"            local {vobj} = {vcc}(function({vin})",
                f"                local {vy} = {vcy}({vin} + {c_step})",
                f"                _wb_err({s_nil}, 0)",
                f"                return {vy}",
                f"            end)",
                f"            local {vr1}, {vv1} = {vcr}({vobj}, {c_seed})",
                f"            local {vr2} = {vcr}({vobj}, 99)",
                f"            local {vr3} = {vcr}({vobj})",
                f"            {vstat} = {vcs}({vobj})",
                f"            if {vr1} and (not {vr2}) and (not {vr3}) and {eq_dead} then",
                f"                {vok} = true",
                f"                {vout} = {vv1}",
                f"            end",
                f"        end",
                f"    end",
                self._veq(vst, g, vok, "true", tg + 1),
                self._vhsh(vst, g, vstat, "dead", tg + 3),
                self._fobs(vst, g, vout, c_seed + c_step, tg + 5),
            ]
            return "\n".join(lines)

        s_empty = self.vault.dbg_opt_expr("")
        vobj, vin, vy1, vy2 = [self.ident.fresh("ob") for _ in range(4)]
        vs0 = self.ident.fresh("s0")
        eq_susp = self.vault.hash_eq_expr(vs0, "suspended")
        eq_dead = self.vault.hash_eq_expr(vstat, "dead")
        vr1, vv1, vr2, vv2, vr3, vr4 = [self.ident.fresh("r") for _ in range(6)]
        exp1 = c_seed * c_mul + c_step
        exp2 = exp1 + c_step * 2
        lines = [
            f"    local {vok} = false",
            f"    local {vstat} = {s_empty}",
            f"    local {vout} = 0",
            f"    if _wb_type(coroutine) == _wb_str_tbl then",
            f"        local {vcc} = {e_create}",
            f"        local {vcr} = {e_resume}",
            f"        local {vcy} = {e_yield}",
            f"        local {vcs} = {e_status}",
            f"        if _wb_type({vcc}) == _wb_str_fn and _wb_type({vcr}) == _wb_str_fn and _wb_type({vcy}) == _wb_str_fn and _wb_type({vcs}) == _wb_str_fn then",
            f"            local {vobj} = {vcc}(function({vin})",
            f"                local {vy1} = {vcy}({vin} * {c_mul} + {c_step})",
            f"                local {vy2} = {vcy}({vy1} + {c_step * 2})",
            f"                _wb_err({s_nil}, 0)",
            f"                return {vy2}",
            f"            end)",
            f"            local {vs0} = {vcs}({vobj})",
            f"            local {vr1}, {vv1} = {vcr}({vobj}, {c_seed})",
            f"            local {vr2}, {vv2} = {vcr}({vobj}, {vv1})",
            f"            local {vr3} = {vcr}({vobj}, 1)",
            f"            local {vr4} = {vcr}({vobj})",
            f"            {vstat} = {vcs}({vobj})",
            f"            if {eq_susp} and {vr1} and {vr2} and (not {vr3}) and (not {vr4}) and {eq_dead} then",
            f"                {vok} = true",
            f"                {vout} = {vv1} + {vv2}",
            f"            end",
            f"        end",
            f"    end",
            self._veq(vst, g, vok, "true", tg + 2),
            self._vhsh(vst, g, vstat, "dead", tg + 4),
            self._fobs(vst, g, vout, exp1 + exp2, tg + 6),
        ]
        return "\n".join(lines)

    def _emit_vector_buffer(self, vst: str, spec: ProbeSpec) -> str:
        g = spec.group_index
        tg = spec.step_tag
        b_byte1, b_byte2 = spec.challenge_params
        ev_cr = self.vault.field_expr("vector", "create")
        ev_dt = self.vault.field_expr("vector", "dot")
        ev_mg = self.vault.field_expr("vector", "magnitude")
        eb_cr = self.vault.field_expr("buffer", "create")
        eb_wf = self.vault.field_expr("buffer", "writef32")
        eb_ru = self.vault.field_expr("buffer", "readu32")
        eb_wu = self.vault.field_expr("buffer", "writeu32")
        eb_rf = self.vault.field_expr("buffer", "readf32")

        vvc, vvd, vvm = self.ident.fresh("vc"), self.ident.fresh("vd"), self.ident.fresh("vm")
        vbc, vwf, vru, vwu, vrf = [self.ident.fresh("bf") for _ in range(5)]
        vv1, vv2, vbad, vbuf = [self.ident.fresh("vb") for _ in range(4)]
        vok = self.ident.fresh("ok")
        vtp = self.ident.fresh("tp")
        vbits = self.ident.fresh("bt")
        eq_vec = self.vault.hash_eq_expr(vtp, "vector")

        if spec.variant == 0:
            s_empty = self.vault.dbg_opt_expr("")
            f_neg = -13.625
            u_neg = struct.unpack("<I", struct.pack("<f", f_neg))[0]
            f_pos = 18.75
            u_pos = struct.unpack("<I", struct.pack("<f", f_pos))[0]
            lines = [
                f"    local {vok} = false",
                f"    local {vtp} = {s_empty}",
                f"    local {vbits} = 0",
                f"    if _wb_type(vector) == _wb_str_tbl and _wb_type(buffer) == _wb_str_tbl then",
                f"        local {vvc}, {vvd}, {vvm} = {ev_cr}, {ev_dt}, {ev_mg}",
                f"        local {vbc}, {vwf}, {vru}, {vwu}, {vrf} = {eb_cr}, {eb_wf}, {eb_ru}, {eb_wu}, {eb_rf}",
                f"        if _wb_type({vvc}) == _wb_str_fn and _wb_type({vvd}) == _wb_str_fn and _wb_type({vvm}) == _wb_str_fn and _wb_type({vbc}) == _wb_str_fn then",
                f"            local {vv1} = {vvc}(3, 4, 12)",
                f"            local {vv2} = {vvc}(6, -8, 0)",
                f"            local {vbad} = _wb_pcall({vvd}, 1, 2)",
                f"            local {vbuf} = {vbc}(16)",
                f"            {vwf}({vbuf}, 0, {f_neg})",
                f"            {vwu}({vbuf}, 4, {u_pos})",
                f"            {vtp} = _wb_type({vv1})",
                f"            {vbits} = {vru}({vbuf}, 0)",
                f"            if {eq_vec} and (not {vbad}) and {vvm}({vv1}) == 13 and {vvd}({vv1}, {vv2}) == -14 and {vbits} == {u_neg} and {vrf}({vbuf}, 4) == {f_pos} then",
                f"                {vok} = true",
                f"            end",
                f"        end",
                f"    end",
                self._veq(vst, g, vok, "true", tg + 1),
                self._vhsh(vst, g, vtp, "vector", tg + 3),
                self._fobs(vst, g, vbits, u_neg, tg + 5),
            ]
            return "\n".join(lines)

        f_neg = -42.375
        u_neg = struct.unpack("<I", struct.pack("<f", f_neg))[0]
        f_pos = 29.125
        u_pos = struct.unpack("<I", struct.pack("<f", f_pos))[0]
        eb_w8 = self.vault.field_expr("buffer", "writeu8")
        eb_r8 = self.vault.field_expr("buffer", "readu8")
        s_empty = self.vault.dbg_opt_expr("")
        vw8, vr8 = self.ident.fresh("w8"), self.ident.fresh("r8")
        lines = [
            f"    local {vok} = false",
            f"    local {vtp} = {s_empty}",
            f"    local {vbits} = 0",
            f"    if _wb_type(vector) == _wb_str_tbl and _wb_type(buffer) == _wb_str_tbl then",
            f"        local {vvc}, {vvd}, {vvm} = {ev_cr}, {ev_dt}, {ev_mg}",
            f"        local {vbc}, {vwf}, {vru}, {vwu}, {vrf}, {vw8}, {vr8} = {eb_cr}, {eb_wf}, {eb_ru}, {eb_wu}, {eb_rf}, {eb_w8}, {eb_r8}",
            f"        if _wb_type({vvc}) == _wb_str_fn and _wb_type({vvd}) == _wb_str_fn and _wb_type({vvm}) == _wb_str_fn and _wb_type({vbc}) == _wb_str_fn then",
            f"            local {vv1} = {vvc}(5, 12, 0)",
            f"            local {vv2} = {vvc}(-4, 3, 7)",
            f"            local {vbad} = _wb_pcall({vvd}, 9, 4)",
            f"            local {vbuf} = {vbc}(16)",
            f"            {vwf}({vbuf}, 0, {f_neg})",
            f"            {vwu}({vbuf}, 8, {u_pos})",
            f"            {vw8}({vbuf}, 12, {b_byte1})",
            f"            {vw8}({vbuf}, 13, {b_byte2})",
            f"            {vtp} = _wb_type({vv1})",
            f"            {vbits} = _wb_bxor({vru}({vbuf}, 0), {vr8}({vbuf}, 12) + {vr8}({vbuf}, 13) * 256)",
            f"            if {eq_vec} and (not {vbad}) and {vvm}({vv1}) == 13 and {vvd}({vv1}, {vv2}) == 16 and {vru}({vbuf}, 0) == {u_neg} and {vrf}({vbuf}, 8) == {f_pos} then",
            f"                {vok} = true",
            f"            end",
            f"        end",
            f"    end",
            self._veq(vst, g, vok, "true", tg + 2),
            self._vhsh(vst, g, vtp, "vector", tg + 4),
            self._fobs(vst, g, vbits, u_neg ^ (b_byte1 + b_byte2 * 256), tg + 6),
        ]
        return "\n".join(lines)

    def _emit_host_env_antihook(self, vst: str, spec: ProbeSpec) -> str:
        g = spec.group_index
        tg = spec.step_tag
        nc_add, nc_arg, cf_ret, shuf_seed = spec.challenge_params
        nc_exp = nc_arg + nc_add

        e_dinfo = self.vault.field_expr("debug", "info")
        s_flsna = self.vault.dbg_opt_expr("flsna")
        s_sla = self.vault.dbg_opt_expr("sla")
        s_s = self.vault.dbg_opt_expr("s")
        s_f = self.vault.dbg_opt_expr("f")
        s_ts = self.vault.expr("__tostring")
        s_lenm = self.vault.expr("__len")

        venv = self.ident.fresh("eh")
        vok = self.ident.fresh("ok")
        vcnt = self.ident.fresh("ct")
        vchkc = self.ident.fresh("cc")
        vfn_self = self.ident.fresh("sf")
        vcf = self.ident.fresh("cf")
        vdinf = self.ident.fresh("df")

        if spec.variant == 0:
            vo, vf, vl, vs, vn, va, vv = [self.ident.fresh("ci") for _ in range(7)]
            vcs = self.ident.fresh("cs")
            eq_sc = self.vault.hash_eq_expr(vs, "[C]")
            chk_fn_code = (
                f"        local {vdinf} = if _wb_type(debug) == _wb_str_tbl then {e_dinfo} else nil\n"
                f"        local {vchkc} = function({vcf})\n"
                f"            if _wb_type({vcf}) ~= _wb_str_fn then return false end\n"
                f"            if _wb_type({vdinf}) ~= _wb_str_fn then return false end\n"
                f"            local {vo}, {vf}, {vl}, {vs}, {vn}, {va}, {vv} = _wb_pcall({vdinf}, {vcf}, {s_flsna})\n"
                f"            if not {vo} or not _wb_raweq({vf}, {vcf}) or {vl} ~= -1 or (not {eq_sc}) or _wb_type({vn}) ~= _wb_type(_wb_str_fn) or {va} ~= 0 or {vv} ~= true then return false end\n"
                f"            if _wb_type(setfenv) == _wb_str_fn then\n"
                f"                local {vcs} = _wb_pcall(setfenv, {vcf}, {{}})\n"
                f"                if {vcs} then return false end\n"
                f"            end\n"
                f"            return true\n"
                f"        end"
            )
        else:
            vo1, vs1, vl1, va1, vv1 = [self.ident.fresh("c1") for _ in range(5)]
            vo2, vs2 = self.ident.fresh("c2"), self.ident.fresh("c3")
            vcs = self.ident.fresh("cs")
            eq_s1 = self.vault.hash_eq_expr(vs1, "[C]")
            eq_s2 = self.vault.hash_eq_expr(vs2, "[C]")
            chk_fn_code = (
                f"        local {vdinf} = if _wb_type(debug) == _wb_str_tbl then {e_dinfo} else nil\n"
                f"        local {vchkc} = function({vcf})\n"
                f"            if _wb_type({vcf}) ~= _wb_str_fn then return false end\n"
                f"            if _wb_type({vdinf}) ~= _wb_str_fn then return false end\n"
                f"            local {vo1}, {vs1}, {vl1}, {va1}, {vv1} = _wb_pcall({vdinf}, {vcf}, {s_sla})\n"
                f"            local {vo2}, {vs2} = _wb_pcall({vdinf}, {vcf}, {s_s})\n"
                f"            if not {vo1} or (not {eq_s1}) or {vl1} ~= -1 or {va1} ~= 0 or {vv1} ~= true or not {vo2} or (not {eq_s2}) then return false end\n"
                f"            if _wb_type(setfenv) == _wb_str_fn then\n"
                f"                local {vcs} = _wb_pcall(setfenv, {vcf}, {{}})\n"
                f"                if {vcs} then return false end\n"
                f"            end\n"
                f"            return true\n"
                f"        end"
            )

        host_global_names = [
            "print", "warn", "loadstring", "request",
            "hookfunction", "hookmetamethod", "getnamecallmethod",
        ]
        order = list(range(len(host_global_names)))
        for idx in range(len(order) - 1, 0, -1):
            j = (shuf_seed + idx * 17) % (idx + 1)
            order[idx], order[j] = order[j], order[idx]

        global_checks: list[str] = []
        for gi_idx in order:
            gname = host_global_names[gi_idx]
            vgf = self.ident.fresh("gf")
            e_env_g = self.vault.field_expr(venv, gname)
            e_gt_g = self.vault.field_expr("_G", gname)
            global_checks.append(
                f"        local {vgf} = {e_env_g} or (_wb_type(_G) == _wb_str_tbl and {e_gt_g})\n"
                f"        if {vgf} ~= nil and not {vchkc}({vgf}) then {vok} = false end"
            )

        vmt = self.ident.fresh("em")
        vfp, vce, vosfe = self.ident.fresh("fp"), self.ident.fresh("ce"), self.ident.fresh("os")
        vf_renv, vok_re, vre_t, vre_mt = [self.ident.fresh("re") for _ in range(4)]
        vf_genv, vok_ge, vge_t, vge_mt = [self.ident.fresh("ge") for _ in range(4)]
        vf_isc, vo_ic1, vic1, vo_ic2, vic2, vo_ic3, vic3 = [self.ident.fresh("ic") for _ in range(7)]
        vf_isl, vo_il1, vil1, vo_il2, vil2 = [self.ident.fresh("il") for _ in range(5)]
        vf_ifh, vo_fh1, vfh1, vo_fh2, vfh2, vo_fh3, vfh3, vo_fh4, vfh4 = [self.ident.fresh("fh") for _ in range(9)]
        vtsk_ref, vtsk_sp, vtsk_df, vtsk_wt, vtsk_cn, vtsk_dl = [self.ident.fresh("tk") for _ in range(6)]
        vf_nc, vo_nc, vnc_w, vnc_x = [self.ident.fresh("nc") for _ in range(4)]
        vf_cl, vo_cl, vcl_w, vo_cr, vcl_r = [self.ident.fresh("cl") for _ in range(5)]
        vf_rl, vo_rl = self.ident.fresh("rl"), self.ident.fresh("or")
        vf_id, vo_id, vid_n, vid_v = [self.ident.fresh("id") for _ in range(4)]
        vg_ref = self.ident.fresh("gr")
        vgt_ref, vgt_mt = self.ident.fresh("gt"), self.ident.fresh("gm")
        vsh_ref, vsh_mt = self.ident.fresh("sh"), self.ident.fresh("sm")
        vu_ref, vu_new, vu_obj, vu_exp, vo_unm, vu_neg = [self.ident.fresh("ud") for _ in range(6)]

        root_key_names = (
            "string", "table", "bit32", "math", "buffer", "coroutine",
            "pcall", "xpcall", "setmetatable", "getmetatable", "rawget",
            "rawset", "rawequal", "type", "tostring", "tonumber", "next", "print",
        )
        root_key_hashes = ", ".join(self.const.emit_u32(self.vault.hash_tag(k)) for k in root_key_names)
        str_m_names = ("byte", "char", "sub", "format", "unpack", "pack")
        str_m_hashes = ", ".join(self.const.emit_u32(self.vault.hash_tag(k)) for k in str_m_names)

        v_e0, v_e1, v_mt0, v_root = [self.ident.fresh("ev") for _ in range(4)]
        v_rk_list, v_rki, v_rkn, v_re0v = [self.ident.fresh("rl") for _ in range(4)]
        v_sm_list, v_smi, v_smh, v_smk, v_smv = [self.ident.fresh("sm") for _ in range(5)]
        v_vc, v_vfn, v_var, v_va1, v_va2, v_va3 = [self.ident.fresh("vc") for _ in range(6)]
        v_vpass, v_veh, v_verr, v_vb1, v_vlv, v_vi, v_vokf, v_vff = [self.ident.fresh("vh") for _ in range(8)]
        v_vo1, v_vf1, v_vo2, v_vf2, v_vxok = [self.ident.fresh("vx") for _ in range(5)]
        v_badt = self.ident.fresh("bt")
        v_vp, v_pfn, v_ppass, v_pts, v_ptrap, v_peh, v_plv, v_pi, v_pokf, v_pff, v_po1, v_pf1, v_po2, v_pf2, v_pxok = [
            self.ident.fresh("vp") for _ in range(15)
        ]
        v_ctrip, v_cmt, v_ctbl, v_cpk = [self.ident.fresh("cn") for _ in range(4)]
        v_fz_fn, v_fz_s = self.ident.fresh("ff"), self.ident.fresh("fz")

        ef = self.vault.field_expr
        e_rk_e0 = self.vault.field_by_tag_expr(v_e0, v_rkn)
        e_rk_rt = self.vault.field_by_tag_expr(v_root, v_rkn)
        e_sm_k = self.vault.key_by_tag_expr("string", v_smh)
        e_sm_v = self.vault.field_by_tag_expr("string", v_smh)
        e_isfz = ef("table", "isfrozen")

        deep_antidumper_lines = [
            f"        if _wb_type(_wb_getfenv) == _wb_str_fn then",
            f"            local {v_e0} = _wb_getfenv(0)",
            f"            local {v_e1} = _wb_getfenv(1)",
            f"            if _wb_type({v_e0}) ~= _wb_str_tbl or not _wb_raweq({v_e0}, {v_e1}) then",
            f"                {vok} = false",
            f"            else",
            f"                local {v_mt0} = _wb_getmt({v_e0})",
            f"                if {v_mt0} ~= nil then",
            f"                    if _wb_type({v_mt0}) ~= _wb_str_tbl or _wb_type(_wb_rawget({v_mt0}, _wb_str_idx)) == _wb_str_fn or _wb_rawget({v_mt0}, _wb_str_nidx) ~= nil or {ef(v_mt0, '__tostring')} ~= nil then",
            f"                        {vok} = false",
            f"                    else",
            f"                        local {v_root} = _wb_rawget({v_mt0}, _wb_str_idx)",
            f"                        if _wb_type({v_root}) == _wb_str_tbl then",
            f"                            local {v_rk_list} = {{ {root_key_hashes} }}",
            f"                            for {v_rki} = 1, #{v_rk_list} do",
            f"                                local {v_rkn} = {v_rk_list}[{v_rki}]",
            f"                                local {v_re0v} = {e_rk_e0}",
            f"                                if {v_re0v} ~= nil and not _wb_raweq({v_re0v}, {e_rk_rt}) then",
            f"                                    {vok} = false",
            f"                                end",
            f"                            end",
            f"                        end",
            f"                    end",
            f"                end",
            f"            end",
            f"        end",
            f"        if _wb_type(string) ~= _wb_str_tbl or _wb_type(table) ~= _wb_str_tbl or _wb_type(bit32) ~= _wb_str_tbl or _wb_type(math) ~= _wb_str_tbl or _wb_type(buffer) ~= _wb_str_tbl or _wb_type(coroutine) ~= _wb_str_tbl then",
            f"            {vok} = false",
            f"        elseif _wb_type(_wb_getmt(string)) == _wb_str_tbl or _wb_type(_wb_getmt(table)) == _wb_str_tbl or _wb_type(_wb_getmt(bit32)) == _wb_str_tbl or _wb_type(_wb_getmt(math)) == _wb_str_tbl or _wb_type(_wb_getmt(buffer)) == _wb_str_tbl or _wb_type(_wb_getmt(coroutine)) == _wb_str_tbl then",
            f"            {vok} = false",
            f"        else",
            f"            local {v_sm_list} = {{ {str_m_hashes} }}",
            f"            for {v_smi} = 1, 6 do",
            f"                local {v_smh} = {v_sm_list}[{v_smi}]",
            f"                local {v_smk} = {e_sm_k}",
            f"                local {v_smv} = {e_sm_v}",
            f"                if {v_smk} == nil or {v_smv} == nil or not _wb_raweq((_wb_str_num)[{v_smk}], {v_smv}) then",
            f"                    {vok} = false",
            f"                    break",
            f"                end",
            f"            end",
            f"            local {v_fz_fn} = {e_isfz}",
            f"            if {vok} and _wb_type({v_fz_fn}) == _wb_str_fn then",
            f"                local {v_fz_s} = {v_fz_fn}(bit32)",
            f"                if {v_fz_fn}(string) ~= {v_fz_s} or {v_fz_fn}(table) ~= {v_fz_s} or {v_fz_fn}(math) ~= {v_fz_s} then",
            f"                    {vok} = false",
            f"                end",
            f"            end",
            f"        end",
            f"        if {vok} and _wb_type(xpcall) == _wb_str_fn and {vchkc}(xpcall) then",
            f"            local {v_badt} = {{}}",
            f"            local {v_vc} = function({v_vfn}, {v_var}, {v_va1}, {v_va2}, {v_va3})",
            f"                if not {vchkc}({v_vfn}) then return false end",
            f"                local {v_vpass} = false",
            f"                local {v_veh}",
            f"                {v_veh} = function({v_verr})",
            f"                    local {v_vb1} = _wb_type({v_verr}) == _wb_type(_wb_str_fn) and _wb_byte({v_verr}, 1) or 0",
            f"                    if {v_vb1} < 97 or {v_vb1} > 122 then {v_vpass} = false; return true end",
            f"                    local {v_vlv} = nil",
            f"                    for {v_vi} = 1, 6 do",
            f"                        local {v_vokf}, {v_vff} = _wb_pcall({vdinf}, {v_vi}, {s_f})",
            f"                        if {v_vokf} and _wb_raweq({v_vff}, {v_veh}) then {v_vlv} = {v_vi}; break end",
            f"                    end",
            f"                    if not {v_vlv} then {v_vpass} = false; return true end",
            f"                    local {v_vo1}, {v_vf1} = _wb_pcall({vdinf}, {v_vlv} + 1, {s_f})",
            f"                    local {v_vo2}, {v_vf2} = _wb_pcall({vdinf}, {v_vlv} + 2, {s_f})",
            f"                    {v_vpass} = {v_vo1} and {v_vo2} and _wb_raweq({v_vf1}, {v_vfn}) and _wb_raweq({v_vf2}, xpcall)",
            f"                    return true",
            f"                end",
            f"                local {v_vxok}",
            f"                if {v_var} == 0 then {v_vxok} = xpcall({v_vfn}, {v_veh})",
            f"                elseif {v_var} == 1 then {v_vxok} = xpcall({v_vfn}, {v_veh}, {v_va1})",
            f"                elseif {v_var} == 2 then {v_vxok} = xpcall({v_vfn}, {v_veh}, {v_va1}, {v_va2})",
            f"                else {v_vxok} = xpcall({v_vfn}, {v_veh}, {v_va1}, {v_va2}, {v_va3}) end",
            f"                if {v_vxok} then return false end",
            f"                return {v_vpass}",
            f"            end",
            f"            if not {v_vc}({ef('string', 'char')}, 1, -5) or not {v_vc}({ef('string', 'byte')}, 1, {v_badt}) or not {v_vc}({ef('string', 'sub')}, 2, {v_badt}, 1) or not {v_vc}({ef('string', 'format')}, 1, {v_badt}) or not {v_vc}({ef('string', 'unpack')}, 2, {v_badt}, {v_badt}) or not {v_vc}({ef('string', 'pack')}, 2, {v_badt}, 1) then {vok} = false end",
            f"            if {vok} and (not {v_vc}({ef('table', 'concat')}, 1, 123) or not {v_vc}({ef('table', 'unpack')}, 1, 123)) then {vok} = false end",
            f"            if {vok} and (not {v_vc}({ef('bit32', 'bxor')}, 1, {v_badt}) or not {v_vc}({ef('bit32', 'band')}, 1, {v_badt}) or not {v_vc}({ef('bit32', 'bor')}, 1, {v_badt}) or not {v_vc}({ef('bit32', 'bnot')}, 1, {v_badt}) or not {v_vc}({ef('bit32', 'lshift')}, 2, {v_badt}, 1) or not {v_vc}({ef('bit32', 'rshift')}, 2, {v_badt}, 1) or not {v_vc}({ef('bit32', 'lrotate')}, 2, {v_badt}, 1) or not {v_vc}({ef('bit32', 'rrotate')}, 2, {v_badt}, 1) or not {v_vc}({ef('bit32', 'extract')}, 3, 0, 40, 1)) then {vok} = false end",
            f"            if {vok} and (not {v_vc}({ef('math', 'floor')}, 1, {v_badt}) or not {v_vc}(_wb_setmt, 2, 123, {v_badt}) or not {v_vc}(_wb_getmt, 0) or not {v_vc}(_wb_rawget, 2, 123, 1) or not {v_vc}(_wb_rawset, 3, 123, 1, 1) or not {v_vc}(_wb_raweq, 1, 1) or not {v_vc}(_wb_type, 0) or not {v_vc}(_wb_tostr, 0) or not {v_vc}(tonumber, 0) or not {v_vc}(_wb_next, 1, 123) or not {v_vc}(_wb_pcall, 0) or not {v_vc}({ef('buffer', 'create')}, 1, -5) or not {v_vc}({ef('buffer', 'tostring')}, 1, 123) or not {v_vc}({ef('buffer', 'writeu8')}, 3, 0, 0, 0) or not {v_vc}({ef('buffer', 'writestring')}, 3, 0, 0, 0) or not {v_vc}({ef('buffer', 'fill')}, 3, 0, 0, 0)) then {vok} = false end",
            f"            if {vok} and _wb_type(print) == _wb_str_fn then",
            f"                local {v_vp} = function({v_pfn})",
            f"                    local {v_ppass} = false",
            f"                    local {v_pts}",
            f"                    {v_pts} = function() _wb_err(0, 0) end",
            f"                    local {v_ptrap} = _wb_setmt({{}}, {{ [{s_ts}] = {v_pts} }})",
            f"                    local {v_peh}",
            f"                    {v_peh} = function()",
            f"                        local {v_plv} = nil",
            f"                        for {v_pi} = 1, 7 do",
            f"                            local {v_pokf}, {v_pff} = _wb_pcall({vdinf}, {v_pi}, {s_f})",
            f"                            if {v_pokf} and _wb_raweq({v_pff}, {v_pts}) then {v_plv} = {v_pi}; break end",
            f"                        end",
            f"                        if not {v_plv} then {v_ppass} = false; return true end",
            f"                        local {v_po1}, {v_pf1} = _wb_pcall({vdinf}, {v_plv} + 1, {s_f})",
            f"                        local {v_po2}, {v_pf2} = _wb_pcall({vdinf}, {v_plv} + 2, {s_f})",
            f"                        {v_ppass} = {v_po1} and {v_po2} and _wb_raweq({v_pf1}, {v_pfn}) and _wb_raweq({v_pf2}, xpcall)",
            f"                        return true",
            f"                    end",
            f"                    local {v_pxok} = xpcall({v_pfn}, {v_peh}, {v_ptrap})",
            f"                    if {v_pxok} then return false end",
            f"                    return {v_ppass}",
            f"                end",
            f"                if not {v_vp}(print) then {vok} = false end",
            f"            end",
            f"        else",
            f"            {vok} = false",
            f"        end",
            f"        do",
            f"            local {v_ctrip} = false",
            f"            local {v_cmt} = {{",
            f"                [{s_ts}] = function() {v_ctrip} = true; return _wb_str_tbl end,",
            f"                [_wb_str_idx] = function() {v_ctrip} = true; return nil end,",
            f"                [_wb_str_nidx] = function() {v_ctrip} = true end,",
            f"                [{s_lenm}] = function() {v_ctrip} = true; return 0 end,",
            f"            }}",
            f"            local {v_ctbl} = _wb_setmt({{}}, {v_cmt})",
            f"            local {v_cpk} = _wb_pack({v_ctbl})",
            f"            if not _wb_raweq({v_cpk}[1], {v_ctbl}) or _wb_type({v_ctbl}) ~= _wb_str_tbl or _wb_rawget({v_ctbl}, 1) ~= nil or {v_ctrip} then",
            f"                {vok} = false",
            f"            end",
            f"        end",
        ]

        lines = [
            f"    local {vok} = true",
            f"    local {vcnt} = 11",
            f"    local {vfn_self} = function() return {cf_ret} end",
            f"    local {venv} = (_wb_type(_wb_getfenv) == _wb_str_fn and _wb_getfenv()) or _G",
            f"    if _wb_type({venv}) == _wb_str_tbl then",
            f"        local {vmt} = _wb_getmt({venv})",
            f"        if _wb_type({vmt}) == _wb_str_tbl and (_wb_type(_wb_rawget({vmt}, _wb_str_idx)) == _wb_str_fn or _wb_type(_wb_rawget({vmt}, _wb_str_nidx)) == _wb_str_fn or {ef(vmt, '__tostring')} ~= nil) then",
            f"            {vok} = false",
            f"        elseif {ef(venv, 'TrackedPath')} ~= nil or {ef(venv, 'StoredValue')} ~= nil then",
            f"            {vok} = false",
            f"        elseif _wb_type(_wb_getfenv) == _wb_str_fn then",
            f"            local {vfp} = function() end",
            f"            local {vce} = {{}}",
            f"            local {vosfe} = _wb_pcall(setfenv, {vfp}, {vce})",
            f"            if {vosfe} and (not _wb_raweq(_wb_getfenv({vfp}), {vce}) or _wb_getmt({vce}) ~= nil) then",
            f"                {vok} = false",
            f"            end",
            f"        end",
            chk_fn_code,
            *global_checks,
            *deep_antidumper_lines,
            f"        if not {vchkc}(_wb_setmt) or not {vchkc}(_wb_getmt) or not {vchkc}(_wb_pcall) or not {vchkc}(_wb_err) or not {vchkc}(_wb_assert) or not {vchkc}(_wb_type) or not {vchkc}(_wb_raweq) or not {vchkc}(_wb_rawget) or not {vchkc}(_wb_rawset) or not {vchkc}(_wb_unpack_f) then",
            f"            {vok} = false",
            f"        end",
            f"        if _wb_type(_wb_getfenv) == _wb_str_fn and not {vchkc}(_wb_getfenv) then",
            f"            {vok} = false",
            f"        end",
            f"        local {vf_renv} = {ef(venv, 'getrenv')}",
            f"        if _wb_type({vf_renv}) == _wb_str_fn then",
            f"            if not {vchkc}({vf_renv}) then {vok} = false else",
            f"                local {vok_re}, {vre_t} = _wb_pcall({vf_renv})",
            f"                if not {vok_re} or _wb_type({vre_t}) ~= _wb_str_tbl or _wb_raweq({vre_t}, {venv}) or _wb_type({ef(vre_t, '_G')}) ~= _wb_str_tbl or _wb_raweq({ef(vre_t, '_G')}, {vre_t}) or {ef(vre_t, 'TrackedPath')} ~= nil or not _wb_raweq({ef(vre_t, 'setmetatable')}, _wb_setmt) or not _wb_raweq({ef(vre_t, 'pcall')}, _wb_pcall) or not _wb_raweq({ef(vre_t, 'type')}, _wb_type) or not _wb_raweq({ef(vre_t, 'getfenv')}, _wb_getfenv) then",
            f"                    {vok} = false",
            f"                else",
            f"                    local {vre_mt} = _wb_getmt({vre_t})",
            f"                    if _wb_type({vre_mt}) == _wb_str_tbl and (_wb_type(_wb_rawget({vre_mt}, _wb_str_idx)) == _wb_str_fn or _wb_type(_wb_rawget({vre_mt}, _wb_str_nidx)) == _wb_str_fn or {ef(vre_mt, '__tostring')} ~= nil) then {vok} = false end",
            f"                end",
            f"            end",
            f"        end",
            f"        local {vf_genv} = {ef(venv, 'getgenv')}",
            f"        if _wb_type({vf_genv}) == _wb_str_fn then",
            f"            if not {vchkc}({vf_genv}) then {vok} = false else",
            f"                local {vok_ge}, {vge_t} = _wb_pcall({vf_genv})",
            f"                if not {vok_ge} or _wb_type({vge_t}) ~= _wb_str_tbl or {ef(vge_t, 'TrackedPath')} ~= nil or {ef(vge_t, 'StoredValue')} ~= nil then {vok} = false else",
            f"                    local {vge_mt} = _wb_getmt({vge_t})",
            f"                    if _wb_type({vge_mt}) == _wb_str_tbl and (_wb_type(_wb_rawget({vge_mt}, _wb_str_idx)) == _wb_str_fn or _wb_type(_wb_rawget({vge_mt}, _wb_str_nidx)) == _wb_str_fn or {ef(vge_mt, '__tostring')} ~= nil) then {vok} = false end",
            f"                end",
            f"            end",
            f"        end",
            f"        local {vf_isc} = {ef(venv, 'iscclosure')}",
            f"        if _wb_type({vf_isc}) == _wb_str_fn then",
            f"            if not {vchkc}({vf_isc}) then {vok} = false else",
            f"                local {vo_ic1}, {vic1} = _wb_pcall({vf_isc}, _wb_setmt)",
            f"                local {vo_ic2}, {vic2} = _wb_pcall({vf_isc}, _wb_unpack_f)",
            f"                local {vo_ic3}, {vic3} = _wb_pcall({vf_isc}, {vfn_self})",
            f"                if not {vo_ic1} or {vic1} ~= true or not {vo_ic2} or {vic2} ~= true or not {vo_ic3} or {vic3} ~= false then {vok} = false end",
            f"            end",
            f"        end",
            f"        local {vf_isl} = {ef(venv, 'islclosure')}",
            f"        if _wb_type({vf_isl}) == _wb_str_fn then",
            f"            if not {vchkc}({vf_isl}) then {vok} = false else",
            f"                local {vo_il1}, {vil1} = _wb_pcall({vf_isl}, _wb_setmt)",
            f"                local {vo_il2}, {vil2} = _wb_pcall({vf_isl}, {vfn_self})",
            f"                if not {vo_il1} or {vil1} ~= false or not {vo_il2} or {vil2} ~= true then {vok} = false end",
            f"            end",
            f"        end",
            f"        local {vf_ifh} = {ef(venv, 'isfunctionhooked')}",
            f"        if _wb_type({vf_ifh}) == _wb_str_fn then",
            f"            if not {vchkc}({vf_ifh}) then {vok} = false else",
            f"                local {vo_fh1}, {vfh1} = _wb_pcall({vf_ifh}, _wb_setmt)",
            f"                local {vo_fh2}, {vfh2} = _wb_pcall({vf_ifh}, _wb_unpack_f)",
            f"                local {vo_fh3}, {vfh3} = _wb_pcall({vf_ifh}, _wb_pcall)",
            f"                local {vo_fh4}, {vfh4} = _wb_pcall({vf_ifh}, _wb_type)",
            f"                if not {vo_fh1} or {vfh1} ~= false or not {vo_fh2} or {vfh2} ~= false or not {vo_fh3} or {vfh3} ~= false or not {vo_fh4} or {vfh4} ~= false then {vok} = false end",
            f"            end",
            f"        end",
            f"        local {vf_nc} = {ef(venv, 'newcclosure')}",
            f"        if _wb_type({vf_nc}) == _wb_str_fn then",
            f"            if not {vchkc}({vf_nc}) then {vok} = false else",
            f"                local {vo_nc}, {vnc_w} = _wb_pcall({vf_nc}, function({vnc_x}) return {vnc_x} + {nc_add} end)",
            f"                if not {vo_nc} or _wb_type({vnc_w}) ~= _wb_str_fn or {vnc_w}({nc_arg}) ~= {nc_exp} or not {vchkc}({vnc_w}) then {vok} = false end",
            f"            end",
            f"        end",
            f"        local {vf_cl} = {ef(venv, 'clonefunction')}",
            f"        if _wb_type({vf_cl}) == _wb_str_fn then",
            f"            if not {vchkc}({vf_cl}) then {vok} = false else",
            f"                local {vo_cl}, {vcl_w} = _wb_pcall({vf_cl}, _wb_pcall)",
            f"                if not {vo_cl} or _wb_type({vcl_w}) ~= _wb_str_fn or _wb_raweq({vcl_w}, _wb_pcall) or not {vchkc}({vcl_w}) then {vok} = false else",
            f"                    local {vo_cr}, {vcl_r} = {vcl_w}({vfn_self})",
            f"                    if not {vo_cr} or {vcl_r} ~= {cf_ret} then {vok} = false end",
            f"                end",
            f"            end",
            f"        end",
            f"        local {vf_rl} = {ef(venv, 'rawlen')}",
            f"        if _wb_type({vf_rl}) == _wb_str_fn then",
            f"            if not {vchkc}({vf_rl}) then {vok} = false else",
            f"                local {vo_rl} = _wb_pcall({vf_rl}, 123)",
            f"                if {vo_rl} then {vok} = false end",
            f"            end",
            f"        end",
            f"        local {vf_id} = {ef(venv, 'identifyexecutor')}",
            f"        if _wb_type({vf_id}) == _wb_str_fn then",
            f"            if not {vchkc}({vf_id}) then {vok} = false else",
            f"                local {vo_id}, {vid_n}, {vid_v} = _wb_pcall({vf_id})",
            f"                if not {vo_id} or _wb_type({vid_n}) ~= _wb_type(_wb_str_fn) or #{vid_n} == 0 or _wb_type({vid_v}) ~= _wb_type(_wb_str_fn) or #{vid_v} == 0 then {vok} = false end",
            f"            end",
            f"        end",
            f"        local {vg_ref} = {ef(venv, 'game')}",
            f"        if {vg_ref} ~= nil and _wb_raweq({vg_ref}, nil) then {vok} = false end",
            f"        local {vgt_ref} = {ef(venv, '_G')}",
            f"        if _wb_type({vgt_ref}) == _wb_str_tbl then",
            f"            if _wb_raweq({vgt_ref}, {venv}) or {ef(vgt_ref, 'TrackedPath')} ~= nil or {ef(vgt_ref, 'StoredValue')} ~= nil then {vok} = false else",
            f"                local {vgt_mt} = _wb_getmt({vgt_ref})",
            f"                if _wb_type({vgt_mt}) == _wb_str_tbl and (_wb_type(_wb_rawget({vgt_mt}, _wb_str_idx)) == _wb_str_fn or _wb_type(_wb_rawget({vgt_mt}, _wb_str_nidx)) == _wb_str_fn or {ef(vgt_mt, '__tostring')} ~= nil) then {vok} = false end",
            f"            end",
            f"        end",
            f"        local {vsh_ref} = {ef(venv, 'shared')}",
            f"        if _wb_type({vsh_ref}) == _wb_str_tbl then",
            f"            if _wb_raweq({vsh_ref}, {venv}) or {ef(vsh_ref, 'TrackedPath')} ~= nil then {vok} = false else",
            f"                local {vsh_mt} = _wb_getmt({vsh_ref})",
            f"                if _wb_type({vsh_mt}) == _wb_str_tbl and (_wb_type(_wb_rawget({vsh_mt}, _wb_str_idx)) == _wb_str_fn or _wb_type(_wb_rawget({vsh_mt}, _wb_str_nidx)) == _wb_str_fn or {ef(vsh_mt, '__tostring')} ~= nil) then {vok} = false end",
            f"            end",
            f"        end",
            f"        local {vtsk_ref} = {ef(venv, 'task')}",
            f"        if _wb_type({vtsk_ref}) == _wb_str_tbl then",
            f"            local {vtsk_sp} = {ef(vtsk_ref, 'spawn')}",
            f"            local {vtsk_df} = {ef(vtsk_ref, 'defer')}",
            f"            local {vtsk_wt} = {ef(vtsk_ref, 'wait')}",
            f"            local {vtsk_cn} = {ef(vtsk_ref, 'cancel')}",
            f"            local {vtsk_dl} = {ef(vtsk_ref, 'delay')}",
            f"            if (_wb_type({vtsk_sp}) == _wb_str_fn and not {vchkc}({vtsk_sp})) or (_wb_type({vtsk_df}) == _wb_str_fn and not {vchkc}({vtsk_df})) or (_wb_type({vtsk_wt}) == _wb_str_fn and not {vchkc}({vtsk_wt})) or (_wb_type({vtsk_cn}) == _wb_str_fn and not {vchkc}({vtsk_cn})) or (_wb_type({vtsk_dl}) == _wb_str_fn and not {vchkc}({vtsk_dl})) then {vok} = false end",
            f"            if {vok} and _wb_type({vf_ifh}) == _wb_str_fn then",
            f"                if (_wb_type({vtsk_sp}) == _wb_str_fn and (function() local _o, _h = _wb_pcall({vf_ifh}, {vtsk_sp}); return _o and _h ~= false end)()) or (_wb_type({vtsk_df}) == _wb_str_fn and (function() local _o, _h = _wb_pcall({vf_ifh}, {vtsk_df}); return _o and _h ~= false end)()) then {vok} = false end",
            f"            end",
            f"        end",
            f"        local {vu_ref} = {ef(venv, 'UDim2')}",
            f"        local {vu_new} = if _wb_type({vu_ref}) == _wb_str_tbl then {ef(vu_ref, 'new')} else nil",
            f"        if _wb_type({vu_new}) == _wb_str_fn then",
            f"            local {vu_obj} = {vu_new}(2, 3, 4, 5)",
            f"            local {vu_exp} = {vu_new}(-2, -3, -4, -5)",
            f"            local {vo_unm}, {vu_neg} = _wb_pcall(function() return -{vu_obj} end)",
            f"            if not {vo_unm} or {vu_neg} == nil or {vu_neg} ~= {vu_exp} then {vok} = false end",
            f"        end",
            f"        if {vok} then {vcnt} = {vfn_self}() + 17 end",
            f"    end",
            self._veq(vst, g, vok, "true", tg + 1),
            self._vhsh(vst, g, vcnt, cf_ret + 17, tg + 3),
        ]
        return "\n".join(lines)

    def _emit_ieee754_calibration(self, vst: str, spec: ProbeSpec) -> str:
        g = spec.group_index
        tg = spec.step_tag
        a_val, b_div = spec.challenge_params
        if spec.variant == 0:
            q_exp = (-a_val) // b_div
            r_exp = (-a_val) % b_div
            vnz, vq, vr, vok = [self.ident.fresh("nm") for _ in range(4)]
            lines = [
                f"    local {vnz} = -0.0",
                f"    local {vq} = (-{a_val}) // {b_div}",
                f"    local {vr} = (-{a_val}) % {b_div}",
                f"    local {vok} = ((1 / {vnz}) < 0) and _wb_raweq(0.0, {vnz}) and (not _wb_raweq({{}}, {{}})) and ({vq} * {b_div} + {vr} == -{a_val})",
                self._veq(vst, g, vok, "true", tg + 1),
                self._vhsh(vst, g, f"({vq} * 31 + {vr})", q_exp * 31 + r_exp, tg + 3),
            ]
            return "\n".join(lines)

        vbig, vnan, vd2, vok = [self.ident.fresh("fp") for _ in range(4)]
        lines = [
            f"    local {vbig} = 9007199254740992",
            f"    local {vnan} = 0 / 0",
            f"    local {vd2} = ({vbig} + 2) - {vbig}",
            f"    local {vok} = (({vbig} + 1) == {vbig}) and ({vd2} == 2) and ({vnan} ~= {vnan})",
            self._veq(vst, g, vok, "true", tg + 2),
            self._fobs(vst, g, f"({vd2} * {a_val} + {b_div})", 2 * a_val + b_div, tg + 4),
        ]
        return "\n".join(lines)

    def _emit_bit32_identities(self, vst: str, spec: ProbeSpec) -> str:
        g = spec.group_index
        tg = spec.step_tag
        w0, w1, rot = spec.challenge_params
        e_dinfo = self.vault.field_expr("debug", "info")
        s_s = self.vault.dbg_opt_expr("s")
        b32_members = (
            "bxor", "band", "bor", "bnot", "lshift", "rshift", "arshift",
            "lrotate", "rrotate", "extract", "replace", "btest", "countlz", "countrz",
        )
        m_hashes = [self.const.emit_u32(self.vault.hash_tag(m)) for m in b32_members]
        vbok = self.ident.fresh("bk")
        vdinf = self.ident.fresh("di")
        vmlist = self.ident.fresh("ml")
        vmi = self.ident.fresh("mi")
        vfn = self.ident.fresh("bf")
        vokd, vsd = self.ident.fresh("od"), self.ident.fresh("sd")
        voks = self.ident.fresh("os")

        ef = self.vault.field_expr
        e_b32_dyn = self.vault.field_by_tag_expr("bit32", f"{vmlist}[{vmi}]")
        eq_sd = self.vault.hash_eq_expr(vsd, "[C]")

        b32_guard = [
            f"    local {vdinf} = if _wb_type(debug) == _wb_str_tbl then {e_dinfo} else nil",
            f"    local {vbok} = (_wb_type(bit32) == _wb_str_tbl and _wb_getmt(bit32) == nil and _wb_type({vdinf}) == _wb_str_fn)",
            f"    if {vbok} then",
            f"        local {vmlist} = {{ {', '.join(m_hashes)} }}",
            f"        for {vmi} = 1, 14 do",
            f"            local {vfn} = {e_b32_dyn}",
            f"            if _wb_type({vfn}) ~= _wb_str_fn then {vbok} = false; break end",
            f"            local {vokd}, {vsd} = _wb_pcall({vdinf}, {vfn}, {s_s})",
            f"            if not {vokd} or (not {eq_sd}) then {vbok} = false; break end",
            f"            if _wb_type(setfenv) == _wb_str_fn then",
            f"                local {voks} = _wb_pcall(setfenv, {vfn}, {{}})",
            f"                if {voks} then {vbok} = false; break end",
            f"            end",
            f"        end",
            f"        if {vbok} then",
            f"            if {ef('bit32', 'countlz')}(1048576) ~= 11 or {ef('bit32', 'countrz')}(1048576) ~= 20 or {ef('bit32', 'arshift')}(2147483648, 4) ~= 4160749568 or {ef('bit32', 'btest')}(240, 15) ~= false or {ef('bit32', 'replace')}(0, 29, 4, 5) ~= 464 or {ef('bit32', 'extract')}(464, 4, 5) ~= 29 then",
            f"                {vbok} = false",
            f"            end",
            f"        end",
            f"    end",
        ]

        if spec.variant == 0:
            vrr, vdm1, vdm2 = self.ident.fresh("br"), self.ident.fresh("d1"), self.ident.fresh("d2")
            dm_exp = ((w0 & w1) ^ 0xFFFFFFFF) & 0xFFFFFFFF
            lines = [
                *b32_guard,
                f"    local {vrr} = _wb_rotl32(_wb_rotl32({self.const.emit_u32(w0)}, {rot}), {32 - rot})",
                f"    local {vdm1} = _wb_bxor(_wb_band({self.const.emit_u32(w0)}, {self.const.emit_u32(w1)}), 4294967295)",
                f"    local {vdm2} = _wb_bor(_wb_bxor({self.const.emit_u32(w0)}, 4294967295), _wb_bxor({self.const.emit_u32(w1)}, 4294967295))",
                self._veq(vst, g, f"({vbok} and {vrr} == {self.const.emit_u32(w0)} and {vdm1} == {vdm2} and ({vbok} and {ef('bit32', 'bxor')}({w0}, {w1}) == _wb_bxor({w0}, {w1})))", "true", tg + 1),
                self._vhsh(vst, g, vdm1, dm_exp, tg + 3),
            ]
            return "\n".join(lines)

        sh = (rot % 15) + 1
        mask = (1 << sh) - 1
        sum_u32 = (w0 + w1) & 0xFFFFFFFF
        vlhs, vrhs, vrec = self.ident.fresh("lh"), self.ident.fresh("rh"), self.ident.fresh("rc")
        lines = [
            *b32_guard,
            f"    local {vlhs} = _wb_band(({self.const.emit_u32(w0)} + {self.const.emit_u32(w1)}) % 4294967296, 4294967295)",
            f"    local {vrhs} = _wb_band((_wb_bxor({self.const.emit_u32(w0)}, {self.const.emit_u32(w1)}) + 2 * _wb_band({self.const.emit_u32(w0)}, {self.const.emit_u32(w1)})) % 4294967296, 4294967295)",
            f"    local {vrec} = _wb_bor(_wb_lshift(_wb_rshift({self.const.emit_u32(w0)}, {sh}), {sh}), _wb_band({self.const.emit_u32(w0)}, {mask}))",
            self._veq(vst, g, f"({vbok} and {vlhs} == {vrhs} and {vrec} == {self.const.emit_u32(w0)} and ({vbok} and {ef('bit32', 'band')}({w0}, {w1}) == _wb_band({w0}, {w1})))", "true", tg + 2),
            self._fobs(vst, g, vlhs, sum_u32, tg + 4),
        ]
        return "\n".join(lines)

    def _emit_closure_upvalue(self, vst: str, spec: ProbeSpec) -> str:
        g = spec.group_index
        tg = spec.step_tag
        u_init, p_init, delta = spec.challenge_params
        if spec.variant == 0:
            vsh = self.ident.fresh("sh")
            vmk = self.ident.fresh("mk")
            vseed, vloc, vdx = self.ident.fresh("sd"), self.ident.fresh("lc"), self.ident.fresh("dx")
            vc1, vc2 = self.ident.fresh("c1"), self.ident.fresh("c2")
            vr1, vr2, vr3 = self.ident.fresh("r1"), self.ident.fresh("r2"), self.ident.fresh("r3")
            s1 = u_init + delta
            l1 = p_init + 1
            s2 = s1 + delta * 2
            l2 = (p_init + 5) + 1
            s3 = s2 + 3
            l1_b = l1 + 1
            exp_total = (s1 + l1) + (s2 + l2) + (s3 + l1_b)
            lines = [
                f"    local {vsh} = {u_init}",
                f"    local {vmk} = function({vseed})",
                f"        local {vloc} = {vseed}",
                f"        return function({vdx})",
                f"            {vsh} += {vdx}",
                f"            {vloc} += 1",
                f"            return {vsh} + {vloc}",
                f"        end",
                f"    end",
                f"    local {vc1} = {vmk}({p_init})",
                f"    local {vc2} = {vmk}({p_init + 5})",
                f"    local {vr1} = {vc1}({delta})",
                f"    local {vr2} = {vc2}({delta * 2})",
                f"    local {vr3} = {vc1}(3)",
                self._veq(vst, g, vsh, str(s3), tg + 1),
                self._vhsh(vst, g, f"({vr1} + {vr2} + {vr3})", exp_total, tg + 3),
            ]
            return "\n".join(lines)

        vacc = self.ident.fresh("ac")
        vstep = self.ident.fresh("sp")
        vread = self.ident.fresh("rd")
        vi = self.ident.fresh("ii")
        cur = u_init
        for idx in range(1, 5):
            cur = cur * 3 + idx * delta
        lines = [
            f"    local {vacc} = {u_init}",
            f"    local {vstep} = function({vi}) {vacc} = {vacc} * 3 + {vi} * {delta} end",
            f"    local {vread} = function() return {vacc} end",
            f"    for {vi} = 1, 4 do {vstep}({vi}) end",
            self._veq(vst, g, f"{vread}()", str(cur), tg + 2),
            self._fobs(vst, g, f"({vread}() + {p_init})", cur + p_init, tg + 4),
        ]
        return "\n".join(lines)

    def _emit_string_coherence(self, vst: str, spec: ProbeSpec) -> str:
        g = spec.group_index
        tg = spec.step_tag
        chars = spec.challenge_params
        tok = "".join(chr(c) for c in chars)
        e_find = self.vault.field_expr("string", "find")
        e_sub = self.vault.field_expr("string", "sub")
        vtok = self.vault.expr(tok)

        if spec.variant == 0:
            vfnd = self.ident.fresh("fd")
            vwsum = self.ident.fresh("ws")
            vi = self.ident.fresh("si")
            vp1 = self.ident.fresh("p1")
            w_exp = sum(c * (idx + 1) for idx, c in enumerate(chars))
            sub_needle = self.vault.expr(tok[2:5])
            lines = [
                f"    local {vfnd} = {e_find}",
                f"    local {vwsum} = 0",
                f"    for {vi} = 1, #{vtok} do {vwsum} += _wb_byte({vtok}, {vi}) * {vi} end",
                f"    local {vp1} = {vfnd}({vtok}, {sub_needle}, 1, true)",
                self._veq(vst, g, f"(#{vtok} == 6 and {vp1} == 3)", "true", tg + 1),
                self._vhsh(vst, g, vtok, tok, tg + 3),
                self._fobs(vst, g, vwsum, w_exp, tg + 5),
            ]
            return "\n".join(lines)

        vsub = self.ident.fresh("sb")
        vrec = self.ident.fresh("rc")
        recomb = tok[3:] + tok[:3]
        lines = [
            f"    local {vsub} = {e_sub}",
            f"    local {vrec} = {vsub}({vtok}, 4, 6) .. {vsub}({vtok}, 1, 3)",
            self._veq(vst, g, f"(#{vrec} == 6 and _wb_byte({vrec}, 1) == {chars[3]})", "true", tg + 2),
            self._vhsh(vst, g, vrec, recomb, tg + 4),
        ]
        return "\n".join(lines)

    def _emit_table_iteration(self, vst: str, spec: ProbeSpec) -> str:
        g = spec.group_index
        tg = spec.step_tag
        v1, v2, v3 = spec.challenge_params
        s_zero = self.vault.expr("0")

        if spec.variant == 0:
            vt = self.ident.fresh("tb")
            vnz = self.ident.fresh("nz")
            varr = self.ident.fresh("ar")
            vk, vv = self.ident.fresh("tk"), self.ident.fresh("tv")
            vxsum = self.ident.fresh("xs")
            exp_x = (1 * v1) ^ (2 * v2) ^ (3 * v3)
            lines = [
                f"    local {vt} = {{}}",
                f"    local {vnz} = -0.0",
                f"    {vt}[{vnz}] = {v1}",
                f"    local {varr} = {{ {v1}, {v2}, {v3} }}",
                f"    local {vxsum} = 0",
                f"    for {vk}, {vv} in _wb_next, {varr} do",
                f"        {vxsum} = _wb_bxor({vxsum}, {vk} * {vv})",
                f"    end",
                self._veq(vst, g, f"({vt}[0] == {v1} and {vt}[{s_zero}] == nil and #{varr} == 3 and _wb_next({{}}) == nil)", "true", tg + 1),
                self._vhsh(vst, g, vxsum, exp_x, tg + 3),
            ]
            return "\n".join(lines)

        vt = self.ident.fresh("tb")
        vk, vv = self.ident.fresh("tk"), self.ident.fresh("tv")
        vsum = self.ident.fresh("sm")
        vcnt = self.ident.fresh("cn")
        lines = [
            f"    local {vt} = {{ {v1}, {v2} }}",
            f"    _wb_rawset({vt}, 3, {v3})",
            f"    local {vsum} = 0",
            f"    local {vcnt} = 0",
            f"    for {vk}, {vv} in _wb_next, {vt} do",
            f"        {vcnt} += 1",
            f"        {vsum} += {vk} * 13 + {vv}",
            f"    end",
            self._veq(vst, g, f"({vcnt} == 3 and #{vt} == 3 and _wb_rawget({vt}, 4) == nil)", "true", tg + 2),
            self._fobs(vst, g, vsum, (1 * 13 + v1) + (2 * 13 + v2) + (3 * 13 + v3), tg + 4),
        ]
        return "\n".join(lines)

    def _emit_task_lib_hook_check(self, vst: str, spec: ProbeSpec) -> str:
        g = spec.group_index
        tg = spec.step_tag
        base_cnt, fold_add, shuf_seed = spec.challenge_params

        ef = self.vault.field_expr
        s_s = self.vault.dbg_opt_expr("s")
        s_flsna = self.vault.dbg_opt_expr("flsna")
        e_dinfo = self.vault.field_expr("debug", "info")

        vok = self.ident.fresh("tk")
        vcnt = self.ident.fresh("tc")
        vtbl = self.ident.fresh("tb")
        vdinf = self.ident.fresh("td")
        vchkc = self.ident.fresh("cc")
        vcf, vo1, vs1, vl1, va1, vv1, vcs = [self.ident.fresh("tf") for _ in range(7)]
        vfn, vi, vnfns, vokf, vfh, vifh = [self.ident.fresh("tl") for _ in range(6)]
        vmt, vmt_ni, vmt_idx = [self.ident.fresh("tm") for _ in range(3)]
        venv = self.ident.fresh("te")

        cnt_exp = base_cnt + fold_add

        eq_s1 = self.vault.hash_eq_expr(vs1, "[C]")

        lines = [
            f"    local {vok} = true",
            f"    local {vcnt} = {self.const.emit_u32(base_cnt)}",
            f"    local {vdinf} = if _wb_type(debug) == _wb_str_tbl then {e_dinfo} else nil",
            f"    local {vchkc} = function({vcf})",
            f"        if _wb_type({vcf}) ~= _wb_str_fn then return false end",
            f"        if _wb_type({vdinf}) ~= _wb_str_fn then return true end",
            f"        local {vo1}, {vs1}, {vl1}, {va1}, {vv1} = _wb_pcall({vdinf}, {vcf}, {s_flsna})",
            f"        if not {vo1} or (not {eq_s1}) or {vl1} ~= -1 then return false end",
            f"        if _wb_type(setfenv) == _wb_str_fn then",
            f"            local {vcs} = _wb_pcall(setfenv, {vcf}, {{}})",
            f"            if {vcs} then return false end",
            f"        end",
            f"        return true",
            f"    end",
            f"    local {venv} = (_wb_type(_wb_getfenv) == _wb_str_fn and _wb_getfenv()) or _G",
            f"    local {vtbl} = if _wb_type({venv}) == _wb_str_tbl then {ef(venv, 'task')} else nil",
            f"    if _wb_type({vtbl}) == _wb_str_tbl then",
            f"        local {vmt} = _wb_getmt({vtbl})",
            f"        if _wb_type({vmt}) == _wb_str_tbl then",
            f"            local {vmt_ni} = _wb_rawget({vmt}, _wb_str_nidx)",
            f"            local {vmt_idx} = _wb_rawget({vmt}, _wb_str_idx)",
            f"            if _wb_type({vmt_ni}) == _wb_str_fn or _wb_type({vmt_idx}) == _wb_str_fn then {vok} = false end",
            f"        end",
            f"        local {vnfns} = {{ {ef(vtbl, 'spawn')}, {ef(vtbl, 'defer')}, {ef(vtbl, 'wait')}, {ef(vtbl, 'cancel')}, {ef(vtbl, 'delay')} }}",
            f"        local {vifh} = if _wb_type({venv}) == _wb_str_tbl then {ef(venv, 'isfunctionhooked')} else nil",
            f"        for {vi} = 1, 5 do",
            f"            {vfn} = {vnfns}[{vi}]",
            f"            if _wb_type({vfn}) == _wb_str_fn then",
            f"                if not {vchkc}({vfn}) then {vok} = false; break end",
            f"                if _wb_type({vifh}) == _wb_str_fn then",
            f"                    local {vokf}, {vfh} = _wb_pcall({vifh}, {vfn})",
            f"                    if {vokf} and {vfh} ~= false then {vok} = false; break end",
            f"                end",
            f"                {vcnt} += 1",
            f"            end",
            f"        end",
            f"    end",
            f"    if {vok} then {vcnt} += {self.const.emit_u32(fold_add)} end",
            self._veq(vst, g, vok, "true", tg + 1),
            self._fobs(vst, g, vcnt, cnt_exp, tg + 3),
        ]
        return "\n".join(lines)

    def _emit_global_hook_identity_sweep(self, vst: str, spec: ProbeSpec) -> str:
        g = spec.group_index
        tg = spec.step_tag
        base_cnt, fold_add, shuf_seed = spec.challenge_params

        ef = self.vault.field_expr
        s_s = self.vault.dbg_opt_expr("s")
        s_sl = self.vault.dbg_opt_expr("sl")
        e_dinfo = self.vault.field_expr("debug", "info")

        vok = self.ident.fresh("gi")
        vcnt = self.ident.fresh("gc")
        vdinf = self.ident.fresh("gd")
        venv = self.ident.fresh("ge")
        vchkc = self.ident.fresh("gk")
        vcf, vo1, vs1, vl1, vo2, vs2, vcs = [self.ident.fresh("gf") for _ in range(7)]
        vifh, vifh_ok, vifh_r = [self.ident.fresh("gh") for _ in range(3)]
        vi, vfns, vfn, vokf = [self.ident.fresh("gl") for _ in range(4)]

        cnt_exp = base_cnt + fold_add
        eq_s1 = self.vault.hash_eq_expr(vs1, "[C]")
        eq_s2 = self.vault.hash_eq_expr(vs2, "[C]")

        core_global_names = ["rawget", "rawset", "rawequal", "type", "tostring", "tonumber"]
        order = list(range(len(core_global_names)))
        for idx in range(len(order) - 1, 0, -1):
            j = (shuf_seed + idx * 31) % (idx + 1)
            order[idx], order[j] = order[j], order[idx]

        core_fn_exprs = ", ".join(
            ef(venv, core_global_names[order[i]]) for i in range(len(core_global_names))
        )

        lines = [
            f"    local {vok} = true",
            f"    local {vcnt} = {self.const.emit_u32(base_cnt)}",
            f"    local {vdinf} = if _wb_type(debug) == _wb_str_tbl then {e_dinfo} else nil",
            f"    local {venv} = (_wb_type(_wb_getfenv) == _wb_str_fn and _wb_getfenv()) or _G",
            f"    local {vchkc} = function({vcf})",
            f"        if _wb_type({vcf}) ~= _wb_str_fn then return false end",
            f"        if _wb_type({vdinf}) ~= _wb_str_fn then return true end",
            f"        local {vo1}, {vs1}, {vl1} = _wb_pcall({vdinf}, {vcf}, {s_sl})",
            f"        if not {vo1} or (not {eq_s1}) or {vl1} ~= -1 then return false end",
            f"        local {vo2}, {vs2} = _wb_pcall({vdinf}, {vcf}, {s_s})",
            f"        if not {vo2} or (not {eq_s2}) then return false end",
            f"        if _wb_type(setfenv) == _wb_str_fn then",
            f"            local {vcs} = _wb_pcall(setfenv, {vcf}, {{}})",
            f"            if {vcs} then return false end",
            f"        end",
            f"        return true",
            f"    end",
            f"    local {vifh} = if _wb_type({venv}) == _wb_str_tbl then {ef(venv, 'isfunctionhooked')} else nil",
            f"    if _wb_type({venv}) == _wb_str_tbl then",
            f"        local {vfns} = {{ {core_fn_exprs} }}",
            f"        for {vi} = 1, {len(core_global_names)} do",
            f"            {vfn} = {vfns}[{vi}]",
            f"            if _wb_type({vfn}) == _wb_str_fn then",
            f"                if not {vchkc}({vfn}) then {vok} = false; break end",
            f"                if _wb_type({vifh}) == _wb_str_fn then",
            f"                    local {vokf}, {vifh_r} = _wb_pcall({vifh}, {vfn})",
            f"                    if {vokf} and {vifh_r} ~= false then {vok} = false; break end",
            f"                end",
            f"                {vcnt} += 1",
            f"            end",
            f"        end",
            f"        local {vifh_ok} = {ef(venv, 'print')}",
            f"        if _wb_type({vifh_ok}) == _wb_str_fn and not {vchkc}({vifh_ok}) then {vok} = false end",
            f"        if {vok} then",
            f"            local _w = {ef(venv, 'warn')}",
            f"            if _wb_type(_w) == _wb_str_fn and not {vchkc}(_w) then {vok} = false end",
            f"        end",
            f"        if {vok} then",
            f"            local _tf = {ef(venv, 'typeof')}",
            f"            if _wb_type(_tf) == _wb_str_fn and not {vchkc}(_tf) then {vok} = false end",
            f"        end",
            f"    end",
            f"    if {vok} then {vcnt} += {self.const.emit_u32(fold_add)} end",
            self._veq(vst, g, vok, "true", tg + 1),
            self._fobs(vst, g, vcnt, cnt_exp, tg + 3),
        ]
        return "\n".join(lines)
