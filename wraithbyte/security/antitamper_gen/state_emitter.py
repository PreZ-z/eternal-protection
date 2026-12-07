from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from wraithbyte.security.antitamper_gen.algorithms import (
    PolymorphicStateDigestSimulator,
    eval_fingerprint_py,
)
from wraithbyte.security.antitamper_gen.models import (
    AntiTamperArchitecturePlan,
    DigestEngineFamily,
    FailureResponseMode,
    StateLayoutStrategy,
)
from wraithbyte.security.antitamper_gen.naming_constants import (
    PolymorphicConstantSynthesizer,
    PolymorphicIdentifierSynthesizer,
)

if TYPE_CHECKING:
    from wraithbyte.diversification import WraithDRBG


@dataclass
class StateEngineBindings:
    fn_make_state: str
    fn_fp: str
    fn_mix2: str
    fn_perturb: str
    fn_absorb: str
    fn_verify_eq: str
    fn_verify_hash: str
    fn_fold_obs: str
    fn_ckpt_group: str
    fn_squeeze: str
    is_ssa_tuple: bool


class PolymorphicStateEngineEmitter:
    def __init__(
        self,
        plan: AntiTamperArchitecturePlan,
        drbg: "WraithDRBG",
        ident: PolymorphicIdentifierSynthesizer,
        const: PolymorphicConstantSynthesizer,
    ) -> None:
        self.plan = plan
        self.drbg = drbg
        self.ident = ident
        self.const = const
        self.total_words = plan.lane_count + plan.group_count + 2
        self.perm = plan.lane_permutation
        self.sim = PolymorphicStateDigestSimulator(
            lane_count=plan.lane_count,
            group_count=plan.group_count,
            initial_lanes=plan.initial_lanes,
            group_seeds=plan.group_seeds,
            digest_family=plan.digest_engine,
            digest_params=plan.digest_params,
            failure_mode=plan.failure_mode,
            failure_params=plan.failure_params,
        )
        self.bindings = StateEngineBindings(
            fn_make_state=ident.fresh("mkst"),
            fn_fp=ident.fresh("fph"),
            fn_mix2=ident.fresh("mx2"),
            fn_perturb=ident.fresh("ptb"),
            fn_absorb=ident.fresh("abs"),
            fn_verify_eq=ident.fresh("veq"),
            fn_verify_hash=ident.fresh("vhsh"),
            fn_fold_obs=ident.fresh("fobs"),
            fn_ckpt_group=ident.fresh("ckpt"),
            fn_squeeze=ident.fresh("sqz"),
            is_ssa_tuple=(plan.state_layout == StateLayoutStrategy.FLAT_REGISTER_TUPLE),
        )
        self._op_get = drbg.rand_range(11, 97)
        self._op_set = drbg.rand_range(101, 211)
        self._ring_ka = drbg.rand_range(3, 29)
        self._ring_kb = drbg.rand_range(31, 67)
        self._base_a = drbg.rand_range(5, 23)
        self._stride_a = drbg.rand_range(3, 11)
        self._base_b = drbg.rand_range(7, 29)
        self._stride_b = drbg.rand_range(3, 13)
        self._record_fields = tuple(ident.fresh("sl") for _ in range(self.total_words))
        self._matrix_cols = (self.total_words + 2) // 3

    def _phys_of_lane(self, lane_idx: int) -> int:
        return self.perm[lane_idx]

    def _phys_of_group(self, group_1idx: int) -> int:
        return self.perm[self.plan.lane_count + (group_1idx - 1)]

    def _phys_of_step(self) -> int:
        return self.perm[self.plan.lane_count + self.plan.group_count]

    def _phys_of_fail(self) -> int:
        return self.perm[self.plan.lane_count + self.plan.group_count + 1]

    def _initial_word_by_logical(self, logical_idx: int) -> int:
        lc = self.plan.lane_count
        gc = self.plan.group_count
        if logical_idx < lc:
            return self.plan.initial_lanes[logical_idx]
        if logical_idx < lc + gc:
            return self.plan.group_seeds[logical_idx - lc]
        return 0

    def _emit_read_phys(self, st_var: str, phys_idx: int) -> str:
        lay = self.plan.state_layout
        if lay == StateLayoutStrategy.PACKED_BUFFER_LE:
            return f"_wb_bru32({st_var}, {phys_idx * 4})"
        if lay == StateLayoutStrategy.CLOSURE_VAULT_CELLS:
            return f"{st_var}({self._op_get}, {phys_idx + 1})"
        if lay == StateLayoutStrategy.SPLIT_DUAL_RING:
            if phys_idx % 2 == 0:
                k = self._base_a + (phys_idx // 2) * self._stride_a
                return f"{st_var}[{self._ring_ka}][{k}]"
            k = self._base_b + (phys_idx // 2) * self._stride_b
            return f"{st_var}[{self._ring_kb}][{k}]"
        if lay == StateLayoutStrategy.HASHED_RECORD_SLOTS:
            return f"{st_var}.{self._record_fields[phys_idx]}"
        if lay == StateLayoutStrategy.FLAT_REGISTER_TUPLE:
            return f"{st_var}[{phys_idx + 1}]"
        r = (phys_idx % 3) + 1
        c = (phys_idx // 3) + 1
        return f"{st_var}[{r}][{c}]"

    def _emit_write_phys(self, st_var: str, phys_idx: int, val_expr: str) -> str:
        u_expr = f"_wb_band(({val_expr}) % 4294967296, 4294967295)"
        lay = self.plan.state_layout
        if lay == StateLayoutStrategy.PACKED_BUFFER_LE:
            return f"_wb_bwu32({st_var}, {phys_idx * 4}, {u_expr})"
        if lay == StateLayoutStrategy.CLOSURE_VAULT_CELLS:
            return f"{st_var}({self._op_set}, {phys_idx + 1}, {u_expr})"
        if lay == StateLayoutStrategy.SPLIT_DUAL_RING:
            if phys_idx % 2 == 0:
                k = self._base_a + (phys_idx // 2) * self._stride_a
                return f"{st_var}[{self._ring_ka}][{k}] = {u_expr}"
            k = self._base_b + (phys_idx // 2) * self._stride_b
            return f"{st_var}[{self._ring_kb}][{k}] = {u_expr}"
        if lay == StateLayoutStrategy.HASHED_RECORD_SLOTS:
            return f"{st_var}.{self._record_fields[phys_idx]} = {u_expr}"
        if lay == StateLayoutStrategy.FLAT_REGISTER_TUPLE:
            return f"{st_var}[{phys_idx + 1}] = {u_expr}"
        r = (phys_idx % 3) + 1
        c = (phys_idx // 3) + 1
        return f"{st_var}[{r}][{c}] = {u_expr}"

    def _emit_group_phys_table(self, tbl_var: str) -> str:
        entries = [str(self._phys_of_group(g)) for g in range(1, self.plan.group_count + 1)]
        return f"local {tbl_var} = {{{','.join(entries)}}}"

    def _emit_dyn_read(self, fn_rd: str, st_var: str, p_var: str) -> str:
        lay = self.plan.state_layout
        if lay == StateLayoutStrategy.PACKED_BUFFER_LE:
            return (
                f"local function {fn_rd}({st_var}, {p_var})\n"
                f"    return _wb_bru32({st_var}, {p_var} * 4)\n"
                f"end"
            )
        if lay == StateLayoutStrategy.CLOSURE_VAULT_CELLS:
            return (
                f"local function {fn_rd}({st_var}, {p_var})\n"
                f"    return {st_var}({self._op_get}, {p_var} + 1)\n"
                f"end"
            )
        if lay == StateLayoutStrategy.SPLIT_DUAL_RING:
            return (
                f"local function {fn_rd}({st_var}, {p_var})\n"
                f"    if ({p_var} % 2) == 0 then\n"
                f"        return {st_var}[{self._ring_ka}][{self._base_a} + _wb_floor({p_var} / 2) * {self._stride_a}]\n"
                f"    end\n"
                f"    return {st_var}[{self._ring_kb}][{self._base_b} + _wb_floor({p_var} / 2) * {self._stride_b}]\n"
                f"end"
            )
        if lay == StateLayoutStrategy.HASHED_RECORD_SLOTS:
            arms = []
            for p_idx, fld in enumerate(self._record_fields):
                kw = "if" if p_idx == 0 else "elseif"
                arms.append(f"    {kw} {p_var} == {p_idx} then return {st_var}.{fld}")
            arms.append("    end\n    return 0")
            return f"local function {fn_rd}({st_var}, {p_var})\n" + "\n".join(arms) + "\nend"
        if lay == StateLayoutStrategy.FLAT_REGISTER_TUPLE:
            return (
                f"local function {fn_rd}({st_var}, {p_var})\n"
                f"    return {st_var}[{p_var} + 1]\n"
                f"end"
            )
        return (
            f"local function {fn_rd}({st_var}, {p_var})\n"
            f"    return {st_var}[({p_var} % 3) + 1][_wb_floor({p_var} / 3) + 1]\n"
            f"end"
        )

    def _emit_dyn_write(self, fn_wr: str, st_var: str, p_var: str, v_var: str) -> str:
        vu = self.ident.fresh("vu")
        lay = self.plan.state_layout
        if lay == StateLayoutStrategy.PACKED_BUFFER_LE:
            return (
                f"local function {fn_wr}({st_var}, {p_var}, {v_var})\n"
                f"    _wb_bwu32({st_var}, {p_var} * 4, _wb_band({v_var} % 4294967296, 4294967295))\n"
                f"end"
            )
        if lay == StateLayoutStrategy.CLOSURE_VAULT_CELLS:
            return (
                f"local function {fn_wr}({st_var}, {p_var}, {v_var})\n"
                f"    {st_var}({self._op_set}, {p_var} + 1, _wb_band({v_var} % 4294967296, 4294967295))\n"
                f"end"
            )
        if lay == StateLayoutStrategy.SPLIT_DUAL_RING:
            return (
                f"local function {fn_wr}({st_var}, {p_var}, {v_var})\n"
                f"    local {vu} = _wb_band({v_var} % 4294967296, 4294967295)\n"
                f"    if ({p_var} % 2) == 0 then\n"
                f"        {st_var}[{self._ring_ka}][{self._base_a} + _wb_floor({p_var} / 2) * {self._stride_a}] = {vu}\n"
                f"    else\n"
                f"        {st_var}[{self._ring_kb}][{self._base_b} + _wb_floor({p_var} / 2) * {self._stride_b}] = {vu}\n"
                f"    end\n"
                f"end"
            )
        if lay == StateLayoutStrategy.HASHED_RECORD_SLOTS:
            arms = [f"    local {vu} = _wb_band({v_var} % 4294967296, 4294967295)"]
            for p_idx, fld in enumerate(self._record_fields):
                kw = "if" if p_idx == 0 else "elseif"
                arms.append(f"    {kw} {p_var} == {p_idx} then {st_var}.{fld} = {vu}")
            arms.append("    end")
            return f"local function {fn_wr}({st_var}, {p_var}, {v_var})\n" + "\n".join(arms) + "\nend"
        if lay == StateLayoutStrategy.FLAT_REGISTER_TUPLE:
            return (
                f"local function {fn_wr}({st_var}, {p_var}, {v_var})\n"
                f"    {st_var}[{p_var} + 1] = _wb_band({v_var} % 4294967296, 4294967295)\n"
                f"end"
            )
        return (
            f"local function {fn_wr}({st_var}, {p_var}, {v_var})\n"
            f"    {st_var}[({p_var} % 3) + 1][_wb_floor({p_var} / 3) + 1] = _wb_band({v_var} % 4294967296, 4294967295)\n"
            f"end"
        )

    def emit_state_machinery_luau(self, fp_code: str, mix2_code: str) -> str:
        phys_init = [0] * self.total_words
        for log_i in range(self.total_words):
            phys_init[self.perm[log_i]] = self._initial_word_by_logical(log_i)

        b = self.bindings
        lay = self.plan.state_layout
        vst = self.ident.fresh("st")

        if lay == StateLayoutStrategy.PACKED_BUFFER_LE:
            lines = [f"local function {b.fn_make_state}()", f"    local {vst} = _wb_bcreate({self.total_words * 4})"]
            for p_i, val in enumerate(phys_init):
                lines.append(f"    _wb_bwu32({vst}, {p_i * 4}, {self.const.emit_u32(val)})")
            lines.append(f"    return {vst}\nend")
            mk_code = "\n".join(lines)
        elif lay == StateLayoutStrategy.CLOSURE_VAULT_CELLS:
            vcells = self.ident.fresh("cls")
            vop = self.ident.fresh("op")
            vsl = self.ident.fresh("sl")
            vvl = self.ident.fresh("vl")
            init_s = ",".join(self.const.emit_u32(v) for v in phys_init)
            mk_code = (
                f"local function {b.fn_make_state}()\n"
                f"    local {vcells} = {{{init_s}}}\n"
                f"    return function({vop}, {vsl}, {vvl})\n"
                f"        if {vop} == {self._op_get} then\n"
                f"            return {vcells}[{vsl}]\n"
                f"        elseif {vop} == {self._op_set} then\n"
                f"            {vcells}[{vsl}] = {vvl}\n"
                f"        end\n"
                f"        return 0\n"
                f"    end\n"
                f"end"
            )
        elif lay == StateLayoutStrategy.SPLIT_DUAL_RING:
            vra = self.ident.fresh("ra")
            vrb = self.ident.fresh("rb")
            lines = [f"local function {b.fn_make_state}()", f"    local {vra} = {{}}", f"    local {vrb} = {{}}"]
            for p_i, val in enumerate(phys_init):
                if p_i % 2 == 0:
                    k = self._base_a + (p_i // 2) * self._stride_a
                    lines.append(f"    {vra}[{k}] = {self.const.emit_u32(val)}")
                else:
                    k = self._base_b + (p_i // 2) * self._stride_b
                    lines.append(f"    {vrb}[{k}] = {self.const.emit_u32(val)}")
            lines.append(f"    return {{ [{self._ring_ka}] = {vra}, [{self._ring_kb}] = {vrb} }}\nend")
            mk_code = "\n".join(lines)
        elif lay == StateLayoutStrategy.HASHED_RECORD_SLOTS:
            flds = ", ".join(f"{self._record_fields[p_i]} = {self.const.emit_u32(val)}" for p_i, val in enumerate(phys_init))
            mk_code = f"local function {b.fn_make_state}()\n    return {{ {flds} }}\nend"
        elif lay == StateLayoutStrategy.FLAT_REGISTER_TUPLE:
            init_s = ", ".join(self.const.emit_u32(v) for v in phys_init)
            mk_code = f"local function {b.fn_make_state}()\n    return {{ {init_s} }}\nend"
        else:
            rows: list[list[str]] = [[], [], []]
            for c_i in range(self._matrix_cols):
                for r_i in range(3):
                    p_i = c_i * 3 + r_i
                    val = phys_init[p_i] if p_i < self.total_words else 0
                    rows[r_i].append(self.const.emit_u32(val))
            r_s = ", ".join("{" + ",".join(rw) + "}" for rw in rows)
            mk_code = f"local function {b.fn_make_state}()\n    return {{ {r_s} }}\nend"

        fn_rd = self.ident.fresh("rdp")
        fn_wr = self.ident.fresh("wrp")
        tbl_gp = self.ident.fresh("gpm")
        tbl_ex = self.ident.fresh("epm")

        rd_code = self._emit_dyn_read(fn_rd, self.ident.fresh("s"), self.ident.fresh("p"))
        wr_code = self._emit_dyn_write(fn_wr, self.ident.fresh("s"), self.ident.fresh("p"), self.ident.fresh("v"))
        gp_code = self._emit_group_phys_table(tbl_gp)
        extra_phys = [str(self._phys_of_lane(li)) for li in range(4, self.plan.lane_count)]
        ex_code = f"local {tbl_ex} = {{{','.join(extra_phys)}}}" if extra_phys else ""

        p_l0 = self._phys_of_lane(0)
        p_l1 = self._phys_of_lane(1)
        p_l2 = self._phys_of_lane(2)
        p_l3 = self._phys_of_lane(3)
        p_sc = self._phys_of_step()
        p_fl = self._phys_of_fail()

        c_f1, c_f2, r_fl, bias_fl = self.plan.failure_params
        v_pst = self.ident.fresh("st")
        v_pgr = self.ident.fresh("gr")
        v_ptg = self.ident.fresh("tg")
        v_fl = self.ident.fresh("fl")
        v_gslot = self.ident.fresh("gs")

        clone_tuple_stmt = ""
        if lay == StateLayoutStrategy.FLAT_REGISTER_TUPLE:
            v_cp = self.ident.fresh("cp")
            v_ci = self.ident.fresh("ci")
            clone_tuple_stmt = (
                f"    local {v_cp} = {{}}\n"
                f"    for {v_ci} = 1, {self.total_words} do {v_cp}[{v_ci}] = {v_pst}[{v_ci}] end\n"
                f"    {v_pst} = {v_cp}\n"
            )

        if self.plan.failure_mode == FailureResponseMode.NONLINEAR_SPONGE_POISON:
            fail_body = (
                f"    local {v_fl} = _wb_bor(_wb_mul32(_wb_bxor({self._emit_read_phys(v_pst, p_fl)}, {v_ptg} + {bias_fl}), {c_f1}), 1)\n"
                f"    {self._emit_write_phys(v_pst, p_fl, v_fl)}\n"
                f"    {self._emit_write_phys(v_pst, p_l2, f'_wb_bxor({self._emit_read_phys(v_pst, p_l2)}, _wb_rotl32({v_fl}, {r_fl}))')}\n"
                f"    {self._emit_write_phys(v_pst, p_l3, f'_wb_mul32({self._emit_read_phys(v_pst, p_l3)} + {v_fl}, {c_f2})')}\n"
                f"    local {v_gslot} = {tbl_gp}[{v_pgr}]\n"
                f"    {fn_wr}({v_pst}, {v_gslot}, _wb_bxor({fn_rd}({v_pst}, {v_gslot}), {v_fl}))\n"
            )
        elif self.plan.failure_mode == FailureResponseMode.COUPLED_LANE_AVALANCHE:
            fail_body = (
                f"    local {v_fl} = _wb_bor(_wb_band({self._emit_read_phys(v_pst, p_fl)} * 131 + {self._emit_read_phys(v_pst, p_l0)} + {v_ptg} + {bias_fl}, 4294967295), 1)\n"
                f"    {self._emit_write_phys(v_pst, p_fl, v_fl)}\n"
                f"    {self._emit_write_phys(v_pst, p_l0, f'_wb_mul32({self._emit_read_phys(v_pst, p_l0)} + {v_fl}, {c_f1})')}\n"
                f"    {self._emit_write_phys(v_pst, p_l1, f'_wb_bxor({self._emit_read_phys(v_pst, p_l1)}, _wb_rotl32({v_fl}, {r_fl}))')}\n"
                f"    {self._emit_write_phys(v_pst, p_l2, f'_wb_mul32({self._emit_read_phys(v_pst, p_l2)} + {v_pgr} * 7919, {c_f2})')}\n"
            )
        elif self.plan.failure_mode == FailureResponseMode.MATRIX_SHEAR_SCRAMBLE:
            fail_body = (
                f"    local {v_fl} = _wb_bor(_wb_bxor({self._emit_read_phys(v_pst, p_fl)}, _wb_mul32({v_ptg} + {v_pgr} * 257, {c_f1})), 1)\n"
                f"    {self._emit_write_phys(v_pst, p_fl, v_fl)}\n"
                f"    {self._emit_write_phys(v_pst, p_sc, f'{self._emit_read_phys(v_pst, p_sc)} + 4099')}\n"
                f"    {self._emit_write_phys(v_pst, p_l0, f'{self._emit_read_phys(v_pst, p_l0)} + {v_fl} + {bias_fl}')}\n"
            )
        else:
            vi = self.ident.fresh("gi")
            fail_body = (
                f"    local {v_fl} = _wb_bor(_wb_rotl32(_wb_bxor({self._emit_read_phys(v_pst, p_fl)}, {bias_fl} + {v_ptg}), {r_fl}), 1)\n"
                f"    {self._emit_write_phys(v_pst, p_fl, v_fl)}\n"
                f"    {self._emit_write_phys(v_pst, p_sc, f'{self._emit_read_phys(v_pst, p_sc)} + 65537')}\n"
                f"    for {vi} = 1, {self.plan.group_count} do\n"
                f"        {fn_wr}({v_pst}, {tbl_gp}[{vi}], _wb_bxor({fn_rd}({v_pst}, {tbl_gp}[{vi}]), {v_fl} + {vi} * 97))\n"
                f"    end\n"
            )
        perturb_code = f"local function {b.fn_perturb}({v_pst}, {v_pgr}, {v_ptg})\n{clone_tuple_stmt}{fail_body}    return {v_pst}\nend"

        vast = self.ident.fresh("st")
        vagr = self.ident.fresh("gr")
        vaob = self.ident.fresh("ob")
        vatg = self.ident.fresh("tg")
        vsc = self.ident.fresh("sc")
        vgps = self.ident.fresh("gp")
        vgcur = self.ident.fresh("gv")

        abs_clone = ""
        if lay == StateLayoutStrategy.FLAT_REGISTER_TUPLE:
            v_acp = self.ident.fresh("cp")
            v_aci = self.ident.fresh("ci")
            abs_clone = (
                f"    local {v_acp} = {{}}\n"
                f"    for {v_aci} = 1, {self.total_words} do {v_acp}[{v_aci}] = {vast}[{v_aci}] end\n"
                f"    {vast} = {v_acp}\n"
            )

        vl0 = self.ident.fresh("l0")
        vl1 = self.ident.fresh("l1")
        vl2 = self.ident.fresh("l2")
        vl3 = self.ident.fresh("l3")

        dfam = self.plan.digest_engine
        dpar = self.plan.digest_params
        if dfam == DigestEngineFamily.DUPLEX_ARX_SPONGE:
            r1, r2, c1, c2 = dpar
            core_abs = (
                f"    local {vl0} = _wb_bxor({self._emit_read_phys(vast, p_l0)}, _wb_mul32(_wb_bxor({vaob}, {vatg}), {self.const.emit_u32(c1)}))\n"
                f"    local {vl1} = _wb_band(({self._emit_read_phys(vast, p_l1)} + _wb_mul32(_wb_band(({vatg} + {vagr} * 257 + {vsc}) % 4294967296, 4294967295), {self.const.emit_u32(c2)})) % 4294967296, 4294967295)\n"
                f"    local {vl2} = _wb_bxor({self._emit_read_phys(vast, p_l2)}, _wb_rotl32({vl0}, {r1}))\n"
                f"    local {vl3} = _wb_band(({self._emit_read_phys(vast, p_l3)} + _wb_rotl32({vl1}, {r2})) % 4294967296, 4294967295)\n"
                f"    {vl0} = _wb_band(({vl0} + {vl3}) % 4294967296, 4294967295)\n"
                f"    {vl2} = _wb_rotl32(_wb_bxor({vl2}, {vl1}), {r2})\n"
                f"    {self._emit_write_phys(vast, p_l0, vl0)}\n"
                f"    {self._emit_write_phys(vast, p_l1, vl1)}\n"
                f"    {self._emit_write_phys(vast, p_l2, vl2)}\n"
                f"    {self._emit_write_phys(vast, p_l3, vl3)}\n"
                f"    {fn_wr}({vast}, {vgps}, _wb_bxor(_wb_rotl32({vgcur}, {r1}), {vl0}, _wb_mul32(_wb_band(({vaob} + {vsc}) % 4294967296, 4294967295), {self.const.emit_u32(c1)})))\n"
            )
        elif dfam == DigestEngineFamily.CROSS_COUPLED_LCG_TRIPLE:
            p0, p1, p2, m0, m1, m2 = dpar
            va = self.ident.fresh("la")
            vb = self.ident.fresh("lb")
            vc = self.ident.fresh("lc")
            core_abs = (
                f"    local {va} = {self._emit_read_phys(vast, p_l0)} % {p0}\n"
                f"    local {vb} = {self._emit_read_phys(vast, p_l1)} % {p1}\n"
                f"    local {vc} = {self._emit_read_phys(vast, p_l2)} % {p2}\n"
                f"    local {vl0} = ({va} * {m0} + {vb} + ({vaob} % {p0}) + {vagr} * 97 + {vsc}) % {p0}\n"
                f"    local {vl1} = ({vb} * {m1} + {vc} + ({vatg} % {p1}) + ({vaob} % {p1}) + {vsc} * 17) % {p1}\n"
                f"    local {vl2} = ({vc} * {m2} + {vl0} + ({vatg} % {p2}) + {vagr} * 257) % {p2}\n"
                f"    local {vl3} = _wb_bxor({self._emit_read_phys(vast, p_l3)}, _wb_rotl32({vl0} + {vl1}, 9), {vl2})\n"
                f"    {self._emit_write_phys(vast, p_l0, vl0)}\n"
                f"    {self._emit_write_phys(vast, p_l1, vl1)}\n"
                f"    {self._emit_write_phys(vast, p_l2, vl2)}\n"
                f"    {self._emit_write_phys(vast, p_l3, vl3)}\n"
                f"    {fn_wr}({vast}, {vgps}, (({vgcur} % {p0}) * {m0} + {vl0} + {vl1} + ({vatg} % {p1})) % {p0})\n"
            )
        elif dfam == DigestEngineFamily.MERKLE_TREE_CASCADE:
            r1, r2, c1, c2 = dpar
            vlf = self.ident.fresh("lf")
            vng = self.ident.fresh("ng")
            core_abs = (
                f"    local {vlf} = _wb_mul32(_wb_bxor({vaob}, _wb_rotl32({vatg}, {r2})), {self.const.emit_u32(c1)})\n"
                f"    local {vng} = _wb_bxor(_wb_rotl32({vgcur}, {r1}), {vlf}, _wb_band(({vsc} * 65537) % 4294967296, 4294967295))\n"
                f"    {fn_wr}({vast}, {vgps}, {vng})\n"
                f"    local {vl0} = _wb_band(({self._emit_read_phys(vast, p_l0)} + {vng} + {vagr} * 131) % 4294967296, 4294967295)\n"
                f"    local {vl1} = _wb_bxor({self._emit_read_phys(vast, p_l1)}, _wb_mul32({vl0}, {self.const.emit_u32(c2)}))\n"
                f"    local {vl2} = _wb_rotl32(_wb_band(({self._emit_read_phys(vast, p_l2)} + {vaob} + {vatg}) % 4294967296, 4294967295), {r2})\n"
                f"    {self._emit_write_phys(vast, p_l0, vl0)}\n"
                f"    {self._emit_write_phys(vast, p_l1, vl1)}\n"
                f"    {self._emit_write_phys(vast, p_l2, vl2)}\n"
            )
        elif dfam == DigestEngineFamily.MIYAGUCHI_PRENEEL_CHAIN:
            c1, c2, r1, r2 = dpar
            vky = self.ident.fresh("ky")
            ven = self.ident.fresh("en")
            vnl = self.ident.fresh("nl")
            core_abs = (
                f"    local {vl0} = {self._emit_read_phys(vast, p_l0)}\n"
                f"    local {vl1} = {self._emit_read_phys(vast, p_l1)}\n"
                f"    local {vl2} = {self._emit_read_phys(vast, p_l2)}\n"
                f"    local {vky} = _wb_bxor(_wb_mul32({vaob}, {self.const.emit_u32(c1)}), _wb_rotl32(_wb_band(({vatg} + {vagr} * 257 + {vsc}) % 4294967296, 4294967295), {r1}))\n"
                f"    local {ven} = _wb_rotl32(_wb_band((_wb_mul32(_wb_bxor({vl0}, {vky}), {self.const.emit_u32(c2)}) + {vl1}) % 4294967296, 4294967295), {r2})\n"
                f"    local {vnl} = _wb_bxor({ven}, {vl0}, {vaob})\n"
                f"    {self._emit_write_phys(vast, p_l3, vl2)}\n"
                f"    {self._emit_write_phys(vast, p_l2, vl1)}\n"
                f"    {self._emit_write_phys(vast, p_l1, vl0)}\n"
                f"    {self._emit_write_phys(vast, p_l0, vnl)}\n"
                f"    {fn_wr}({vast}, {vgps}, _wb_bxor({vgcur}, _wb_rotl32({vnl}, {r1}), {vky}))\n"
            )
        else:
            m01, m02, m12, r0, r1, r2, ct = dpar
            vx0 = self.ident.fresh("x0")
            vx1 = self.ident.fresh("x1")
            vx2 = self.ident.fresh("x2")
            vtm = self.ident.fresh("tm")
            core_abs = (
                f"    local {vx0} = {self._emit_read_phys(vast, p_l0)}\n"
                f"    local {vx1} = {self._emit_read_phys(vast, p_l1)}\n"
                f"    local {vx2} = {self._emit_read_phys(vast, p_l2)}\n"
                f"    local {vtm} = _wb_mul32(_wb_band(({vatg} + {vsc}) % 4294967296, 4294967295), {self.const.emit_u32(ct)})\n"
                f"    local {vl0} = _wb_bxor(_wb_rotl32(_wb_band(({vx0} + {vx1} * {m01} + {vx2} * {m02} + {vaob}) % 4294967296, 4294967295), {r0}), {vtm})\n"
                f"    local {vl1} = _wb_bxor(_wb_rotl32(_wb_band(({vx1} + {vx2} * {m12} + {vatg}) % 4294967296, 4294967295), {r1}), {vl0})\n"
                f"    local {vl2} = _wb_rotl32(_wb_band(({vx2} + {vaob} + {vsc} * 257 + {vagr} * 19) % 4294967296, 4294967295), {r2})\n"
                f"    {self._emit_write_phys(vast, p_l0, vl0)}\n"
                f"    {self._emit_write_phys(vast, p_l1, vl1)}\n"
                f"    {self._emit_write_phys(vast, p_l2, vl2)}\n"
                f"    {self._emit_write_phys(vast, p_l3, f'{self._emit_read_phys(vast, p_l3)} + {vl0}')}\n"
                f"    {fn_wr}({vast}, {vgps}, _wb_band((_wb_rotl32({vgcur}, {r0}) + {vl1}) % 4294967296, 4294967295))\n"
            )

        extra_abs = ""
        if self.plan.lane_count > 4:
            vex = self.ident.fresh("ex")
            vep = self.ident.fresh("ep")
            n_extra = self.plan.lane_count - 4
            extra_abs = (
                f"    local {vex} = (({vsc} - 1) % {n_extra}) + 1\n"
                f"    local {vep} = {tbl_ex}[{vex}]\n"
                f"    {fn_wr}({vast}, {vep}, _wb_bxor(_wb_rotl32({fn_rd}({vast}, {vep}), 7), {self._emit_read_phys(vast, p_l0)}, {vatg}))\n"
            )

        absorb_code = (
            f"local function {b.fn_absorb}({vast}, {vagr}, {vaob}, {vatg})\n"
            f"{abs_clone}"
            f"    {vaob} = _wb_band({vaob} % 4294967296, 4294967295)\n"
            f"    {vatg} = _wb_band({vatg} % 4294967296, 4294967295)\n"
            f"    local {vsc} = _wb_band(({self._emit_read_phys(vast, p_sc)} + 1) % 4294967296, 4294967295)\n"
            f"    {self._emit_write_phys(vast, p_sc, vsc)}\n"
            f"    local {vgps} = {tbl_gp}[{vagr}]\n"
            f"    local {vgcur} = {fn_rd}({vast}, {vgps})\n"
            f"{core_abs}"
            f"{extra_abs}"
            f"    return {vast}\n"
            f"end"
        )

        vs_e = self.ident.fresh("st")
        vg_e = self.ident.fresh("gr")
        va_e = self.ident.fresh("ac")
        vx_e = self.ident.fresh("ex")
        vt_e = self.ident.fresh("tg")
        vok_e = self.ident.fresh("ok")
        verify_eq_code = (
            f"local function {b.fn_verify_eq}({vs_e}, {vg_e}, {va_e}, {vx_e}, {vt_e})\n"
            f"    local {vok_e} = _wb_raweq({va_e}, {vx_e})\n"
            f"    {vs_e} = {b.fn_absorb}({vs_e}, {vg_e}, (if {vok_e} then 1 else 0) * ({vt_e} + 17), {vt_e})\n"
            f"    if not {vok_e} then\n"
            f"        {vs_e} = {b.fn_perturb}({vs_e}, {vg_e}, {vt_e})\n"
            f"    end\n"
            f"    return {vs_e}\n"
            f"end"
        )

        vs_h = self.ident.fresh("st")
        vg_h = self.ident.fresh("gr")
        va_h = self.ident.fresh("ac")
        vx_h = self.ident.fresh("ex")
        vt_h = self.ident.fresh("tg")
        vh_v = self.ident.fresh("hv")
        verify_hash_code = (
            f"local function {b.fn_verify_hash}({vs_h}, {vg_h}, {va_h}, {vx_h}, {vt_h})\n"
            f"    local {vh_v} = {b.fn_fp}({va_h})\n"
            f"    {vs_h} = {b.fn_absorb}({vs_h}, {vg_h}, {vh_v}, {vt_h})\n"
            f"    if {vh_v} ~= {vx_h} then\n"
            f"        {vs_h} = {b.fn_perturb}({vs_h}, {vg_h}, {vt_h})\n"
            f"    end\n"
            f"    return {vs_h}\n"
            f"end"
        )

        vs_f = self.ident.fresh("st")
        vg_f = self.ident.fresh("gr")
        vo_f = self.ident.fresh("ob")
        vt_f = self.ident.fresh("tg")
        vm_f = self.ident.fresh("mx")
        fold_obs_code = (
            f"local function {b.fn_fold_obs}({vs_f}, {vg_f}, {vo_f}, {vt_f})\n"
            f"    local {vm_f} = {b.fn_mix2}({vo_f})\n"
            f"    return {b.fn_absorb}({vs_f}, {vg_f}, {vm_f}, {vt_f})\n"
            f"end"
        )

        vs_c = self.ident.fresh("st")
        vg_c = self.ident.fresh("gr")
        vsl_c = self.ident.fresh("sl")
        vgp_c = self.ident.fresh("gp")
        vgv_c = self.ident.fresh("gv")
        vsc_c = self.ident.fresh("sc")
        vfd_c = self.ident.fresh("fd")
        ckpt_clone = ""
        if lay == StateLayoutStrategy.FLAT_REGISTER_TUPLE:
            v_ccp = self.ident.fresh("cp")
            v_cci = self.ident.fresh("ci")
            ckpt_clone = (
                f"    local {v_ccp} = {{}}\n"
                f"    for {v_cci} = 1, {self.total_words} do {v_ccp}[{v_cci}] = {vs_c}[{v_cci}] end\n"
                f"    {vs_c} = {v_ccp}\n"
            )
        ckpt_mult = ((dpar[-1] ^ 0x13579BDF) | 1) & 0xFFFFFFFF
        ckpt_xor = ((dpar[-2] ^ 0x2468ACF1) | 1) & 0xFFFFFFFF
        sqz_mult = ((dpar[-1] ^ 0x369CF147) | 1) & 0xFFFFFFFF
        ckpt_code = (
            f"local function {b.fn_ckpt_group}({vs_c}, {vg_c}, {vsl_c})\n"
            f"{ckpt_clone}"
            f"    local {vgp_c} = {tbl_gp}[{vg_c}]\n"
            f"    local {vgv_c} = {fn_rd}({vs_c}, {vgp_c})\n"
            f"    local {vsc_c} = {self._emit_read_phys(vs_c, p_sc)}\n"
            f"    local {vfd_c} = _wb_bxor(_wb_rotl32({vgv_c}, 11), _wb_mul32(_wb_band(({vsl_c} + {vg_c} * 4099 + {vsc_c}) % 4294967296, 4294967295), {self.const.emit_u32(ckpt_mult)}))\n"
            f"    {fn_wr}({vs_c}, {vgp_c}, {vfd_c})\n"
            f"    return {b.fn_absorb}({vs_c}, {vg_c}, {vfd_c}, _wb_bxor({vsl_c}, {self.const.emit_u32(ckpt_xor)}))\n"
            f"end"
        )

        vs_q = self.ident.fresh("st")
        vac_q = self.ident.fresh("ac")
        vi_q = self.ident.fresh("iq")
        extra_sqz = ""
        if self.plan.lane_count > 4:
            extra_sqz = (
                f"    for {vi_q} = 1, {self.plan.lane_count - 4} do\n"
                f"        {vac_q} = _wb_bxor(_wb_rotl32({vac_q}, 5), {fn_rd}({vs_q}, {tbl_ex}[{vi_q}]))\n"
                f"    end\n"
            )

        if dfam == DigestEngineFamily.MERKLE_TREE_CASCADE:
            vcur = self.ident.fresh("cr")
            vlvl = self.ident.fresh("lv")
            vnxt = self.ident.fresh("nx")
            vnlen = self.ident.fresh("nl")
            vk = self.ident.fresh("kk")
            group_sqz = (
                f"    local {vcur} = {{}}\n"
                f"    for {vi_q} = 1, {self.plan.group_count} do\n"
                f"        {vcur}[{vi_q}] = {fn_rd}({vs_q}, {tbl_gp}[{vi_q}])\n"
                f"    end\n"
                f"    local {vlvl} = 1\n"
                f"    while #{vcur} > 1 do\n"
                f"        local {vnxt} = {{}}\n"
                f"        local {vnlen} = 0\n"
                f"        local {vk} = 1\n"
                f"        while {vk} <= #{vcur} do\n"
                f"            {vnlen} += 1\n"
                f"            if {vk} + 1 <= #{vcur} then\n"
                f"                {vnxt}[{vnlen}] = _wb_mul32(_wb_bxor(_wb_rotl32({vcur}[{vk}], 9), {vcur}[{vk} + 1], {vlvl} * 66561), {self.const.emit_u32(sqz_mult)})\n"
                f"            else\n"
                f"                {vnxt}[{vnlen}] = _wb_rotl32({vcur}[{vk}], 5)\n"
                f"            end\n"
                f"            {vk} += 2\n"
                f"        end\n"
                f"        {vcur} = {vnxt}\n"
                f"        {vlvl} += 1\n"
                f"    end\n"
                f"    {vac_q} = _wb_bxor({vac_q}, {vcur}[1])\n"
            )
        else:
            vgv_q = self.ident.fresh("gq")
            group_sqz = (
                f"    for {vi_q} = 1, {self.plan.group_count} do\n"
                f"        local {vgv_q} = {fn_rd}({vs_q}, {tbl_gp}[{vi_q}])\n"
                f"        {vac_q} = _wb_bxor(_wb_rotl32({vac_q}, 9), _wb_mul32(_wb_band(({vgv_q} + {vi_q} * 7919) % 4294967296, 4294967295), {self.const.emit_u32(sqz_mult)}))\n"
                f"    end\n"
            )

        squeeze_code = (
            f"local function {b.fn_squeeze}({vs_q})\n"
            f"    local {vac_q} = _wb_bxor({self._emit_read_phys(vs_q, p_l0)}, _wb_rotl32({self._emit_read_phys(vs_q, p_l1)}, 7), _wb_rotl32({self._emit_read_phys(vs_q, p_l2)}, 13), _wb_rotl32({self._emit_read_phys(vs_q, p_l3)}, 21))\n"
            f"{extra_sqz}"
            f"{group_sqz}"
            f"    {vac_q} = _wb_bxor({vac_q}, _wb_mul32(_wb_band(({self._emit_read_phys(vs_q, p_sc)} * 257 + 1) % 4294967296, 4294967295), 374761393), {self._emit_read_phys(vs_q, p_fl)})\n"
            f"    return _wb_bor({vac_q}, 1)\n"
            f"end"
        )

        sections = [
            fp_code,
            mix2_code,
            mk_code,
            rd_code,
            wr_code,
            gp_code,
        ]
        if ex_code:
            sections.append(ex_code)
        sections.extend([
            perturb_code,
            absorb_code,
            verify_eq_code,
            verify_hash_code,
            fold_obs_code,
            ckpt_code,
            squeeze_code,
        ])
        return "\n".join(sections)

    def sim_verify_eq(self, group_idx: int, clean_matches: bool, tag: int) -> None:
        self.sim.verify_eq_count += 1
        obs = (1 if clean_matches else 0) * (tag + 17)
        self.sim.absorb_observation(group_idx, obs, tag)

    def sim_verify_hash(self, group_idx: int, clean_value: object, tag: int) -> int:
        self.sim.verify_hash_count += 1
        expected_h = eval_fingerprint_py(self.plan.fingerprint_algo, self.plan.algo_params, clean_value)
        self.sim.absorb_observation(group_idx, expected_h, tag)
        return expected_h

    def sim_fold_obs(self, group_idx: int, clean_obs_val: object, tag: int) -> None:
        self.sim.fold_obs_count += 1
        mixed = eval_fingerprint_py(self.plan.secondary_mixer_algo, self.plan.secondary_algo_params, clean_obs_val)
        self.sim.absorb_observation(group_idx, mixed, tag)

    def sim_checkpoint_group(self, group_idx: int, salt: int) -> None:
        self.sim.checkpoint_group(group_idx, salt)
