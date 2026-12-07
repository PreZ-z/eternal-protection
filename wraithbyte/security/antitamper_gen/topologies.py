from __future__ import annotations

from typing import TYPE_CHECKING

from wraithbyte.security.antitamper_gen.models import (
    AntiTamperArchitecturePlan,
    CallGraphTopology,
    ControlFlowStyle,
    InterGroupCoupling,
    ProbeSpec,
)
from wraithbyte.security.antitamper_gen.naming_constants import (
    PolymorphicConstantSynthesizer,
    PolymorphicIdentifierSynthesizer,
)
from wraithbyte.security.antitamper_gen.probes import PolymorphicProbeSynthesizer
from wraithbyte.security.antitamper_gen.state_emitter import PolymorphicStateEngineEmitter
from wraithbyte.security.crypto import rotl32

if TYPE_CHECKING:
    from wraithbyte.diversification import WraithDRBG


class PolymorphicTopologyAssembler:
    def __init__(
        self,
        plan: AntiTamperArchitecturePlan,
        drbg: "WraithDRBG",
        ident: PolymorphicIdentifierSynthesizer,
        const: PolymorphicConstantSynthesizer,
        engine: PolymorphicStateEngineEmitter,
        probe_synth: PolymorphicProbeSynthesizer,
    ) -> None:
        self.plan = plan
        self.drbg = drbg
        self.ident = ident
        self.const = const
        self.engine = engine
        self.probe_synth = probe_synth

    def emit_verification_topology(self, fn_entry: str) -> str:
        groups: list[list[ProbeSpec]] = [[] for _ in range(self.plan.group_count)]
        for p in self.plan.probes:
            groups[p.group_index - 1].append(p)
        for g_list in groups:
            g_list.sort(key=lambda x: x.order_in_group)

        topo = self.plan.call_topology
        if topo == CallGraphTopology.STATE_MACHINE_MONOLITH_WITH_HELPERS:
            return self._emit_monolith_state_machine(fn_entry, groups)

        if topo == CallGraphTopology.MUTUAL_CONTINUATION_CHAIN:
            return self._emit_cps_full(fn_entry, groups)

        if topo == CallGraphTopology.TREE_REDUCE_HIERARCHY:
            return self._emit_tree_full(fn_entry, groups)

        leaf_defs: list[str] = []
        group_fn_names: list[str] = []
        group_defs: list[str] = []

        for g_idx0, g_probes in enumerate(groups):
            g_num = g_idx0 + 1
            ckpt_salt = self.drbg.rand_range(0x1001, 0x7FFFFF)
            g_fn = self.ident.fresh(f"grp{g_num}")
            group_fn_names.append(g_fn)
            g_code, g_leaves = self._emit_group_unit_standard(g_fn, g_num, g_probes, ckpt_salt)
            leaf_defs.extend(g_leaves)
            group_defs.append(g_code)

        if topo == CallGraphTopology.DAG_LAYERED_ORCHESTRATOR:
            orch_code = self._emit_dag_orchestrator(fn_entry, group_fn_names)
            return "\n".join([*leaf_defs, *group_defs, orch_code])

        ring_code = self._emit_dispatch_ring(fn_entry, group_fn_names)
        return "\n".join([*leaf_defs, *group_defs, ring_code])

    def _emit_group_body_by_cf_style(
        self,
        vst: str,
        g_num: int,
        g_probes: list[ProbeSpec],
        ckpt_salt: int,
    ) -> tuple[str, list[str]]:
        b = self.engine.bindings
        cf = self.plan.cf_style
        leaves: list[str] = []

        if cf == ControlFlowStyle.TABLE_DRIVEN_STEP_EXECUTOR:
            p_fns: list[str] = []
            for p in g_probes:
                pfn = self.ident.fresh("prb")
                leaves.append(self.probe_synth.emit_probe_function(pfn, p))
                p_fns.append(pfn)
            vtbl = self.ident.fresh("stbl")
            vi = self.ident.fresh("si")
            self.engine.sim_checkpoint_group(g_num, ckpt_salt)
            body = (
                f"    local {vtbl} = {{{', '.join(p_fns)}}}\n"
                f"    for {vi} = 1, #{vtbl} do\n"
                f"        {vst} = {vtbl}[{vi}]({vst})\n"
                f"    end\n"
                f"    {vst} = {b.fn_ckpt_group}({vst}, {g_num}, {ckpt_salt})"
            )
            return body, leaves

        if cf == ControlFlowStyle.REPEAT_UNTIL_STATE_DISPATCH:
            p_fns = []
            for p in g_probes:
                pfn = self.ident.fresh("prb")
                leaves.append(self.probe_synth.emit_probe_function(pfn, p))
                p_fns.append(pfn)
            states = []
            used_s: set[int] = set()
            for _ in range(len(p_fns) + 1):
                sv = self.drbg.rand_range(101, 99991)
                while sv in used_s:
                    sv += 17
                used_s.add(sv)
                states.append(sv)
            vk = self.ident.fresh("sk")
            arms: list[str] = []
            for idx, pfn in enumerate(p_fns):
                kw = "if" if idx == 0 else "elseif"
                delta = states[idx] ^ states[idx + 1]
                arms.append(
                    f"        {kw} {vk} == {states[idx]} then\n"
                    f"            {vst} = {pfn}({vst})\n"
                    f"            {vk} = _wb_bxor({vk}, {delta})\n"
                    f"            continue"
                )
            self.engine.sim_checkpoint_group(g_num, ckpt_salt)
            body = (
                f"    local {vk} = {states[0]}\n"
                f"    repeat\n"
                + "\n".join(arms)
                + f"\n        end\n"
                f"    until {vk} == {states[-1]}\n"
                f"    {vst} = {b.fn_ckpt_group}({vst}, {g_num}, {ckpt_salt})"
            )
            return body, leaves

        if cf == ControlFlowStyle.NESTED_BRANCH_CASCADE:
            p_fns = []
            for p in g_probes:
                pfn = self.ident.fresh("prb")
                leaves.append(self.probe_synth.emit_probe_function(pfn, p))
                p_fns.append(pfn)
            indent = "    "
            open_lines: list[str] = []
            close_lines: list[str] = []
            for idx, pfn in enumerate(p_fns):
                open_lines.append(f"{indent}{vst} = {pfn}({vst})")
                if idx + 1 < len(p_fns):
                    open_lines.append(f"{indent}if {vst} ~= nil then")
                    close_lines.append(f"{indent}end")
                    indent += "    "
            self.engine.sim_checkpoint_group(g_num, ckpt_salt)
            open_lines.append(f"{indent}{vst} = {b.fn_ckpt_group}({vst}, {g_num}, {ckpt_salt})")
            close_lines.reverse()
            return "\n".join([*open_lines, *close_lines]), leaves

        blocks: list[str] = []
        for idx, p in enumerate(g_probes):
            if idx % 2 == 0:
                pfn = self.ident.fresh("prb")
                leaves.append(self.probe_synth.emit_probe_function(pfn, p))
                blocks.append(f"    do\n        {vst} = {pfn}({vst})\n    end")
            else:
                inlined = self.probe_synth.emit_probe_body(vst, p)
                blocks.append(f"    do\n{inlined}\n    end")
        self.engine.sim_checkpoint_group(g_num, ckpt_salt)
        blocks.append(f"    {vst} = {b.fn_ckpt_group}({vst}, {g_num}, {ckpt_salt})")
        return "\n".join(blocks), leaves

    def _emit_group_unit_standard(
        self,
        fn_name: str,
        g_num: int,
        g_probes: list[ProbeSpec],
        ckpt_salt: int,
    ) -> tuple[str, list[str]]:
        vst = self.ident.fresh("st")
        body, leaves = self._emit_group_body_by_cf_style(vst, g_num, g_probes, ckpt_salt)
        code = f"local function {fn_name}({vst})\n{body}\n    return {vst}\nend"
        return code, leaves

    def _emit_cps_full(self, fn_entry: str, groups: list[list[ProbeSpec]]) -> str:
        b = self.engine.bindings
        leaf_defs: list[str] = []
        group_fn_names: list[str] = []
        group_defs: list[str] = []

        init_tok = self.drbg.rand_range(0x1357, 0x7FFFFF)
        cur_tok = init_tok

        for g_idx0, g_probes in enumerate(groups):
            g_num = g_idx0 + 1
            ckpt_salt = self.drbg.rand_range(0x1001, 0x7FFFFF)
            c_step = self.drbg.rand_range(101, 4093) | 1
            c_tag = self.drbg.rand_range(1001, 9999)
            g_fn = self.ident.fresh(f"grp{g_num}")
            group_fn_names.append(g_fn)

            vst = self.ident.fresh("st")
            vt = self.ident.fresh("tk")
            vk = self.ident.fresh("kn")
            vtn = self.ident.fresh("tn")
            body, g_leaves = self._emit_group_body_by_cf_style(vst, g_num, g_probes, ckpt_salt)
            leaf_defs.extend(g_leaves)

            cur_tok = (rotl32(cur_tok, 7) ^ (g_num * c_step)) & 0xFFFFFFFF
            self.engine.sim_fold_obs(g_num, cur_tok, c_tag)

            group_defs.append(
                f"local function {g_fn}({vst}, {vt}, {vk})\n"
                f"{body}\n"
                f"    local {vtn} = _wb_bxor(_wb_rotl32({vt}, 7), {g_num * c_step})\n"
                f"    {vst} = {b.fn_fold_obs}({vst}, {g_num}, {vtn}, {c_tag})\n"
                f"    return {vk}({vst}, {vtn})\n"
                f"end"
            )

        vst_f = self.ident.fresh("sf")
        vtk_f = self.ident.fresh("tf")
        end_tag = self.drbg.rand_range(5001, 9999)
        self.engine.sim_fold_obs(len(group_fn_names), cur_tok, end_tag)
        tail = self._emit_coupling_tail(vst_f)
        tail_s = ("\n" + "\n".join("    " + ln for ln in tail)) if tail else ""

        cont_expr = (
            f"function({vst_f}, {vtk_f})\n"
            f"        {vst_f} = {b.fn_fold_obs}({vst_f}, {len(group_fn_names)}, {vtk_f}, {end_tag})"
            f"{tail_s}\n"
            f"        return {b.fn_squeeze}({vst_f})\n"
            f"    end"
        )
        for idx in range(len(group_fn_names) - 1, 0, -1):
            vs_i = self.ident.fresh("sc")
            vt_i = self.ident.fresh("tc")
            cont_expr = f"function({vs_i}, {vt_i}) return {group_fn_names[idx]}({vs_i}, {vt_i}, {cont_expr}) end"

        vst0 = self.ident.fresh("s0")
        vk_root = self.ident.fresh("kr")
        orch = (
            f"local function {fn_entry}()\n"
            f"    local {vst0} = {b.fn_make_state}()\n"
            f"    local {vk_root} = {cont_expr}\n"
            f"    return {group_fn_names[0]}({vst0}, {init_tok}, {vk_root})\n"
            f"end"
        )
        return "\n".join([*leaf_defs, *group_defs, orch])

    def _emit_tree_full(self, fn_entry: str, groups: list[list[ProbeSpec]]) -> str:
        b = self.engine.bindings
        mid = max(1, len(groups) // 2)
        leaf_defs: list[str] = []
        group_defs: list[str] = []
        left_fns: list[str] = []
        right_fns: list[str] = []

        for g_idx0 in range(0, mid):
            g_num = g_idx0 + 1
            ckpt_salt = self.drbg.rand_range(0x1001, 0x7FFFFF)
            g_fn = self.ident.fresh(f"gl{g_num}")
            left_fns.append(g_fn)
            g_code, g_leaves = self._emit_group_unit_standard(g_fn, g_num, groups[g_idx0], ckpt_salt)
            leaf_defs.extend(g_leaves)
            group_defs.append(g_code)

        tag_l = self.drbg.rand_range(2101, 5999)
        val_l = mid * 65537 + 19
        self.engine.sim_fold_obs(mid, val_l, tag_l)

        for g_idx0 in range(mid, len(groups)):
            g_num = g_idx0 + 1
            ckpt_salt = self.drbg.rand_range(0x1001, 0x7FFFFF)
            g_fn = self.ident.fresh(f"gr{g_num}")
            right_fns.append(g_fn)
            g_code, g_leaves = self._emit_group_unit_standard(g_fn, g_num, groups[g_idx0], ckpt_salt)
            leaf_defs.extend(g_leaves)
            group_defs.append(g_code)

        tag_r = self.drbg.rand_range(6001, 9901)
        val_r = len(groups) * 32771 + 43
        self.engine.sim_fold_obs(len(groups), val_r, tag_r)

        fn_left = self.ident.fresh("brl")
        fn_right = self.ident.fresh("brr")
        vsl = self.ident.fresh("sl")
        vsr = self.ident.fresh("sr")
        vst = self.ident.fresh("st")

        l_body = "\n".join(f"    {vsl} = {gf}({vsl})" for gf in left_fns)
        r_body = "\n".join(f"    {vsr} = {gf}({vsr})" for gf in right_fns)
        tail = self._emit_coupling_tail(vst)

        tree_orch = (
            f"local function {fn_left}({vsl})\n"
            f"{l_body}\n"
            f"    {vsl} = {b.fn_fold_obs}({vsl}, {mid}, {val_l}, {tag_l})\n"
            f"    return {vsl}\n"
            f"end\n"
            f"local function {fn_right}({vsr})\n"
            f"{r_body}\n"
            f"    {vsr} = {b.fn_fold_obs}({vsr}, {len(groups)}, {val_r}, {tag_r})\n"
            f"    return {vsr}\n"
            f"end\n"
            f"local function {fn_entry}()\n"
            f"    local {vst} = {b.fn_make_state}()\n"
            f"    {vst} = {fn_left}({vst})\n"
            f"    {vst} = {fn_right}({vst})\n"
            + ("\n".join(tail) + "\n" if tail else "")
            + f"    return {b.fn_squeeze}({vst})\n"
            f"end"
        )
        return "\n".join([*leaf_defs, *group_defs, tree_orch])

    def _emit_coupling_tail(self, vst: str) -> list[str]:
        b = self.engine.bindings
        coup = self.plan.group_coupling
        gc = self.plan.group_count
        lines: list[str] = []

        if coup == InterGroupCoupling.FORWARD_CASCADE:
            tok = self.drbg.rand_range(0x1234, 0x7FFFFF)
            vtok = self.ident.fresh("ctk")
            lines.append(f"    local {vtok} = {tok}")
            for g in range(1, gc + 1):
                salt = self.drbg.rand_range(257, 65521)
                tag = self.drbg.rand_range(2001, 8999)
                tok = (rotl32(tok, 5) ^ (g * salt)) & 0xFFFFFFFF
                self.engine.sim_fold_obs(g, tok, tag)
                lines.append(f"    {vtok} = _wb_bxor(_wb_rotl32({vtok}, 5), {g * salt})")
                lines.append(f"    {vst} = {b.fn_fold_obs}({vst}, {g}, {vtok}, {tag})")
            return lines

        if coup == InterGroupCoupling.TREE_PAIR_FOLD:
            pair_idx = 1
            while pair_idx <= gc:
                g2 = pair_idx + 1 if pair_idx + 1 <= gc else pair_idx
                comb = (pair_idx * 4099 + g2 * 131) & 0xFFFFFFFF
                tag = self.drbg.rand_range(3001, 9500)
                self.engine.sim_fold_obs(g2, comb, tag)
                lines.append(f"    {vst} = {b.fn_fold_obs}({vst}, {g2}, {comb}, {tag})")
                pair_idx += 2
            return lines

        if coup == InterGroupCoupling.RING_ACCUMULATOR:
            tag_base = self.drbg.rand_range(1500, 7500)
            return self._emit_ring_loop_exact(vst, gc, tag_base)

        conv = sum((g * 7919) for g in range(1, gc + 1))
        tag = self.drbg.rand_range(4001, 9800)
        self.engine.sim_fold_obs(gc, conv, tag)
        lines.append(f"    {vst} = {b.fn_fold_obs}({vst}, {gc}, {conv}, {tag})")
        return lines

    def _emit_ring_loop_exact(self, vst: str, gc: int, tag_base: int) -> list[str]:
        b = self.engine.bindings
        seed_r = self.drbg.rand_range(1009, 65521)
        vr = self.ident.fresh("rng")
        vi = self.ident.fresh("ri")
        cur = seed_r
        for g in range(1, gc + 1):
            cur = (cur * 131 + g * 97) % 1048573
            self.engine.sim_fold_obs(g, cur, tag_base + g)
        return [
            f"    local {vr} = {seed_r}",
            f"    for {vi} = 1, {gc} do",
            f"        {vr} = ({vr} * 131 + {vi} * 97) % 1048573",
            f"        {vst} = {b.fn_fold_obs}({vst}, {vi}, {vr}, {tag_base} + {vi})",
            f"    end",
        ]

    def _emit_dag_orchestrator(self, fn_entry: str, group_fns: list[str]) -> str:
        b = self.engine.bindings
        vst = self.ident.fresh("st")
        calls = [f"    local {vst} = {b.fn_make_state}()"]
        for gfn in group_fns:
            calls.append(f"    {vst} = {gfn}({vst})")
        calls.extend(self._emit_coupling_tail(vst))
        calls.append(f"    return {b.fn_squeeze}({vst})")
        return f"local function {fn_entry}()\n" + "\n".join(calls) + "\nend"

    def _emit_dispatch_ring(self, fn_entry: str, group_fns: list[str]) -> str:
        b = self.engine.bindings
        n = len(group_fns)
        base = self.drbg.rand_range(7, 31)
        stride = self.drbg.rand_range(3, 13)
        vring = self.ident.fresh("rtb")
        vst = self.ident.fresh("st")
        vidx = self.ident.fresh("ix")
        vslot = self.ident.fresh("sl")

        entries = [f"[{base + i * stride}] = {gfn}" for i, gfn in enumerate(group_fns)]
        tail = self._emit_coupling_tail(vst)
        return (
            f"local {vring} = _wb_freeze_tbl({{ {', '.join(entries)} }})\n"
            f"local function {fn_entry}()\n"
            f"    local {vst} = {b.fn_make_state}()\n"
            f"    local {vidx} = 0\n"
            f"    while {vidx} < {n} do\n"
            f"        local {vslot} = {base} + {vidx} * {stride}\n"
            f"        {vst} = {vring}[{vslot}]({vst})\n"
            f"        {vidx} += 1\n"
            f"    end\n"
            + ("\n".join(tail) + "\n" if tail else "")
            + f"    return {b.fn_squeeze}({vst})\n"
            f"end"
        )

    def _emit_monolith_state_machine(
        self,
        fn_entry: str,
        groups: list[list[ProbeSpec]],
    ) -> str:
        b = self.engine.bindings
        vst = self.ident.fresh("st")
        vk = self.ident.fresh("mk")
        leaves: list[str] = []
        stage_bodies: list[str] = []

        for g_idx0, g_probes in enumerate(groups):
            g_num = g_idx0 + 1
            ckpt_salt = self.drbg.rand_range(0x1001, 0x7FFFFF)
            sub_lines: list[str] = []
            for p in g_probes:
                pfn = self.ident.fresh("mpb")
                leaves.append(self.probe_synth.emit_probe_function(pfn, p))
                sub_lines.append(f"            {vst} = {pfn}({vst})")
            self.engine.sim_checkpoint_group(g_num, ckpt_salt)
            sub_lines.append(f"            {vst} = {b.fn_ckpt_group}({vst}, {g_num}, {ckpt_salt})")
            stage_bodies.append("\n".join(sub_lines))

        states: list[int] = []
        used_s: set[int] = set()
        for _ in range(len(stage_bodies) + 1):
            sv = self.drbg.rand_range(1001, 999991)
            while sv in used_s:
                sv += 31
            used_s.add(sv)
            states.append(sv)

        arms: list[str] = []
        for idx, sbody in enumerate(stage_bodies):
            kw = "if" if idx == 0 else "elseif"
            delta = states[idx] ^ states[idx + 1]
            arms.append(
                f"        {kw} {vk} == {states[idx]} then\n"
                f"{sbody}\n"
                f"            {vk} = _wb_bxor({vk}, {delta})\n"
                f"            continue"
            )

        tail = self._emit_coupling_tail(vst)
        orch = (
            f"local function {fn_entry}()\n"
            f"    local {vst} = {b.fn_make_state}()\n"
            f"    local {vk} = {states[0]}\n"
            f"    repeat\n"
            + "\n".join(arms)
            + "\n        end\n"
            f"    until {vk} == {states[-1]}\n"
            + ("\n".join(tail) + "\n" if tail else "")
            + f"    return {b.fn_squeeze}({vst})\n"
            f"end"
        )
        return "\n".join([*leaves, orch])
