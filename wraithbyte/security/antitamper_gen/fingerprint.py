from __future__ import annotations

import hashlib
import json
import math
import os
import threading
from collections import Counter
from pathlib import Path

from wraithbyte.compiler.ast import (
    ASTNode,
    AssignStmt,
    BinaryExpr,
    Block,
    CallExpr,
    CallStmt,
    CompoundAssignStmt,
    DoStmt,
    Expr,
    FieldExpr,
    FunctionDeclStmt,
    FunctionExpr,
    GenericForStmt,
    Identifier,
    IfElseExpr,
    IfStmt,
    IndexExpr,
    InterpolatedStringExpr,
    LocalAssignStmt,
    LocalFunctionStmt,
    MethodCallExpr,
    NumericForStmt,
    Program,
    RepeatStmt,
    ReturnStmt,
    Stmt,
    TableConstructorExpr,
    TypeAssertionExpr,
    UnaryExpr,
    WhileStmt,
)
from wraithbyte.compiler.parser import LuauParser
from wraithbyte.compiler.semantic import LuauSemanticAnalyzer, SemanticAnalysisResult
from wraithbyte.security.antitamper_gen.models import (
    ASTControlFlowMetrics,
    ASTDataFlowMetrics,
    AntiTamperArchitectureFingerprint,
    AntiTamperArchitecturePlan,
    DiversityValidationResult,
    FunctionDependencyMetrics,
    OPTIONAL_PROBE_DOMAINS,
    SimilarityBreakdown,
    StateLayoutStrategy,
)


STATE_PASSING_BY_LAYOUT: dict[StateLayoutStrategy, str] = {
    StateLayoutStrategy.PACKED_BUFFER_LE: "buffer_offset",
    StateLayoutStrategy.CLOSURE_VAULT_CELLS: "closure_message",
    StateLayoutStrategy.SPLIT_DUAL_RING: "dual_ring_table",
    StateLayoutStrategy.HASHED_RECORD_SLOTS: "hashed_record",
    StateLayoutStrategy.FLAT_REGISTER_TUPLE: "tuple_ssa",
    StateLayoutStrategy.HYBRID_MATRIX_CELLS: "matrix_2d",
}


class _ASTStructuralInspector:
    def __init__(self) -> None:
        self.stmt_counter: Counter[str] = Counter()
        self.while_count = 0
        self.repeat_count = 0
        self.numeric_for_count = 0
        self.generic_for_count = 0
        self.if_count = 0
        self.do_count = 0
        self.decision_points = 0
        self.max_nesting = 0
        self.named_fn_count = 0
        self.anon_fn_count = 0
        self.index_count = 0
        self.call_count = 0
        self.multi_return_flows = 0
        self.fn_defs: set[str] = set()
        self.call_edges: set[tuple[str, str]] = set()
        self._fn_stack: list[str] = ["<root>"]
        self.max_assign_chain = 0

    def inspect_program(self, prog: Program) -> None:
        self._collect_named_fns(prog.body)
        self._visit_block(prog.body, depth=0)

    def _collect_named_fns(self, blk: Block) -> None:
        for st in blk.statements:
            if isinstance(st, LocalFunctionStmt):
                self.fn_defs.add(st.name)
                self._collect_named_fns(st.body)
            elif isinstance(st, LocalAssignStmt):
                for idx, val in enumerate(st.values):
                    if isinstance(val, FunctionExpr) and idx < len(st.names):
                        self.fn_defs.add(st.names[idx])
                        self._collect_named_fns(val.body)
            elif isinstance(st, DoStmt):
                self._collect_named_fns(st.body)
            elif isinstance(st, IfStmt):
                self._collect_named_fns(st.then_block)
                for br in st.elseif_branches:
                    self._collect_named_fns(br.body)
                if st.else_block is not None:
                    self._collect_named_fns(st.else_block)
            elif isinstance(st, (WhileStmt, RepeatStmt, NumericForStmt, GenericForStmt)):
                self._collect_named_fns(st.body)

    def _visit_block(self, blk: Block, depth: int) -> None:
        if depth > self.max_nesting:
            self.max_nesting = depth
        seq_assigns = 0
        for st in blk.statements:
            self.stmt_counter[type(st).__name__] += 1
            if isinstance(st, (AssignStmt, LocalAssignStmt, CompoundAssignStmt)):
                seq_assigns += 1
                if seq_assigns > self.max_assign_chain:
                    self.max_assign_chain = seq_assigns
            else:
                seq_assigns = 0
            self._visit_stmt(st, depth)

    def _visit_stmt(self, st: Stmt, depth: int) -> None:
        if isinstance(st, LocalFunctionStmt):
            self.named_fn_count += 1
            self._fn_stack.append(st.name)
            self._visit_block(st.body, depth + 1)
            self._fn_stack.pop()
        elif isinstance(st, FunctionDeclStmt):
            self.named_fn_count += 1
            self._fn_stack.append(st.base_name)
            self._visit_block(st.body, depth + 1)
            self._fn_stack.pop()
        elif isinstance(st, LocalAssignStmt):
            if len(st.names) > 1 and len(st.values) == 1:
                self.multi_return_flows += 1
            for idx, val in enumerate(st.values):
                if isinstance(val, FunctionExpr) and idx < len(st.names):
                    self.anon_fn_count += 1
                    self._fn_stack.append(st.names[idx])
                    self._visit_block(val.body, depth + 1)
                    self._fn_stack.pop()
                else:
                    self._visit_expr(val, depth)
        elif isinstance(st, AssignStmt):
            if len(st.targets) > 1 and len(st.values) == 1:
                self.multi_return_flows += 1
            for t in st.targets:
                self._visit_expr(t, depth)
            for v in st.values:
                self._visit_expr(v, depth)
        elif isinstance(st, CompoundAssignStmt):
            self._visit_expr(st.target, depth)
            self._visit_expr(st.value, depth)
        elif isinstance(st, CallStmt):
            self._visit_expr(st.call, depth)
        elif isinstance(st, DoStmt):
            self.do_count += 1
            self._visit_block(st.body, depth + 1)
        elif isinstance(st, IfStmt):
            self.if_count += 1
            self.decision_points += 1 + len(st.elseif_branches)
            self._visit_expr(st.condition, depth)
            self._visit_block(st.then_block, depth + 1)
            for br in st.elseif_branches:
                self._visit_expr(br.condition, depth)
                self._visit_block(br.body, depth + 1)
            if st.else_block is not None:
                self._visit_block(st.else_block, depth + 1)
        elif isinstance(st, WhileStmt):
            self.while_count += 1
            self.decision_points += 1
            self._visit_expr(st.condition, depth)
            self._visit_block(st.body, depth + 1)
        elif isinstance(st, RepeatStmt):
            self.repeat_count += 1
            self.decision_points += 1
            self._visit_block(st.body, depth + 1)
            self._visit_expr(st.condition, depth)
        elif isinstance(st, NumericForStmt):
            self.numeric_for_count += 1
            self.decision_points += 1
            self._visit_expr(st.start_expr, depth)
            self._visit_expr(st.limit_expr, depth)
            if st.step_expr is not None:
                self._visit_expr(st.step_expr, depth)
            self._visit_block(st.body, depth + 1)
        elif isinstance(st, GenericForStmt):
            self.generic_for_count += 1
            self.decision_points += 1
            for ie in st.iter_exprs:
                self._visit_expr(ie, depth)
            self._visit_block(st.body, depth + 1)
        elif isinstance(st, ReturnStmt):
            if len(st.values) > 1:
                self.multi_return_flows += 1
            for rv in st.values:
                self._visit_expr(rv, depth)

    def _visit_expr(self, ex: Expr, depth: int) -> None:
        if isinstance(ex, UnaryExpr):
            self._visit_expr(ex.operand, depth)
        elif isinstance(ex, BinaryExpr):
            if ex.op in ("and", "or"):
                self.decision_points += 1
            self._visit_expr(ex.left, depth)
            self._visit_expr(ex.right, depth)
        elif isinstance(ex, IfElseExpr):
            self.decision_points += 1 + len(ex.elseif_branches)
            self._visit_expr(ex.condition, depth)
            self._visit_expr(ex.then_expr, depth)
            for br in ex.elseif_branches:
                self._visit_expr(br.condition, depth)
                self._visit_expr(br.value, depth)
            self._visit_expr(ex.else_expr, depth)
        elif isinstance(ex, (IndexExpr, FieldExpr)):
            self.index_count += 1
            self._visit_expr(ex.table, depth)
            if isinstance(ex, IndexExpr):
                self._visit_expr(ex.key, depth)
        elif isinstance(ex, CallExpr):
            self.call_count += 1
            caller = self._fn_stack[-1]
            if isinstance(ex.callee, Identifier) and ex.callee.name in self.fn_defs:
                if ex.callee.name != caller:
                    self.call_edges.add((caller, ex.callee.name))
            self._visit_expr(ex.callee, depth)
            for ag in ex.args:
                if isinstance(ag, Identifier) and ag.name in self.fn_defs and ag.name != caller:
                    self.call_edges.add((caller, ag.name))
                self._visit_expr(ag, depth)
        elif isinstance(ex, MethodCallExpr):
            self.call_count += 1
            self._visit_expr(ex.receiver, depth)
            for ag in ex.args:
                self._visit_expr(ag, depth)
        elif isinstance(ex, TableConstructorExpr):
            caller = self._fn_stack[-1]
            for fld in ex.fields:
                if fld.key is not None:
                    self._visit_expr(fld.key, depth)
                if isinstance(fld.value, Identifier) and fld.value.name in self.fn_defs and fld.value.name != caller:
                    self.call_edges.add((caller, fld.value.name))
                self._visit_expr(fld.value, depth)
        elif isinstance(ex, FunctionExpr):
            self.anon_fn_count += 1
            anon_id = f"<anon_{self.anon_fn_count}>"
            self._fn_stack.append(anon_id)
            self._visit_block(ex.body, depth + 1)
            self._fn_stack.pop()
        elif isinstance(ex, InterpolatedStringExpr):
            for sub in ex.expressions:
                self._visit_expr(sub, depth)
        elif isinstance(ex, TypeAssertionExpr):
            self._visit_expr(ex.expr, depth)


def _compute_dag_depth(nodes: set[str], edges: set[tuple[str, str]]) -> int:
    adj: dict[str, list[str]] = {n: [] for n in nodes}
    for u, v in edges:
        adj.setdefault(u, []).append(v)
        adj.setdefault(v, [])
    memo: dict[str, int] = {}
    visiting: set[str] = set()

    def dfs(u: str) -> int:
        if u in memo:
            return memo[u]
        if u in visiting:
            return 0
        visiting.add(u)
        best = 0
        for nxt in adj.get(u, ()):
            d = 1 + dfs(nxt)
            if d > best:
                best = d
        visiting.remove(u)
        memo[u] = best
        return best

    return max((dfs(n) for n in adj), default=0)


class ArchitectureFingerprintExtractor:
    @classmethod
    def analyze_and_extract(
        cls,
        luau_code: str,
        plan: AntiTamperArchitecturePlan,
        check_fusion_counts: tuple[int, int, int, int],
        guard_var_name: str,
        delta_var_name: str,
    ) -> tuple[AntiTamperArchitectureFingerprint, bool, bool, bool, tuple[str, ...]]:
        reasons: list[str] = []
        ret_stmt = f"return {guard_var_name}, {delta_var_name}" if delta_var_name else f"return {guard_var_name}"
        wrapped_luau = (
            "local _wb_floor, _wb_byte, _wb_char, _wb_unpack_f, _wb_concat, "
            "_wb_pack, _wb_unpack, _wb_type, _wb_getmt, _wb_setmt, _wb_next, _wb_getfenv, "
            "_wb_pcall, _wb_err, _wb_assert, _wb_tostr, _wb_rawget, _wb_rawset, _wb_raweq, "
            "_wb_bxor, _wb_band, _wb_bor, _wb_lshift, _wb_rshift = ...\n"
            "local _wb_str_tbl, _wb_str_fn, _wb_str_num, _wb_str_bool, _wb_str_idx, _wb_str_nidx, _wb_str_call = "
            "'table', 'function', 'number', 'boolean', '__index', '__newindex', '__call'\n"
            "local _wb_bcreate, _wb_bru32, _wb_bwu32, _wb_freeze_tbl, _wb_mul32, _wb_rotl32 = ...\n"
            f"{luau_code}\n"
            f"{ret_stmt}\n"
        )

        try:
            prog = LuauParser.parse_source(wrapped_luau, file_name="<antitamper_verify.luau>")
            syntax_ok = True
        except Exception as exc:
            return cls._empty_fp(plan), False, False, False, (f"syntax_error:{exc}",)

        try:
            sem: SemanticAnalysisResult = LuauSemanticAnalyzer().analyze(prog)
            semantic_ok = True
        except Exception as exc:
            return cls._empty_fp(plan), True, False, False, (f"semantic_error:{exc}",)

        raw_prog = LuauParser.parse_source(
            f"{luau_code}\n{ret_stmt}\n",
            file_name="<antitamper_raw.luau>",
        )

        unused_fn_names: list[str] = []
        root_scope = sem.function_scopes.get(0)
        if root_scope is not None:
            declared_fn_names = {
                st.name for st in raw_prog.body.statements if isinstance(st, LocalFunctionStmt)
            }
            for sym in root_scope.locals_list:
                if sym.name in declared_fn_names and not sym.is_used and not sym.is_captured:
                    unused_fn_names.append(sym.name)

        zero_unused_fns = len(unused_fn_names) == 0
        if not zero_unused_fns:
            reasons.append(f"unused_functions:{','.join(unused_fn_names)}")

        inspector = _ASTStructuralInspector()
        inspector.inspect_program(raw_prog)

        all_nodes = set(inspector.fn_defs) | {"<root>"}
        in_deg: Counter[str] = Counter()
        out_deg: Counter[str] = Counter()
        for u, v in inspector.call_edges:
            out_deg[u] += 1
            in_deg[v] += 1
        deg_seq = tuple(sorted((in_deg[n], out_deg[n]) for n in all_nodes))
        dag_depth = _compute_dag_depth(all_nodes, inspector.call_edges)

        cf_metrics = ASTControlFlowMetrics(
            statement_counts=tuple(sorted(inspector.stmt_counter.items())),
            while_count=inspector.while_count,
            repeat_count=inspector.repeat_count,
            numeric_for_count=inspector.numeric_for_count,
            generic_for_count=inspector.generic_for_count,
            if_count=inspector.if_count,
            do_count=inspector.do_count,
            cyclomatic_complexity=inspector.decision_points + 1,
            max_nesting_depth=inspector.max_nesting,
        )

        total_locals = 0
        mutated_locals = 0
        captured_locals = 0
        upval_edges = 0
        for fid, fscope in sem.function_scopes.items():
            if fid == 0:
                continue
            upval_edges += len(fscope.upvalues)
            for sym in fscope.locals_list:
                total_locals += 1
                if sym.is_mutated:
                    mutated_locals += 1
                if sym.is_captured:
                    captured_locals += 1

        passing_mode = STATE_PASSING_BY_LAYOUT[plan.state_layout]
        df_metrics = ASTDataFlowMetrics(
            local_symbol_count=total_locals,
            mutated_local_count=mutated_locals,
            captured_local_count=captured_locals,
            upvalue_binding_edges=upval_edges,
            multi_return_flows=inspector.multi_return_flows,
            index_access_count=inspector.index_count,
            call_site_count=inspector.call_count,
            estimated_def_use_depth=inspector.max_assign_chain + dag_depth,
            state_passing_mode=passing_mode,
        )

        fn_metrics = FunctionDependencyMetrics(
            named_function_count=inspector.named_fn_count,
            anonymous_closure_count=inspector.anon_fn_count,
            internal_call_edges=len(inspector.call_edges),
            degree_sequence=deg_seq,
            dag_depth=dag_depth,
        )

        part_sizes = [0] * plan.group_count
        for p in plan.probes:
            part_sizes[p.group_index - 1] += 1

        opt_set = {d.value for d in OPTIONAL_PROBE_DOMAINS}
        active_variants = tuple(sorted((p.domain.value, p.variant) for p in plan.probes))
        active_opt = tuple(sorted(p.domain.value for p in plan.probes if p.domain.value in opt_set))
        schedule = tuple((p.group_index, p.domain.value, p.variant) for p in plan.probes)
        channels = (
            "poison_byte",
            "poison_lane_masks",
            "live_guard_ratchet",
            "bootstrap_table_iv",
            "shielded_cell_mask",
        )

        canonical_payload = {
            "state_layout": plan.state_layout.value,
            "lane_count": plan.lane_count,
            "passing": passing_mode,
            "fp_algo": plan.fingerprint_algo.value,
            "mix2_algo": plan.secondary_mixer_algo.value,
            "digest": plan.digest_engine.value,
            "lit_codec": plan.literal_codec.value,
            "failure": plan.failure_mode.value,
            "guardian": plan.guardian_mode.value,
            "fusion_prof": plan.check_fusion_profile.value,
            "call_topo": plan.call_topology.value,
            "cf_style": plan.cf_style.value,
            "coupling": plan.group_coupling.value,
            "groups": part_sizes,
            "variants": active_variants,
            "schedule": schedule,
            "fusion": check_fusion_counts,
            "cf": {
                "stmts": cf_metrics.statement_counts,
                "loops": [cf_metrics.while_count, cf_metrics.repeat_count, cf_metrics.numeric_for_count, cf_metrics.generic_for_count],
                "cc": cf_metrics.cyclomatic_complexity,
                "nest": cf_metrics.max_nesting_depth,
            },
            "df": {
                "upv": df_metrics.upvalue_binding_edges,
                "mret": df_metrics.multi_return_flows,
                "idx": df_metrics.index_access_count,
                "calls": df_metrics.call_site_count,
            },
            "cg": {
                "nf": fn_metrics.named_function_count,
                "af": fn_metrics.anonymous_closure_count,
                "edges": fn_metrics.internal_call_edges,
                "deg": fn_metrics.degree_sequence,
                "depth": fn_metrics.dag_depth,
            },
        }
        fp_hash = hashlib.sha256(json.dumps(canonical_payload, sort_keys=True).encode("utf-8")).hexdigest()

        fp = AntiTamperArchitectureFingerprint(
            fingerprint_sha256=fp_hash,
            state_layout=plan.state_layout,
            lane_count=plan.lane_count,
            state_passing_mode=passing_mode,
            fingerprint_algo=plan.fingerprint_algo,
            secondary_mixer_algo=plan.secondary_mixer_algo,
            digest_engine=plan.digest_engine,
            literal_codec=plan.literal_codec,
            failure_mode=plan.failure_mode,
            guardian_mode=plan.guardian_mode,
            check_fusion_profile=plan.check_fusion_profile,
            call_topology=plan.call_topology,
            cf_style=plan.cf_style,
            group_coupling=plan.group_coupling,
            group_count=plan.group_count,
            group_partition_sizes=tuple(part_sizes),
            active_domain_variants=active_variants,
            optional_domains=active_opt,
            ordered_probe_schedule=schedule,
            check_fusion_counts=check_fusion_counts,
            witness_binding_channels=channels,
            control_flow=cf_metrics,
            data_flow=df_metrics,
            call_graph=fn_metrics,
        )
        return fp, syntax_ok, semantic_ok, zero_unused_fns, tuple(reasons)

    @classmethod
    def extract_structural_ast_metrics(cls, luau_code: str) -> tuple[ASTControlFlowMetrics, ASTDataFlowMetrics, FunctionDependencyMetrics]:
        raw_prog = LuauParser.parse_source(luau_code, file_name="<ast_only.luau>")
        insp = _ASTStructuralInspector()
        insp.inspect_program(raw_prog)
        all_nodes = set(insp.fn_defs) | {"<root>"}
        in_deg: Counter[str] = Counter()
        out_deg: Counter[str] = Counter()
        for u, v in insp.call_edges:
            out_deg[u] += 1
            in_deg[v] += 1
        deg_seq = tuple(sorted((in_deg[n], out_deg[n]) for n in all_nodes))
        dag_depth = _compute_dag_depth(all_nodes, insp.call_edges)
        cf = ASTControlFlowMetrics(
            statement_counts=tuple(sorted(insp.stmt_counter.items())),
            while_count=insp.while_count,
            repeat_count=insp.repeat_count,
            numeric_for_count=insp.numeric_for_count,
            generic_for_count=insp.generic_for_count,
            if_count=insp.if_count,
            do_count=insp.do_count,
            cyclomatic_complexity=insp.decision_points + 1,
            max_nesting_depth=insp.max_nesting,
        )
        df = ASTDataFlowMetrics(
            local_symbol_count=0,
            mutated_local_count=0,
            captured_local_count=0,
            upvalue_binding_edges=0,
            multi_return_flows=insp.multi_return_flows,
            index_access_count=insp.index_count,
            call_site_count=insp.call_count,
            estimated_def_use_depth=insp.max_assign_chain + dag_depth,
            state_passing_mode="ast_structural",
        )
        cg = FunctionDependencyMetrics(
            named_function_count=insp.named_fn_count,
            anonymous_closure_count=insp.anon_fn_count,
            internal_call_edges=len(insp.call_edges),
            degree_sequence=deg_seq,
            dag_depth=dag_depth,
        )
        return cf, df, cg

    @staticmethod
    def _empty_fp(plan: AntiTamperArchitecturePlan) -> AntiTamperArchitectureFingerprint:
        return AntiTamperArchitectureFingerprint(
            fingerprint_sha256="0" * 64,
            state_layout=plan.state_layout,
            lane_count=plan.lane_count,
            state_passing_mode=STATE_PASSING_BY_LAYOUT[plan.state_layout],
            fingerprint_algo=plan.fingerprint_algo,
            secondary_mixer_algo=plan.secondary_mixer_algo,
            digest_engine=plan.digest_engine,
            literal_codec=plan.literal_codec,
            failure_mode=plan.failure_mode,
            guardian_mode=plan.guardian_mode,
            check_fusion_profile=plan.check_fusion_profile,
            call_topology=plan.call_topology,
            cf_style=plan.cf_style,
            group_coupling=plan.group_coupling,
            group_count=plan.group_count,
            group_partition_sizes=(),
            active_domain_variants=(),
            optional_domains=(),
            ordered_probe_schedule=(),
            check_fusion_counts=(0, 0, 0, 0),
            witness_binding_channels=(),
            control_flow=ASTControlFlowMetrics((), 0, 0, 0, 0, 0, 0, 0, 0),
            data_flow=ASTDataFlowMetrics(0, 0, 0, 0, 0, 0, 0, 0, ""),
            call_graph=FunctionDependencyMetrics(0, 0, 0, (), 0),
        )


def _cosine_vec(v1: list[float], v2: list[float]) -> float:
    dot = sum(a * b for a, b in zip(v1, v2))
    n1 = math.sqrt(sum(a * a for a in v1))
    n2 = math.sqrt(sum(b * b for b in v2))
    if n1 == 0.0 or n2 == 0.0:
        return 1.0 if n1 == n2 else 0.0
    return max(0.0, min(1.0, dot / (n1 * n2)))


def _ratio_sim(a: float, b: float) -> float:
    hi = max(abs(a), abs(b))
    if hi == 0.0:
        return 1.0
    return max(0.0, 1.0 - abs(a - b) / hi)


def _lcs_len(seq_a: list[object], seq_b: list[object]) -> int:
    m, n = len(seq_a), len(seq_b)
    if m == 0 or n == 0:
        return 0
    dp = [0] * (n + 1)
    for i in range(1, m + 1):
        prev = 0
        for j in range(1, n + 1):
            tmp = dp[j]
            if seq_a[i - 1] == seq_b[j - 1]:
                dp[j] = prev + 1
            elif dp[j - 1] > dp[j]:
                dp[j] = dp[j - 1]
            prev = tmp
    return dp[n]


class ArchitectureDiversityValidator:
    DEFAULT_MAX_SIMILARITY = 0.56

    @classmethod
    def compute_similarity(
        cls,
        fp_a: AntiTamperArchitectureFingerprint,
        fp_b: AntiTamperArchitectureFingerprint,
    ) -> SimilarityBreakdown:
        algo_matches = [
            1.0 if fp_a.fingerprint_algo == fp_b.fingerprint_algo else 0.0,
            1.0 if fp_a.secondary_mixer_algo == fp_b.secondary_mixer_algo else 0.0,
            1.0 if fp_a.digest_engine == fp_b.digest_engine else 0.0,
            1.0 if fp_a.literal_codec == fp_b.literal_codec else 0.0,
            1.0 if fp_a.failure_mode == fp_b.failure_mode else 0.0,
            1.0 if fp_a.guardian_mode == fp_b.guardian_mode else 0.0,
        ]
        algo_sim = sum(algo_matches) / len(algo_matches)

        lay_match = 1.0 if fp_a.state_layout == fp_b.state_layout else 0.0
        pass_match = 1.0 if fp_a.state_passing_mode == fp_b.state_passing_mode else 0.0
        lane_sim = 1.0 if fp_a.lane_count == fp_b.lane_count else max(0.0, 1.0 - abs(fp_a.lane_count - fp_b.lane_count) / 4.0)
        state_sim = 0.55 * lay_match + 0.25 * pass_match + 0.20 * lane_sim

        cga, cgb = fp_a.call_graph, fp_b.call_graph
        topo_match = 1.0 if fp_a.call_topology == fp_b.call_topology else 0.0
        internal_deg_a = [pair for pair in cga.degree_sequence if pair[1] > 0]
        internal_deg_b = [pair for pair in cgb.degree_sequence if pair[1] > 0]
        deg_lcs = _lcs_len(internal_deg_a, internal_deg_b)
        deg_denom = max(len(internal_deg_a), len(internal_deg_b), 1)
        deg_sim = deg_lcs / deg_denom
        depth_sim = _ratio_sim(cga.dag_depth, cgb.dag_depth)
        cg_sim = 0.55 * topo_match + 0.30 * deg_sim + 0.15 * depth_sim

        cfa, cfb = fp_a.control_flow, fp_b.control_flow
        cf_style_match = 1.0 if fp_a.cf_style == fp_b.cf_style else 0.0
        cf_stmt_keys = (
            "WhileStmt",
            "RepeatStmt",
            "NumericForStmt",
            "GenericForStmt",
            "DoStmt",
            "CompoundAssignStmt",
        )
        ma = dict(cfa.statement_counts)
        mb = dict(cfb.statement_counts)
        stmt_cos = _cosine_vec([float(ma.get(k, 0)) for k in cf_stmt_keys], [float(mb.get(k, 0)) for k in cf_stmt_keys])
        loop_cos = _cosine_vec(
            [float(cfa.while_count), float(cfa.repeat_count), float(cfa.numeric_for_count), float(cfa.do_count)],
            [float(cfb.while_count), float(cfb.repeat_count), float(cfb.numeric_for_count), float(cfb.do_count)],
        )
        cc_sim = 0.5 * _ratio_sim(cfa.cyclomatic_complexity, cfb.cyclomatic_complexity) + 0.5 * _ratio_sim(
            cfa.max_nesting_depth, cfb.max_nesting_depth
        )
        cf_sim = 0.50 * cf_style_match + 0.20 * stmt_cos + 0.20 * loop_cos + 0.10 * cc_sim

        dfa, dfb = fp_a.data_flow, fp_b.data_flow
        idx_ratio_a = dfa.index_access_count / max(dfa.call_site_count, 1)
        idx_ratio_b = dfb.index_access_count / max(dfb.call_site_count, 1)
        df_sim = (
            0.55 * (1.0 if dfa.state_passing_mode == dfb.state_passing_mode else 0.0)
            + 0.25 * _ratio_sim(dfa.upvalue_binding_edges, dfb.upvalue_binding_edges)
            + 0.20 * _ratio_sim(idx_ratio_a, idx_ratio_b)
        )

        set_va = set(fp_a.active_domain_variants)
        set_vb = set(fp_b.active_domain_variants)
        var_jacc = len(set_va & set_vb) / max(len(set_va | set_vb), 1)
        opt_a = set(fp_a.optional_domains)
        opt_b = set(fp_b.optional_domains)
        opt_jacc = len(opt_a & opt_b) / max(len(opt_a | opt_b), 1)
        grp_cnt_sim = 1.0 if fp_a.group_count == fp_b.group_count else max(0.0, 1.0 - abs(fp_a.group_count - fp_b.group_count) / 3.0)
        comp_sim = 0.45 * var_jacc + 0.35 * opt_jacc + 0.20 * grp_cnt_sim

        seq_a = [(d, v) for _, d, v in fp_a.ordered_probe_schedule]
        seq_b = [(d, v) for _, d, v in fp_b.ordered_probe_schedule]
        bigrams_a = {(seq_a[i], seq_a[i + 1]) for i in range(len(seq_a) - 1)}
        bigrams_b = {(seq_b[i], seq_b[i + 1]) for i in range(len(seq_b) - 1)}
        bigram_jacc = len(bigrams_a & bigrams_b) / max(len(bigrams_a | bigrams_b), 1)
        coup_match = 1.0 if fp_a.group_coupling == fp_b.group_coupling else 0.0
        part_sim = 1.0 if fp_a.group_partition_sizes == fp_b.group_partition_sizes else 0.0
        sched_sim = 0.45 * bigram_jacc + 0.35 * coup_match + 0.20 * part_sim

        prof_match = 1.0 if fp_a.check_fusion_profile == fp_b.check_fusion_profile else 0.0
        fus_cos = _cosine_vec(
            [float(x) for x in fp_a.check_fusion_counts],
            [float(x) for x in fp_b.check_fusion_counts],
        )
        fusion_sim = 0.60 * prof_match + 0.40 * fus_cos

        total = (
            0.20 * algo_sim
            + 0.18 * state_sim
            + 0.16 * cg_sim
            + 0.14 * cf_sim
            + 0.10 * df_sim
            + 0.09 * comp_sim
            + 0.08 * sched_sim
            + 0.05 * fusion_sim
        )

        exact_core = (
            fp_a.state_layout == fp_b.state_layout
            and fp_a.digest_engine == fp_b.digest_engine
            and fp_a.call_topology == fp_b.call_topology
            and fp_a.fingerprint_algo == fp_b.fingerprint_algo
        )

        return SimilarityBreakdown(
            total_similarity=round(total, 6),
            algorithm_similarity=round(algo_sim, 6),
            state_similarity=round(state_sim, 6),
            call_graph_similarity=round(cg_sim, 6),
            control_flow_similarity=round(cf_sim, 6),
            data_flow_similarity=round(df_sim, 6),
            component_similarity=round(comp_sim, 6),
            probe_schedule_similarity=round(sched_sim, 6),
            check_fusion_similarity=round(fusion_sim, 6),
            exact_core_tuple_collision=exact_core,
        )

    @classmethod
    def compare_raw_luau_ast_similarity(cls, luau_a: str, luau_b: str) -> float:
        cfa, dfa, cga = ArchitectureFingerprintExtractor.extract_structural_ast_metrics(luau_a)
        cfb, dfb, cgb = ArchitectureFingerprintExtractor.extract_structural_ast_metrics(luau_b)
        all_keys = sorted({k for k, _ in cfa.statement_counts} | {k for k, _ in cfb.statement_counts})
        ma = dict(cfa.statement_counts)
        mb = dict(cfb.statement_counts)
        stmt_cos = _cosine_vec([float(ma.get(k, 0)) for k in all_keys], [float(mb.get(k, 0)) for k in all_keys])
        deg_sim = _lcs_len(list(cga.degree_sequence), list(cgb.degree_sequence)) / max(
            len(cga.degree_sequence), len(cgb.degree_sequence), 1
        )
        cc_sim = _ratio_sim(cfa.cyclomatic_complexity, cfb.cyclomatic_complexity)
        idx_sim = _ratio_sim(
            dfa.index_access_count / max(dfa.call_site_count, 1),
            dfb.index_access_count / max(dfb.call_site_count, 1),
        )
        return round(0.35 * stmt_cos + 0.35 * deg_sim + 0.15 * cc_sim + 0.15 * idx_sim, 6)


_FP_STORE_VERSION = 2
_DEFAULT_REGISTRY_PATH = Path.home() / ".wraithbyte" / "antitamper_registry.json"


def _fp_to_dict(fp: AntiTamperArchitectureFingerprint) -> dict:
    return {
        "hash": fp.fingerprint_sha256,
        "state_layout": fp.state_layout.value,
        "lane_count": fp.lane_count,
        "state_passing_mode": fp.state_passing_mode,
        "fp_algo": fp.fingerprint_algo.value,
        "mix2_algo": fp.secondary_mixer_algo.value,
        "digest": fp.digest_engine.value,
        "lit_codec": fp.literal_codec.value,
        "failure": fp.failure_mode.value,
        "guardian": fp.guardian_mode.value,
        "fusion_prof": fp.check_fusion_profile.value,
        "call_topo": fp.call_topology.value,
        "cf_style": fp.cf_style.value,
        "coupling": fp.group_coupling.value,
        "group_count": fp.group_count,
        "group_partition_sizes": list(fp.group_partition_sizes),
        "active_domain_variants": [list(x) for x in fp.active_domain_variants],
        "optional_domains": list(fp.optional_domains),
        "ordered_probe_schedule": [list(x) for x in fp.ordered_probe_schedule],
        "check_fusion_counts": list(fp.check_fusion_counts),
        "cf_stmt_counts": [list(x) for x in fp.control_flow.statement_counts],
        "cf_cc": fp.control_flow.cyclomatic_complexity,
        "cf_nest": fp.control_flow.max_nesting_depth,
        "cf_while": fp.control_flow.while_count,
        "cf_repeat": fp.control_flow.repeat_count,
        "cf_nfor": fp.control_flow.numeric_for_count,
        "cf_gfor": fp.control_flow.generic_for_count,
        "cg_named": fp.call_graph.named_function_count,
        "cg_anon": fp.call_graph.anonymous_closure_count,
        "cg_edges": fp.call_graph.internal_call_edges,
        "cg_depth": fp.call_graph.dag_depth,
        "df_upv": fp.data_flow.upvalue_binding_edges,
        "df_idx": fp.data_flow.index_access_count,
        "df_calls": fp.data_flow.call_site_count,
    }


class AntiTamperDiversityRegistry:
    STRICT_MAX_SIMILARITY = 0.54

    def __init__(
        self,
        max_similarity: float = STRICT_MAX_SIMILARITY,
        window_size: int = 256,
        allow_deterministic_seed_replay: bool = True,
        persist_path: Path | str | None = _DEFAULT_REGISTRY_PATH,
    ) -> None:
        self.max_similarity = max_similarity
        self.window_size = window_size
        self.allow_deterministic_seed_replay = allow_deterministic_seed_replay
        self.persist_path: Path | None = Path(persist_path) if persist_path is not None else None
        self._history: list[tuple[bytes | None, AntiTamperArchitectureFingerprint]] = []
        self._seed_attempt_cache: dict[bytes, int] = {}
        self._all_seen_hashes: set[str] = set()
        self._lock = threading.Lock()
        if self.persist_path is not None:
            self._load_from_disk()

    @property
    def fingerprints(self) -> tuple[AntiTamperArchitectureFingerprint, ...]:
        return tuple(fp for _, fp in self._history)

    @property
    def total_recorded(self) -> int:
        return len(self._all_seen_hashes)

    def clear(self) -> None:
        with self._lock:
            self._history.clear()
            self._seed_attempt_cache.clear()
            self._all_seen_hashes.clear()

    def cached_attempt_for_seed(self, seed_key: bytes, deterministic: bool) -> int | None:
        if deterministic and self.allow_deterministic_seed_replay:
            return self._seed_attempt_cache.get(seed_key)
        return None

    def _load_from_disk(self) -> None:
        if self.persist_path is None or not self.persist_path.exists():
            return
        try:
            raw = self.persist_path.read_text(encoding="utf-8")
            data = json.loads(raw)
            if not isinstance(data, dict) or data.get("version") not in (1, _FP_STORE_VERSION):
                return
            for h in data.get("all_hashes", []):
                if isinstance(h, str) and len(h) == 64:
                    self._all_seen_hashes.add(h)
            from wraithbyte.security.antitamper_gen.models import (
                CallGraphTopology, CheckFusionProfile, ConstantExpressionMode,
                ControlFlowStyle, DigestEngineFamily, FailureResponseMode,
                FingerprintAlgorithm, GuardianCombinatorMode, IdentifierGrammar,
                InterGroupCoupling, LiteralEncodingStrategy, StateLayoutStrategy,
            )
            for entry in data.get("recent_full", []):
                try:
                    fp = self._dict_to_fp(entry)
                    self._history.append((None, fp))
                except Exception:
                    pass
            for sk_hex, attempt in data.get("seed_cache", {}).items():
                try:
                    self._seed_attempt_cache[bytes.fromhex(sk_hex)] = attempt
                except Exception:
                    pass
        except Exception:
            pass

    def _save_to_disk(self) -> None:
        if self.persist_path is None:
            return
        try:
            self.persist_path.parent.mkdir(parents=True, exist_ok=True)
            recent_full = [_fp_to_dict(fp) for _, fp in self._history[-self.window_size:]]
            seed_cache = {k.hex(): v for k, v in self._seed_attempt_cache.items()}
            payload = {
                "version": _FP_STORE_VERSION,
                "total_builds": len(self._all_seen_hashes),
                "all_hashes": sorted(self._all_seen_hashes),
                "recent_full": recent_full,
                "seed_cache": seed_cache,
            }
            tmp = self.persist_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
            tmp.replace(self.persist_path)
        except Exception:
            pass

    @staticmethod
    def _dict_to_fp(d: dict) -> AntiTamperArchitectureFingerprint:
        from wraithbyte.security.antitamper_gen.models import (
            ASTControlFlowMetrics, ASTDataFlowMetrics,
            CallGraphTopology, CheckFusionProfile, ControlFlowStyle,
            DigestEngineFamily, FailureResponseMode, FingerprintAlgorithm,
            FunctionDependencyMetrics, GuardianCombinatorMode, InterGroupCoupling,
            LiteralEncodingStrategy, StateLayoutStrategy,
        )
        return AntiTamperArchitectureFingerprint(
            fingerprint_sha256=d["hash"],
            state_layout=StateLayoutStrategy(d["state_layout"]),
            lane_count=d["lane_count"],
            state_passing_mode=d["state_passing_mode"],
            fingerprint_algo=FingerprintAlgorithm(d["fp_algo"]),
            secondary_mixer_algo=FingerprintAlgorithm(d["mix2_algo"]),
            digest_engine=DigestEngineFamily(d["digest"]),
            literal_codec=LiteralEncodingStrategy(d["lit_codec"]),
            failure_mode=FailureResponseMode(d["failure"]),
            guardian_mode=GuardianCombinatorMode(d["guardian"]),
            check_fusion_profile=CheckFusionProfile(d["fusion_prof"]),
            call_topology=CallGraphTopology(d["call_topo"]),
            cf_style=ControlFlowStyle(d["cf_style"]),
            group_coupling=InterGroupCoupling(d["coupling"]),
            group_count=d["group_count"],
            group_partition_sizes=tuple(d["group_partition_sizes"]),
            active_domain_variants=tuple(tuple(x) for x in d["active_domain_variants"]),
            optional_domains=tuple(d["optional_domains"]),
            ordered_probe_schedule=tuple(tuple(x) for x in d["ordered_probe_schedule"]),
            check_fusion_counts=tuple(d["check_fusion_counts"]),
            witness_binding_channels=(),
            control_flow=ASTControlFlowMetrics(
                statement_counts=tuple(tuple(x) for x in d.get("cf_stmt_counts", [])),
                while_count=d.get("cf_while", 0),
                repeat_count=d.get("cf_repeat", 0),
                numeric_for_count=d.get("cf_nfor", 0),
                generic_for_count=d.get("cf_gfor", 0),
                if_count=0,
                do_count=0,
                cyclomatic_complexity=d.get("cf_cc", 0),
                max_nesting_depth=d.get("cf_nest", 0),
            ),
            data_flow=ASTDataFlowMetrics(
                local_symbol_count=0,
                mutated_local_count=0,
                captured_local_count=0,
                upvalue_binding_edges=d.get("df_upv", 0),
                multi_return_flows=0,
                index_access_count=d.get("df_idx", 0),
                call_site_count=d.get("df_calls", 0),
                estimated_def_use_depth=0,
                state_passing_mode=d.get("state_passing_mode", ""),
            ),
            call_graph=FunctionDependencyMetrics(
                named_function_count=d.get("cg_named", 0),
                anonymous_closure_count=d.get("cg_anon", 0),
                internal_call_edges=d.get("cg_edges", 0),
                degree_sequence=(),
                dag_depth=d.get("cg_depth", 0),
            ),
        )

    def evaluate_candidate(
        cls_self,
        candidate: AntiTamperArchitectureFingerprint,
        syntax_ok: bool,
        semantic_ok: bool,
        zero_unused: bool,
        prior_reasons: tuple[str, ...],
        attempt_index: int,
        rejected_so_far: int,
        seed_key: bytes | None = None,
        deterministic: bool = False,
    ) -> DiversityValidationResult:
        reasons = list(prior_reasons)
        if not syntax_ok:
            reasons.append("invalid_luau_syntax")
        if not semantic_ok:
            reasons.append("semantic_validation_failed")
        if not zero_unused:
            reasons.append("unused_function_detected")
        if candidate.group_count < 3:
            reasons.append("insufficient_verification_groups")
        if candidate.call_graph.named_function_count < 8:
            reasons.append("insufficient_function_decomposition")
        if sum(candidate.check_fusion_counts) < 20:
            reasons.append("insufficient_integrity_checks")

        if candidate.fingerprint_sha256 in cls_self._all_seen_hashes:
            reasons.append("identical_architecture_fingerprint")

        max_sim = 0.0
        nearest: SimilarityBreakdown | None = None
        recent = cls_self._history[-cls_self.window_size:]

        for rec_seed, prior_fp in recent:
            if deterministic and cls_self.allow_deterministic_seed_replay and seed_key is not None and rec_seed == seed_key:
                continue
            if prior_fp.fingerprint_sha256 == candidate.fingerprint_sha256:
                if "identical_architecture_fingerprint" not in reasons:
                    reasons.append("identical_architecture_fingerprint")
                continue
            bd = ArchitectureDiversityValidator.compute_similarity(candidate, prior_fp)
            if bd.total_similarity > max_sim or nearest is None:
                max_sim = bd.total_similarity
                nearest = bd
            if bd.exact_core_tuple_collision:
                reasons.append("exact_core_architecture_tuple_collision")

        if max_sim > cls_self.max_similarity:
            reasons.append(f"similarity_exceeded:{max_sim:.4f}>{cls_self.max_similarity:.4f}")

        accepted = len(reasons) == 0
        return DiversityValidationResult(
            accepted=accepted,
            attempt_index=attempt_index,
            rejected_attempts=rejected_so_far,
            max_prior_similarity=round(max_sim, 6),
            threshold=cls_self.max_similarity,
            ast_syntax_valid=syntax_ok,
            semantic_valid=semantic_ok,
            zero_unused_functions=zero_unused,
            nearest_breakdown=nearest,
            rejection_reasons=tuple(dict.fromkeys(reasons)),
        )

    def record(
        self,
        fingerprint: AntiTamperArchitectureFingerprint,
        seed_key: bytes | None = None,
        attempt_index: int = 0,
        deterministic: bool = False,
    ) -> None:
        with self._lock:
            if deterministic and self.allow_deterministic_seed_replay and seed_key is not None:
                if seed_key in self._seed_attempt_cache:
                    return
                self._seed_attempt_cache[seed_key] = attempt_index
            self._all_seen_hashes.add(fingerprint.fingerprint_sha256)
            self._history.append((seed_key, fingerprint))
            self._save_to_disk()


GLOBAL_DIVERSITY_REGISTRY = AntiTamperDiversityRegistry(
    persist_path=_DEFAULT_REGISTRY_PATH,
    max_similarity=AntiTamperDiversityRegistry.STRICT_MAX_SIMILARITY,
    window_size=16,
)
