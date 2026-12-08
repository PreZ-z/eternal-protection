from __future__ import annotations

from dataclasses import replace

from wraithbyte.compiler.ast import (
    AssignStmt,
    Block,
    BreakStmt,
    CallExpr,
    CompoundAssignStmt,
    ContinueStmt,
    DoStmt,
    Expr,
    FunctionDeclStmt,
    FunctionExpr,
    GenericForStmt,
    IfElseExpr,
    IfStmt,
    IndexExpr,
    LocalAssignStmt,
    LocalFunctionStmt,
    NumberLiteral,
    NumericForStmt,
    Program,
    ReturnStmt,
    Stmt,
)
from wraithbyte.compiler.parser import LuauParser
from wraithbyte.compiler.transforms.ast_rewriter import (
    SYNTH_SPAN,
    bin_op,
    ident,
    map_expr_children,
    map_stmt_children,
    nil_lit,
    num_lit,
)
from wraithbyte.compiler.transforms.mba import (
    _extract_outer_iife_fn,
    _paren,
)
from wraithbyte.diversification import WraithDRBG


class NumberTheoreticOpaquePredicates:
    def __init__(self, seed: bytes, density: float = 0.25, density_pct: int | None = None) -> None:
        self.drbg = WraithDRBG(seed, "OPAQUE_PREDICATES_NT_V3")
        pct = density_pct if density_pct is not None else int(round(density * 100))
        self.density_pct = max(5, min(pct, 85))
        self._id = 0
        self._v_tnum = f"_wb_tn_{self.drbg.rand_range(1000, 9999)}"
        self._v_proj = f"_wb_pj_{self.drbg.rand_range(1000, 9999)}"
        self._v_ost = f"_wb_os_{self.drbg.rand_range(1000, 9999)}"
        self._used_proj = False
        self._used_ost = False
        self._scope_vars: list[list[str]] = [[]]
        self._scope_int_vars: list[list[str]] = [[]]

    def _next_id(self) -> int:
        self._id += 1
        return self._id

    def _build_prelude_stmts(self) -> tuple[Stmt, ...]:
        parts = [f"local {self._v_tnum} = type(0)"]
        if self._used_ost:
            s0 = self.drbg.rand_range(37, 1999)
            s1 = self.drbg.rand_range(53, 2999)
            parts.append(
                f"local {self._v_ost} = {{ (#type(true) * {s0}) % 4096, (#{self._v_tnum} * {s1}) % 4096 }}"
            )
        if self._used_proj:
            parts.append(
                f"local function {self._v_proj}(_v)\n"
                f"    return if type(_v) == {self._v_tnum} and _v == _v and _v > -999999 and _v < 999999 then (_v // 1) % 4096 else #type(_v)\n"
                f"end"
            )
        src = "\n".join(parts)
        return LuauParser.parse_source(src, file_name="<opred_prelude.luau>").body.statements

    def transform_program(self, program: Program) -> Program:
        iife = _extract_outer_iife_fn(program)
        if iife is not None:
            ret, call, parens, fn = iife
            init_params = [p for p in fn.params if p != "_" and p != "..."]
            self._scope_vars = [list(init_params)]
            self._scope_int_vars = [[]]
            rewritten_body = self._visit_block(fn.body, push_scope=False)
            prelude_stmts = self._build_prelude_stmts()
            merged_body = Block(
                span=rewritten_body.span,
                statements=prelude_stmts + rewritten_body.statements,
            )
            new_fn: Expr = FunctionExpr(
                span=fn.span,
                params=fn.params,
                is_vararg=fn.is_vararg,
                body=merged_body,
                debug_name=fn.debug_name,
                param_types=fn.param_types,
                return_type=fn.return_type,
            )
            for _ in range(parens):
                new_fn = _paren(new_fn)
            new_args = tuple(self._visit_expr(a) for a in call.args)
            new_call = CallExpr(span=call.span, callee=new_fn, args=new_args)
            new_ret = ReturnStmt(span=ret.span, values=(new_call,))
            return replace(program, body=Block(span=program.body.span, statements=(new_ret,)))

        self._scope_vars = [[]]
        self._scope_int_vars = [[]]
        rewritten = self._visit_block(program.body, push_scope=False)
        prelude_stmts = self._build_prelude_stmts()
        return replace(
            program,
            body=Block(span=rewritten.span, statements=prelude_stmts + rewritten.statements),
        )

    def _all_live_int_vars(self) -> list[str]:
        res: list[str] = []
        for lst in self._scope_int_vars:
            res.extend(lst)
        return res

    def _all_live_vars(self) -> list[str]:
        res: list[str] = []
        for lst in self._scope_vars:
            res.extend(lst)
        return res

    def _visit_expr(self, expr: Expr) -> Expr:
        if isinstance(expr, FunctionExpr):
            pvars = [p for p in expr.params if p != "_" and p != "..."]
            self._scope_vars.append(pvars)
            self._scope_int_vars.append([])
            try:
                new_body = self._visit_block(expr.body, push_scope=False)
                return replace(expr, body=new_body)
            finally:
                self._scope_vars.pop()
                self._scope_int_vars.pop()
        return map_expr_children(expr, self._visit_expr, self._visit_block)

    def _visit_stmt(self, stmt: Stmt) -> Stmt:
        if isinstance(stmt, LocalFunctionStmt):
            pvars = [p for p in stmt.params if p != "_" and p != "..."]
            self._scope_vars.append(pvars)
            self._scope_int_vars.append([])
            try:
                new_body = self._visit_block(stmt.body, push_scope=False)
                return replace(stmt, body=new_body)
            finally:
                self._scope_vars.pop()
                self._scope_int_vars.pop()

        if isinstance(stmt, FunctionDeclStmt):
            pvars = [p for p in stmt.params if p != "_" and p != "..."]
            if stmt.method_name is not None:
                pvars = ["self", *pvars]
            self._scope_vars.append(pvars)
            self._scope_int_vars.append([])
            try:
                new_body = self._visit_block(stmt.body, push_scope=False)
                return replace(stmt, body=new_body)
            finally:
                self._scope_vars.pop()
                self._scope_int_vars.pop()

        if isinstance(stmt, NumericForStmt):
            new_start = self._visit_expr(stmt.start_expr)
            new_limit = self._visit_expr(stmt.limit_expr)
            new_step = self._visit_expr(stmt.step_expr) if stmt.step_expr is not None else None
            is_int_ind = (
                isinstance(stmt.start_expr, NumberLiteral)
                and stmt.start_expr.value.is_integer()
                and (
                    stmt.step_expr is None
                    or (isinstance(stmt.step_expr, NumberLiteral) and stmt.step_expr.value.is_integer())
                )
            )
            vname = stmt.var_name
            self._scope_vars.append([vname] if vname != "_" else [])
            self._scope_int_vars.append([vname] if (is_int_ind and vname != "_") else [])
            try:
                new_body = self._visit_block(stmt.body, push_scope=False)
                return replace(
                    stmt,
                    start_expr=new_start,
                    limit_expr=new_limit,
                    step_expr=new_step,
                    body=new_body,
                )
            finally:
                self._scope_vars.pop()
                self._scope_int_vars.pop()

        if isinstance(stmt, GenericForStmt):
            new_iters = tuple(self._visit_expr(e) for e in stmt.iter_exprs)
            gvars = [v for v in stmt.var_names if v != "_"]
            self._scope_vars.append(gvars)
            self._scope_int_vars.append([])
            try:
                new_body = self._visit_block(stmt.body, push_scope=False)
                return replace(stmt, iter_exprs=new_iters, body=new_body)
            finally:
                self._scope_vars.pop()
                self._scope_int_vars.pop()

        return map_stmt_children(stmt, self._visit_expr, self._visit_block)

    def _live_int_seed_expr(self) -> Expr:
        int_vars = self._all_live_int_vars()
        if int_vars and self.drbg.rand_range(0, 100) < 75:
            pick = int_vars[self.drbg.rand_range(0, len(int_vars))]
            return _paren(bin_op("%", ident(pick), num_lit(4096)))

        live_vars = self._all_live_vars()
        if live_vars:
            self._used_proj = True
            v1 = live_vars[self.drbg.rand_range(0, len(live_vars))]
            e1 = CallExpr(span=SYNTH_SPAN, callee=ident(self._v_proj), args=(ident(v1),))
            if len(live_vars) >= 2 and self.drbg.rand_range(0, 2) == 1:
                v2 = live_vars[self.drbg.rand_range(0, len(live_vars))]
                if v2 != v1:
                    e2 = CallExpr(span=SYNTH_SPAN, callee=ident(self._v_proj), args=(ident(v2),))
                    mul = self.drbg.rand_range(3, 13)
                    return _paren(bin_op("%", _paren(bin_op("+", bin_op("*", e1, num_lit(mul)), e2)), num_lit(4096)))
            return e1

        self._used_ost = True
        slot = 1 if self.drbg.rand_range(0, 2) == 0 else 2
        return IndexExpr(span=SYNTH_SPAN, table=ident(self._v_ost), key=num_lit(slot))

    def _make_predicate(self, always_true: bool) -> Expr:
        kind = self.drbg.rand_range(0, 7)
        x_expr = self._live_int_seed_expr()
        k = self.drbg.rand_range(7, 199)
        shifted = _paren(bin_op("+", x_expr, num_lit(k)))
        invert_op = self.drbg.rand_range(0, 2) == 1

        if kind == 0:
            odd = _paren(bin_op("+", bin_op("*", shifted, num_lit(2)), num_lit(1)))
            sq_mod8 = bin_op("%", _paren(bin_op("*", odd, odd)), num_lit(8))
            if always_true:
                return bin_op("~=", sq_mod8, num_lit(5)) if invert_op else bin_op("==", sq_mod8, num_lit(1))
            return bin_op("==", sq_mod8, num_lit(3 if invert_op else 5))

        if kind == 1:
            b1 = _paren(bin_op("+", x_expr, num_lit(k + 1)))
            b2 = _paren(bin_op("+", x_expr, num_lit(k + 2)))
            prod3 = _paren(bin_op("*", _paren(bin_op("*", shifted, b1)), b2))
            mod6 = bin_op("%", prod3, num_lit(6))
            if always_true:
                return bin_op("~=", mod6, num_lit(3)) if invert_op else bin_op("==", mod6, num_lit(0))
            return bin_op("==", mod6, num_lit(2 if invert_op else 4))

        if kind == 2:
            sq_mod5 = bin_op("%", _paren(bin_op("*", shifted, shifted)), num_lit(5))
            non_res = 2 if invert_op else 3
            return bin_op("~=" if always_true else "==", sq_mod5, num_lit(non_res))

        if kind == 3:
            sq_mod7 = bin_op("%", _paren(bin_op("*", shifted, shifted)), num_lit(7))
            non_res = (3, 5, 6)[self.drbg.rand_range(0, 3)]
            return bin_op("~=" if always_true else "==", sq_mod7, num_lit(non_res))

        if kind == 4:
            consec = _paren(bin_op("+", _paren(bin_op("*", shifted, shifted)), shifted))
            mod2 = bin_op("%", consec, num_lit(2))
            if always_true:
                return bin_op("~=", mod2, num_lit(1)) if invert_op else bin_op("==", mod2, num_lit(0))
            return bin_op("==", mod2, num_lit(1))

        if kind == 5:
            sq_mod4 = bin_op("%", _paren(bin_op("*", shifted, shifted)), num_lit(4))
            if always_true:
                return bin_op("~=", sq_mod4, num_lit(3 if invert_op else 2))
            return bin_op("==", sq_mod4, num_lit(3 if invert_op else 2))

        prod_mod4 = bin_op(
            "%",
            _paren(bin_op("+", _paren(bin_op("*", shifted, shifted)), shifted)),
            num_lit(4),
        )
        if always_true:
            return bin_op("~=", prod_mod4, num_lit(1 if invert_op else 3))
        return bin_op("==", prod_mod4, num_lit(1 if invert_op else 3))

    def _dead_block(self, live_vars: list[str]) -> Block:
        uid = self._next_id()
        dv = f"_wb_opd_{uid}"
        k1 = self.drbg.rand_range(17, 9999)
        k2 = self.drbg.rand_range(3, 251)
        if live_vars:
            pick = live_vars[self.drbg.rand_range(0, len(live_vars))]
            init_val = bin_op(
                "%",
                _paren(bin_op(
                    "+",
                    _paren(bin_op(
                        "*",
                        _paren(IfElseExpr(
                            span=SYNTH_SPAN,
                            condition=bin_op(
                                "==",
                                CallExpr(span=SYNTH_SPAN, callee=ident("type"), args=(ident(pick),)),
                                ident(self._v_tnum),
                            ),
                            then_expr=ident(pick),
                            elseif_branches=(),
                            else_expr=num_lit(k1),
                        )),
                        num_lit(k2),
                    )),
                    num_lit(17),
                )),
                num_lit(65521),
            )
        else:
            init_val = bin_op(
                "%",
                _paren(bin_op("+", bin_op("*", num_lit(k1), num_lit(k2)), num_lit(17))),
                num_lit(65521),
            )
        return Block(
            span=SYNTH_SPAN,
            statements=(LocalAssignStmt(span=SYNTH_SPAN, names=(dv,), values=(init_val,)),),
        )

    def _visit_block(self, block: Block, push_scope: bool = True) -> Block:
        if push_scope:
            self._scope_vars.append([])
            self._scope_int_vars.append([])
        try:
            out_stmts: list[Stmt] = []
            for s in block.statements:
                item = self._visit_stmt(s)
                is_terminator = isinstance(item, (ReturnStmt, BreakStmt, ContinueStmt))
                is_local_decl = isinstance(item, (LocalAssignStmt, LocalFunctionStmt, FunctionDeclStmt))
                cur_live = self._all_live_vars()
                if not is_terminator and not is_local_decl and self.drbg.rand_range(0, 100) < self.density_pct:
                    if self._used_ost and self.drbg.rand_range(0, 3) == 0:
                        sl = 1 if self.drbg.rand_range(0, 2) == 0 else 2
                        ot = 3 - sl
                        ra = self.drbg.rand_range(5, 97)
                        lhs = IndexExpr(span=SYNTH_SPAN, table=ident(self._v_ost), key=num_lit(sl))
                        oth = IndexExpr(span=SYNTH_SPAN, table=ident(self._v_ost), key=num_lit(ot))
                        rhs = bin_op(
                            "%",
                            _paren(bin_op("+", bin_op("+", bin_op("*", lhs, num_lit(7)), oth), num_lit(ra))),
                            num_lit(4096),
                        )
                        out_stmts.append(AssignStmt(span=SYNTH_SPAN, targets=(lhs,), values=(rhs,)))
                    mode = self.drbg.rand_range(0, 3)
                    if mode == 0:
                        out_stmts.append(
                            IfStmt(
                                span=SYNTH_SPAN,
                                condition=self._make_predicate(always_true=False),
                                then_block=self._dead_block(cur_live),
                                elseif_branches=(),
                                else_block=Block(span=SYNTH_SPAN, statements=(item,)),
                            )
                        )
                    elif mode == 1:
                        out_stmts.append(
                            IfStmt(
                                span=SYNTH_SPAN,
                                condition=self._make_predicate(always_true=True),
                                then_block=Block(span=SYNTH_SPAN, statements=(item,)),
                                elseif_branches=(),
                                else_block=self._dead_block(cur_live),
                            )
                        )
                    else:
                        out_stmts.append(
                            IfStmt(
                                span=SYNTH_SPAN,
                                condition=self._make_predicate(always_true=False),
                                then_block=self._dead_block(cur_live),
                                elseif_branches=(),
                                else_block=None,
                            )
                        )
                        out_stmts.append(item)
                else:
                    out_stmts.append(item)

                if isinstance(item, LocalAssignStmt):
                    for ln in item.names:
                        if ln != "_":
                            self._scope_vars[-1].append(ln)
                elif isinstance(item, LocalFunctionStmt):
                    if item.name != "_":
                        self._scope_vars[-1].append(item.name)

            return Block(span=block.span, statements=tuple(out_stmts))
        finally:
            if push_scope:
                self._scope_vars.pop()
                self._scope_int_vars.pop()


class ContextualDeadCodeWeaver:
    def __init__(
        self,
        seed: bytes,
        density: float = 0.20,
        density_pct: int | None = None,
        decoy_functions: int = 0,
    ) -> None:
        self.drbg = WraithDRBG(seed, "DEAD_CODE_WEAVER_V2")
        pct = density_pct if density_pct is not None else int(round(density * 100))
        self.density_pct = max(5, min(pct, 75))
        self.decoy_functions = max(0, decoy_functions)
        self._id = 0

    def _next_id(self) -> int:
        self._id += 1
        return self._id

    def transform_program(self, program: Program) -> Program:
        decoy_fns: list[Stmt] = []
        for i in range(self.decoy_functions):
            fn_name = f"_wb_dcfn_{self._next_id()}"
            c1 = self.drbg.rand_range(17, 997)
            c2 = self.drbg.rand_range(3, 89)
            decoy_fns.append(
                LocalFunctionStmt(
                    span=SYNTH_SPAN,
                    name=fn_name,
                    params=("_x",),
                    is_vararg=False,
                    body=Block(
                        span=SYNTH_SPAN,
                        statements=(
                            ReturnStmt(
                                span=SYNTH_SPAN,
                                values=(bin_op("%", bin_op("+", bin_op("*", ident("_x"), num_lit(c2)), num_lit(c1)), num_lit(65521)),),
                            ),
                        ),
                    ),
                )
            )
        rewritten = self._visit_block(program.body)
        if decoy_fns:
            rewritten = Block(span=rewritten.span, statements=tuple(decoy_fns) + rewritten.statements)
        return replace(program, body=rewritten)

    def _visit_expr(self, expr: Expr) -> Expr:
        return map_expr_children(expr, self._visit_expr, self._visit_block)

    def _visit_stmt(self, stmt: Stmt) -> Stmt:
        return map_stmt_children(stmt, self._visit_expr, self._visit_block)

    def _make_decoy_stmt(self, live_locals: list[str]) -> Stmt:
        uid = self._next_id()
        v = f"_wb_dcw_{uid}"
        k1 = self.drbg.rand_range(13, 4093)
        k2 = self.drbg.rand_range(3, 251)
        body: list[Stmt] = [
            LocalAssignStmt(
                span=SYNTH_SPAN,
                names=(v,),
                values=(num_lit(k1),),
            ),
            AssignStmt(
                span=SYNTH_SPAN,
                targets=(ident(v),),
                values=(
                    bin_op(
                        "%",
                        _paren(bin_op("+", bin_op("*", ident(v), num_lit(k2)), num_lit(97))),
                        num_lit(65536),
                    ),
                ),
            ),
        ]
        if live_locals:
            src_var = live_locals[self.drbg.rand_range(0, len(live_locals))]
            body.append(
                IfStmt(
                    span=SYNTH_SPAN,
                    condition=bin_op("==", ident(src_var), nil_lit()),
                    then_block=Block(
                        span=SYNTH_SPAN,
                        statements=(
                            CompoundAssignStmt(span=SYNTH_SPAN, op="+", target=ident(v), value=num_lit(1)),
                        ),
                    ),
                    elseif_branches=(),
                    else_block=None,
                )
            )
        return DoStmt(span=SYNTH_SPAN, body=Block(span=SYNTH_SPAN, statements=tuple(body)))

    def _visit_block(self, block: Block) -> Block:
        out: list[Stmt] = []
        live: list[str] = []
        for s in block.statements:
            item = self._visit_stmt(s)
            is_term = isinstance(item, (ReturnStmt, BreakStmt, ContinueStmt))
            if not is_term and self.drbg.rand_range(0, 100) < self.density_pct:
                out.append(self._make_decoy_stmt(live))
            out.append(item)
            if isinstance(item, LocalAssignStmt):
                for n in item.names:
                    if n != "_":
                        live.append(n)
        return Block(span=block.span, statements=tuple(out))
