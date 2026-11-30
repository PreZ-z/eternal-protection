from wraithbyte.compiler.ast import (
    AssignStmt,
    Block,
    BreakStmt,
    CallExpr,
    CallStmt,
    CompoundAssignStmt,
    ContinueStmt,
    DoStmt,
    Expr,
    FieldExpr,
    FunctionDeclStmt,
    FunctionExpr,
    GenericForStmt,
    IfBranch,
    IfStmt,
    LocalAssignStmt,
    LocalFunctionStmt,
    NumericForStmt,
    Program,
    RepeatStmt,
    ReturnStmt,
    Stmt,
    WhileStmt,
)
from wraithbyte.compiler.transforms.ast_rewriter import (
    SYNTH_SPAN,
    bin_op,
    bit32_call,
    ident,
    map_expr_children,
    map_stmt_children,
    num_lit,
)
from wraithbyte.diversification import WraithDRBG


class NumberTheoreticOpaquePredicates:
    def __init__(self, seed: bytes, density: float = 0.25) -> None:
        self.drbg = WraithDRBG(seed, "OPAQUE_PREDICATES_NTHEORY_V1")
        self.density = max(0.0, min(density, 1.0))

    def transform_program(self, program: Program) -> Program:
        new_body = self._transform_block(program.body)
        return Program(
            span=program.span,
            body=new_body,
            source_name=program.source_name,
            source_sha256=program.source_sha256,
        )

    def _transform_block(self, block: Block) -> Block:
        out_stmts: list[Stmt] = []
        for stmt in block.statements:
            mapped = map_stmt_children(stmt, self._transform_expr, self._transform_block)
            if isinstance(mapped, (AssignStmt, CompoundAssignStmt, CallStmt)) and self._should_wrap():
                out_stmts.append(self._wrap_with_opaque_predicate(mapped))
            else:
                out_stmts.append(mapped)
        return Block(span=block.span, statements=tuple(out_stmts))

    def _transform_expr(self, expr: Expr) -> Expr:
        return map_expr_children(expr, self._transform_expr, self._transform_block)

    def _should_wrap(self) -> bool:
        return (self.drbg.rand_range(0, 1000) / 1000.0) < self.density

    def _wrap_with_opaque_predicate(self, stmt: Stmt) -> IfStmt:
        cond_true = self._make_true_predicate()
        bogus_stmt = self._make_bogus_stmt()
        return IfStmt(
            span=SYNTH_SPAN,
            condition=cond_true,
            then_block=Block(span=SYNTH_SPAN, statements=(stmt,)),
            elseif_branches=(),
            else_block=Block(span=SYNTH_SPAN, statements=(bogus_stmt,)),
        )

    def _make_true_predicate(self) -> Expr:
        family = self.drbg.rand_range(0, 4)

        if family == 0:
            x = self.drbg.rand_range(17, 4093)
            sq = x * x
            lhs = bin_op("%", bin_op("*", num_lit(x, self.drbg, True), num_lit(x, self.drbg, True)), num_lit(8))
            return bin_op("~=", lhs, num_lit(7))

        if family == 1:
            g = self.drbg.rand_range(2, 65535)
            p = 65537
            exp_val = pow(g, 256, p)
            lhs = bin_op("%", num_lit(exp_val, self.drbg, True), num_lit(p))
            return bin_op("~=", lhs, num_lit(0))

        if family == 2:
            x = self.drbg.rand_range(51, 9999)
            y = self.drbg.rand_range(37, 8888)
            lhs = bin_op(
                "+",
                bit32_call("bxor", num_lit(x, self.drbg, True), num_lit(y, self.drbg, True)),
                bin_op("*", num_lit(2), bit32_call("band", num_lit(x, self.drbg, True), num_lit(y, self.drbg, True))),
            )
            rhs = bin_op(
                "+",
                bit32_call("bor", num_lit(x, self.drbg, True), num_lit(y, self.drbg, True)),
                bit32_call("band", num_lit(x, self.drbg, True), num_lit(y, self.drbg, True)),
            )
            return bin_op("==", lhs, rhs)

        n0 = self.drbg.rand_range(7, 127)
        c = n0
        for _ in range(3):
            c = (c // 2) if (c % 2 == 0) else (3 * c + 1)
        return bin_op(">=", num_lit(c, self.drbg, True), num_lit(1))

    def _make_bogus_stmt(self) -> Stmt:
        vname = f"_wb_op_{self.drbg.rand_range(1000, 99999)}"
        a = self.drbg.rand_range(13, 997)
        b = self.drbg.rand_range(19, 991)
        return LocalAssignStmt(
            span=SYNTH_SPAN,
            names=(vname,),
            values=(bit32_call("bxor", num_lit(a, self.drbg, True), num_lit(b, self.drbg, True)),),
        )


class ContextualDeadCodeWeaver:
    def __init__(self, seed: bytes, density: float = 0.20, decoy_functions: int = 2) -> None:
        self.drbg = WraithDRBG(seed, "CONTEXTUAL_DEAD_CODE_WEAVER_V1")
        self.density = max(0.0, min(density, 1.0))
        self.decoy_functions = max(0, min(decoy_functions, 8))
        self._counter = 0

    def _fresh_name(self, prefix: str = "_wb_dc") -> str:
        self._counter += 1
        return f"{prefix}_{self._counter}_{self.drbg.rand_range(100, 999)}"

    def transform_program(self, program: Program) -> Program:
        decoys: list[Stmt] = [self._make_decoy_function() for _ in range(self.decoy_functions)]
        transformed_main = self._transform_block(program.body)
        combined = tuple(decoys) + transformed_main.statements
        return Program(
            span=program.span,
            body=Block(span=program.body.span, statements=combined),
            source_name=program.source_name,
            source_sha256=program.source_sha256,
        )

    def _transform_block(self, block: Block) -> Block:
        out: list[Stmt] = []
        for stmt in block.statements:
            mapped = map_stmt_children(stmt, self._transform_expr, self._transform_block)
            out.append(mapped)
            if isinstance(mapped, (ReturnStmt, BreakStmt, ContinueStmt)):
                continue
            if (self.drbg.rand_range(0, 1000) / 1000.0) < self.density:
                out.append(self._make_dead_guard_block())
        return Block(span=block.span, statements=tuple(out))

    def _transform_expr(self, expr: Expr) -> Expr:
        return map_expr_children(expr, self._transform_expr, self._transform_block)

    def _make_dead_guard_block(self) -> IfStmt:
        x = self.drbg.rand_range(29, 2047)
        false_cond = bin_op("==", bin_op("%", num_lit(x * x, self.drbg, True), num_lit(4)), num_lit(3))
        v1 = self._fresh_name()
        v2 = self._fresh_name()
        s1 = LocalAssignStmt(
            span=SYNTH_SPAN,
            names=(v1,),
            values=(bit32_call("bxor", num_lit(self.drbg.rand_range(100, 9999)), num_lit(self.drbg.rand_range(100, 9999))),),
        )
        s2 = LocalAssignStmt(
            span=SYNTH_SPAN,
            names=(v2,),
            values=(bin_op("+", ident(v1), num_lit(self.drbg.rand_range(1, 255))),),
        )
        return IfStmt(
            span=SYNTH_SPAN,
            condition=false_cond,
            then_block=Block(span=SYNTH_SPAN, statements=(s1, s2)),
            elseif_branches=(),
            else_block=None,
        )

    def _make_decoy_function(self) -> LocalFunctionStmt:
        fn_name = self._fresh_name("_wb_dfn")
        p1 = self._fresh_name("_p")
        p2 = self._fresh_name("_q")
        acc = self._fresh_name("_acc")
        k1 = self.drbg.rand_range(17, 4095)
        k2 = self.drbg.rand_range(23, 4095)
        body = Block(
            span=SYNTH_SPAN,
            statements=(
                LocalAssignStmt(
                    span=SYNTH_SPAN,
                    names=(acc,),
                    values=(bit32_call("bxor", ident(p1), num_lit(k1, self.drbg, True)),),
                ),
                CompoundAssignStmt(
                    span=SYNTH_SPAN,
                    op="+",
                    target=ident(acc),
                    value=bit32_call("band", ident(p2), num_lit(k2, self.drbg, True)),
                ),
                ReturnStmt(span=SYNTH_SPAN, values=(ident(acc),)),
            ),
        )
        return LocalFunctionStmt(
            span=SYNTH_SPAN,
            name=fn_name,
            params=(p1, p2),
            is_vararg=False,
            body=body,
        )
