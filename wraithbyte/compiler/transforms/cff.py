from wraithbyte.compiler.ast import (
    AssignStmt,
    Block,
    BreakStmt,
    ContinueStmt,
    DoStmt,
    Expr,
    IfBranch,
    IfStmt,
    LocalAssignStmt,
    LocalFunctionStmt,
    FunctionDeclStmt,
    Program,
    ReturnStmt,
    Stmt,
    WhileStmt,
)
from wraithbyte.compiler.transforms.ast_rewriter import (
    SYNTH_SPAN,
    bin_op,
    bit32_call,
    bool_lit,
    ident,
    map_expr_children,
    map_stmt_children,
    num_lit,
)
from wraithbyte.diversification import WraithDRBG


def _contains_loop_transfer(stmt: Stmt) -> bool:
    if isinstance(stmt, (BreakStmt, ContinueStmt)):
        return True
    if isinstance(stmt, DoStmt):
        return any(_contains_loop_transfer(s) for s in stmt.body.statements)
    if isinstance(stmt, IfStmt):
        if any(_contains_loop_transfer(s) for s in stmt.then_block.statements):
            return True
        for b in stmt.elseif_branches:
            if any(_contains_loop_transfer(s) for s in b.body.statements):
                return True
        if stmt.else_block and any(_contains_loop_transfer(s) for s in stmt.else_block.statements):
            return True
    return False


class AffineControlFlowFlattener:
    def __init__(self, seed: bytes, min_run_length: int = 2) -> None:
        self.drbg = WraithDRBG(seed, "AFFINE_CFF_ENGINE_V1")
        self.min_run_length = max(2, min_run_length)
        self._id_counter = 0

    def _fresh_var(self, prefix: str = "_wb_st") -> str:
        self._id_counter += 1
        return f"{prefix}_{self._id_counter}_{self.drbg.rand_range(100, 999)}"

    def transform_program(self, program: Program) -> Program:
        new_body = self._transform_block(program.body)
        return Program(
            span=program.span,
            body=new_body,
            source_name=program.source_name,
            source_sha256=program.source_sha256,
        )

    def _transform_block(self, block: Block) -> Block:
        mapped_stmts = [
            map_stmt_children(s, self._transform_expr, self._transform_block)
            for s in block.statements
        ]

        out_stmts: list[Stmt] = []
        current_run: list[Stmt] = []

        def flush_run() -> None:
            nonlocal current_run
            if len(current_run) >= self.min_run_length:
                out_stmts.extend(self._flatten_run(current_run))
            else:
                out_stmts.extend(current_run)
            current_run = []

        for stmt in mapped_stmts:
            if isinstance(stmt, (LocalAssignStmt, LocalFunctionStmt, FunctionDeclStmt)) or _contains_loop_transfer(stmt):
                flush_run()
                out_stmts.append(stmt)
            else:
                current_run.append(stmt)
                if isinstance(stmt, ReturnStmt):
                    flush_run()

        flush_run()
        return Block(span=block.span, statements=tuple(out_stmts))

    def _transform_expr(self, expr: Expr) -> Expr:
        return map_expr_children(expr, self._transform_expr, self._transform_block)

    def _flatten_run(self, run: list[Stmt]) -> list[Stmt]:
        n = len(run)
        state_var = self._fresh_var("_wb_cff_s")
        mask_var = self._fresh_var("_wb_cff_m")

        pool = list(range(17, 17 + n * 29, 29))
        states = self.drbg.shuffle(pool)[:n]
        exit_state = 17 + (n + 2) * 29
        mask_init = self.drbg.rand_range(33, 4095)

        entry_Order = list(range(n))
        shuffled_order = self.drbg.shuffle(entry_Order)

        clauses: list[tuple[int, Block]] = []
        for idx in shuffled_order:
            stmt = run[idx]
            cur_st = states[idx]
            nxt_st = states[idx + 1] if (idx + 1 < n) else exit_state
            delta = cur_st ^ nxt_st
            mask_step = self.drbg.rand_range(5, 251)

            branch_stmts: list[Stmt] = [stmt]
            if not isinstance(stmt, ReturnStmt):
                branch_stmts.append(
                    AssignStmt(
                        span=SYNTH_SPAN,
                        targets=(ident(state_var),),
                        values=(bit32_call("bxor", ident(state_var), num_lit(delta, self.drbg, True)),),
                    )
                )
                branch_stmts.append(
                    AssignStmt(
                        span=SYNTH_SPAN,
                        targets=(ident(mask_var),),
                        values=(bit32_call("bxor", ident(mask_var), num_lit(mask_step, self.drbg, True)),),
                    )
                )
            clauses.append((cur_st, Block(span=SYNTH_SPAN, statements=tuple(branch_stmts))))

        clauses.sort(key=lambda pair: pair[0])
        dispatch_stmt = self._build_bst_dispatch(state_var, clauses)

        init_s = LocalAssignStmt(
            span=SYNTH_SPAN,
            names=(state_var, mask_var),
            values=(num_lit(states[0], self.drbg, True), num_lit(mask_init, self.drbg, True)),
        )
        loop_stmt = WhileStmt(
            span=SYNTH_SPAN,
            condition=bin_op("~=", ident(state_var), num_lit(exit_state, self.drbg, True)),
            body=Block(span=SYNTH_SPAN, statements=(dispatch_stmt,)),
        )
        return [init_s, loop_stmt]

    def _build_bst_dispatch(self, state_var: str, sorted_clauses: list[tuple[int, Block]]) -> Stmt:
        if len(sorted_clauses) == 1:
            st_val, blk = sorted_clauses[0]
            return IfStmt(
                span=SYNTH_SPAN,
                condition=bin_op("==", ident(state_var), num_lit(st_val, self.drbg, True)),
                then_block=blk,
                elseif_branches=(),
                else_block=Block(span=SYNTH_SPAN, statements=(BreakStmt(span=SYNTH_SPAN),)),
            )

        mid = len(sorted_clauses) // 2
        pivot_state = sorted_clauses[mid][0]
        left_stmt = self._build_bst_dispatch(state_var, sorted_clauses[:mid])
        right_stmt = self._build_bst_dispatch(state_var, sorted_clauses[mid:])

        return IfStmt(
            span=SYNTH_SPAN,
            condition=bin_op("<", ident(state_var), num_lit(pivot_state, self.drbg, True)),
            then_block=Block(span=SYNTH_SPAN, statements=(left_stmt,)),
            elseif_branches=(),
            else_block=Block(span=SYNTH_SPAN, statements=(right_stmt,)),
        )
