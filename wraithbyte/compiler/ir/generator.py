from dataclasses import dataclass

from wraithbyte.compiler.analysis.types import WraithTypeInferencePass, normalize_luau_type
from wraithbyte.compiler.ast import (
    ASTNode,
    AssignStmt,
    BinaryExpr,
    Block,
    BoolLiteral,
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
    Identifier,
    IfElseExpr,
    IfStmt,
    IndexExpr,
    InterpolatedStringExpr,
    LocalAssignStmt,
    LocalFunctionStmt,
    MethodCallExpr,
    NilLiteral,
    NumberLiteral,
    NumericForStmt,
    Program,
    RepeatStmt,
    ReturnStmt,
    Stmt,
    StringLiteral,
    TableConstructorExpr,
    TypeAssertionExpr,
    TypeDeclStmt,
    UnaryExpr,
    VarargExpr,
    WhileStmt,
)
from wraithbyte.compiler.diagnostics import SourceSpan
from wraithbyte.compiler.ir.nodes import (
    IRBasicBlock,
    IRConstantKind,
    IRFunctionProto,
    IRInstruction,
    IRModule,
    IROp,
    IRScopeDesc,
    IRUpvalueDesc,
)
from wraithbyte.compiler.semantic import (
    BlockScope,
    FunctionScope,
    SemanticAnalysisResult,
    SymbolStorage,
)


BINARY_OP_MAP: dict[str, str] = {
    "+": "ADD",
    "-": "SUB",
    "*": "MUL",
    "/": "DIV",
    "//": "IDIV",
    "%": "MOD",
    "^": "POW",
    "..": "CONCAT",
    "==": "EQ",
    "~=": "NE",
    "<": "LT",
    "<=": "LE",
    ">": "GT",
    ">=": "GE",
}


UNARY_OP_MAP: dict[str, str] = {
    "-": "NEG",
    "not": "NOT",
    "#": "LEN",
}


@dataclass(frozen=True)
class ActiveScopeFrame:
    scope_id: int
    local_slots: tuple[int, ...]
    captured_slots: tuple[int, ...]


@dataclass(frozen=True)
class LoopContext:
    break_block_id: int
    continue_block_id: int
    break_scope_floor: int
    continue_scope_floor: int


class _FunctionBuilder:
    def __init__(
        self,
        func_scope: FunctionScope,
        num_params: int,
        span: SourceSpan,
    ) -> None:
        self.func_scope = func_scope
        self.num_params = num_params
        self.num_locals = len(func_scope.locals_list)
        self.num_temps = 0
        self.captured_set = {sym.slot for sym in func_scope.locals_list if sym.is_captured}

        scope_descs: list[IRScopeDesc] = []
        for bscope in func_scope.all_scopes:
            l_slots = tuple(sym.slot for sym in bscope.declared_locals)
            c_slots = tuple(sym.slot for sym in bscope.declared_locals if sym.is_captured)
            scope_descs.append(
                IRScopeDesc(
                    scope_id=bscope.scope_id,
                    parent_scope_id=bscope.parent.scope_id if bscope.parent is not None else None,
                    depth=bscope.depth,
                    local_slots=l_slots,
                    captured_slots=c_slots,
                )
            )

        init_slot_types: dict[int, str] = {}
        for sym in func_scope.locals_list:
            if sym.type_annotation and not sym.is_mutated:
                nt = normalize_luau_type(sym.type_annotation)
                if nt.value not in ("UNKNOWN", "DYNAMIC"):
                    init_slot_types[sym.slot] = nt.value
            elif sym.slot < num_params and sym.type_annotation:
                nt = normalize_luau_type(sym.type_annotation)
                if nt.value not in ("UNKNOWN", "DYNAMIC"):
                    init_slot_types[sym.slot] = nt.value

        self.proto = IRFunctionProto(
            func_id=func_scope.func_id,
            debug_name=func_scope.debug_name,
            num_params=num_params,
            is_vararg=func_scope.is_vararg,
            num_locals=self.num_locals,
            num_temps=0,
            captured_locals=tuple(sorted(self.captured_set)),
            upvalues=tuple(
                IRUpvalueDesc(
                    index=u.index,
                    name=u.name,
                    in_stack=u.in_stack,
                    parent_slot=u.parent_slot,
                )
                for u in func_scope.upvalues
            ),
            constants=[],
            child_protos=[],
            blocks=[],
            span=span,
            scopes=tuple(scope_descs),
            slot_types=init_slot_types,
            return_type=func_scope.return_type,
            vm_hint=func_scope.vm_hint,
        )
        self.loop_stack: list[LoopContext] = []
        self.active_scopes: list[ActiveScopeFrame] = []
        self.current_block = self.new_block("entry", scope_id=0)
        self.push_lexical_scope(func_scope.root_block)

    def push_lexical_scope(self, bscope: BlockScope | None) -> None:
        if bscope is None:
            return
        l_slots = tuple(sym.slot for sym in bscope.declared_locals)
        c_slots = tuple(sym.slot for sym in bscope.declared_locals if sym.is_captured)
        self.active_scopes.append(
            ActiveScopeFrame(
                scope_id=bscope.scope_id,
                local_slots=l_slots,
                captured_slots=c_slots,
            )
        )

    def pop_lexical_scope(self, span: SourceSpan, emit_close: bool = True) -> None:
        if not self.active_scopes:
            return
        frame = self.active_scopes.pop()
        if emit_close and frame.captured_slots and not self.current_block.is_terminated:
            self.emit(IROp.CLOSE_SCOPE, None, (frame.captured_slots,), span)

    def emit_unwind_scopes(self, floor_depth: int, span: SourceSpan) -> None:
        if self.current_block.is_terminated:
            return
        closing: list[int] = []
        for idx in range(len(self.active_scopes) - 1, floor_depth - 1, -1):
            closing.extend(self.active_scopes[idx].captured_slots)
        if closing:
            deduped = tuple(dict.fromkeys(closing))
            self.emit(IROp.CLOSE_SCOPE, None, (deduped,), span)

    def new_block(self, label_prefix: str, scope_id: int | None = None) -> IRBasicBlock:
        bid = len(self.proto.blocks)
        sid = scope_id if scope_id is not None else (self.active_scopes[-1].scope_id if self.active_scopes else 0)
        blk = IRBasicBlock(block_id=bid, label=f"{label_prefix}_{bid}", scope_id=sid)
        self.proto.blocks.append(blk)
        return blk

    def alloc_temp(self, count: int = 1) -> int:
        base = self.num_locals + self.num_temps
        self.num_temps += count
        self.proto.num_temps = self.num_temps
        return base

    def emit(
        self,
        op: IROp,
        dst: int | None,
        args: tuple,
        span: SourceSpan,
        type_hint: str = "ANY",
    ) -> None:
        if self.current_block.is_terminated:
            return
        self.current_block.instructions.append(
            IRInstruction(op=op, dst=dst, args=args, span=span, type_hint=type_hint)
        )
        if op == IROp.JUMP:
            target = args[0]
            self.current_block.successors.append(target)
        elif op == IROp.BRANCH:
            t_id, f_id = args[1], args[2]
            self.current_block.successors.extend([t_id, f_id])

    def finalize(self, span: SourceSpan) -> IRFunctionProto:
        if not self.current_block.is_terminated:
            self.emit_unwind_scopes(0, span)
            self.emit(IROp.RETURN, None, ((), False), span)
        while self.active_scopes:
            self.active_scopes.pop()
        for blk in self.proto.blocks:
            if not blk.is_terminated:
                blk.instructions.append(
                    IRInstruction(op=IROp.RETURN, dst=None, args=((), False), span=span)
                )
        for blk in self.proto.blocks:
            for succ_id in blk.successors:
                if 0 <= succ_id < len(self.proto.blocks):
                    succ_blk = self.proto.blocks[succ_id]
                    if blk.block_id not in succ_blk.predecessors:
                        succ_blk.predecessors.append(blk.block_id)
        return self.proto


class WraithIRGenerator:
    def __init__(self, semantic: SemanticAnalysisResult) -> None:
        self.sem = semantic
        self.functions_by_id: dict[int, IRFunctionProto] = {}

    def generate(self) -> IRModule:
        prog = self.sem.program
        top_fid = self.sem.node_to_func_id[id(prog)]
        top_scope = self.sem.function_scopes[top_fid]
        fb = _FunctionBuilder(top_scope, num_params=0, span=prog.span)
        self._lower_block(fb, prog.body, push_scope=False)
        top_proto = fb.finalize(prog.span)
        self.functions_by_id[top_fid] = top_proto

        ordered = [self.functions_by_id[fid] for fid in sorted(self.functions_by_id.keys())]
        module = IRModule(
            source_name=prog.source_name,
            source_sha256=prog.source_sha256,
            functions=ordered,
            entry_func_id=top_fid,
        )
        WraithTypeInferencePass().run_module(module)
        return module

    def _is_multret_expr(self, expr: Expr) -> bool:
        return isinstance(expr, (CallExpr, MethodCallExpr, VarargExpr))

    def _emit_read_local(self, fb: _FunctionBuilder, slot: int, dst: int, span: SourceSpan) -> int:
        if slot in fb.captured_set:
            fb.emit(IROp.GET_CELL, dst, (slot,), span)
            return dst
        if slot != dst:
            fb.emit(IROp.MOVE, dst, (slot,), span)
        return dst

    def _emit_write_local(
        self,
        fb: _FunctionBuilder,
        slot: int,
        src: int,
        span: SourceSpan,
        is_init: bool = False,
    ) -> None:
        if slot in fb.captured_set:
            if is_init:
                if src != slot:
                    fb.emit(IROp.MOVE, slot, (src,), span)
                fb.emit(IROp.BOX_CELL, None, (slot,), span)
            else:
                fb.emit(IROp.SET_CELL, None, (slot, src), span)
        else:
            if src != slot:
                fb.emit(IROp.MOVE, slot, (src,), span)

    def _lower_child_function(
        self,
        parent_fb: _FunctionBuilder,
        node: ASTNode,
        params: tuple[str, ...],
        body: Block,
        span: SourceSpan,
    ) -> int:
        child_fid = self.sem.node_to_func_id[id(node)]
        child_scope = self.sem.function_scopes[child_fid]
        if child_fid not in parent_fb.proto.child_protos:
            parent_fb.proto.child_protos.append(child_fid)

        child_fb = _FunctionBuilder(child_scope, num_params=len(params), span=span)
        param_syms = self.sem.decl_symbols.get(id(body), [])
        for sym in param_syms:
            if sym.slot in child_fb.captured_set:
                child_fb.emit(IROp.BOX_CELL, None, (sym.slot,), span)

        self._lower_block(child_fb, body, push_scope=False)
        child_proto = child_fb.finalize(span)
        self.functions_by_id[child_fid] = child_proto
        return child_fid

    def _lower_block(self, fb: _FunctionBuilder, block: Block, push_scope: bool = True) -> None:
        bscope = self.sem.node_to_scope.get(id(block)) if push_scope else None
        if push_scope and bscope is not None:
            fb.push_lexical_scope(bscope)
        for stmt in block.statements:
            if fb.current_block.is_terminated:
                break
            self._lower_stmt(fb, stmt)
        if push_scope and bscope is not None:
            fb.pop_lexical_scope(block.span, emit_close=True)

    def _lower_stmt(self, fb: _FunctionBuilder, stmt: Stmt) -> None:
        if isinstance(stmt, LocalAssignStmt):
            syms = self.sem.decl_symbols[id(stmt)]
            val_slots = self._eval_expr_list_to_count(fb, stmt.values, len(syms), stmt.span)
            for sym, v_slot in zip(syms, val_slots):
                self._emit_write_local(fb, sym.slot, v_slot, stmt.span, is_init=True)
            return

        if isinstance(stmt, LocalFunctionStmt):
            sym = self.sem.decl_symbols[id(stmt)][0]
            nil_k = fb.proto.add_constant(IRConstantKind.NIL)
            fb.emit(IROp.LOAD_CONST, sym.slot, (nil_k,), stmt.span, type_hint="NIL")
            if sym.slot in fb.captured_set:
                fb.emit(IROp.BOX_CELL, None, (sym.slot,), stmt.span)
            child_fid = self._lower_child_function(fb, stmt, stmt.params, stmt.body, stmt.span)
            clos_tmp = fb.alloc_temp()
            fb.emit(IROp.CLOSURE, clos_tmp, (child_fid,), stmt.span, type_hint="CLOSURE")
            self._emit_write_local(fb, sym.slot, clos_tmp, stmt.span, is_init=False)
            return

        if isinstance(stmt, FunctionDeclStmt):
            extra_params = ("self",) if stmt.method_name is not None else ()
            full_params = extra_params + stmt.params
            child_fid = self._lower_child_function(fb, stmt, full_params, stmt.body, stmt.span)
            clos_tmp = fb.alloc_temp()
            fb.emit(IROp.CLOSURE, clos_tmp, (child_fid,), stmt.span, type_hint="CLOSURE")

            resolved = self.sem.ident_resolutions[id(stmt)]
            if not stmt.field_chain and stmt.method_name is None:
                self._store_resolved_symbol(fb, resolved, clos_tmp, stmt.span)
            else:
                base_tmp = fb.alloc_temp()
                self._load_resolved_symbol(fb, resolved, base_tmp, stmt.span)
                chain = list(stmt.field_chain)
                if stmt.method_name is not None:
                    chain.append(stmt.method_name)
                for field_name in chain[:-1]:
                    k_idx = fb.proto.add_constant(IRConstantKind.STRING, field_name)
                    k_tmp = fb.alloc_temp()
                    fb.emit(IROp.LOAD_CONST, k_tmp, (k_idx,), stmt.span, type_hint="STR")
                    next_tmp = fb.alloc_temp()
                    fb.emit(IROp.GET_TABLE, next_tmp, (base_tmp, k_tmp), stmt.span)
                    base_tmp = next_tmp
                last_k = fb.proto.add_constant(IRConstantKind.STRING, chain[-1])
                last_k_tmp = fb.alloc_temp()
                fb.emit(IROp.LOAD_CONST, last_k_tmp, (last_k,), stmt.span, type_hint="STR")
                fb.emit(IROp.SET_TABLE, None, (base_tmp, last_k_tmp, clos_tmp), stmt.span)
            return

        if isinstance(stmt, AssignStmt):
            prepared_targets = [self._prepare_lvalue(fb, t) for t in stmt.targets]
            val_slots = self._eval_expr_list_to_count(fb, stmt.values, len(stmt.targets), stmt.span)
            for prep, v_slot in zip(prepared_targets, val_slots):
                self._commit_lvalue(fb, prep, v_slot, stmt.span)
            return

        if isinstance(stmt, CompoundAssignStmt):
            prep = self._prepare_lvalue(fb, stmt.target)
            cur_val = self._read_prepared_lvalue(fb, prep, stmt.span)
            rhs_val = self._lower_expr(fb, stmt.value)
            res_tmp = fb.alloc_temp()
            bin_code = BINARY_OP_MAP[stmt.op]
            fb.emit(IROp.BINARY_OP, res_tmp, (bin_code, cur_val, rhs_val), stmt.span)
            self._commit_lvalue(fb, prep, res_tmp, stmt.span)
            return

        if isinstance(stmt, CallStmt):
            self._lower_call(fb, stmt.call, num_results=0)
            return

        if isinstance(stmt, DoStmt):
            self._lower_block(fb, stmt.body, push_scope=True)
            return

        if isinstance(stmt, IfStmt):
            self._lower_if_stmt(fb, stmt)
            return

        if isinstance(stmt, WhileStmt):
            self._lower_while_stmt(fb, stmt)
            return

        if isinstance(stmt, RepeatStmt):
            self._lower_repeat_stmt(fb, stmt)
            return

        if isinstance(stmt, NumericForStmt):
            self._lower_numeric_for_stmt(fb, stmt)
            return

        if isinstance(stmt, GenericForStmt):
            self._lower_generic_for_stmt(fb, stmt)
            return

        if isinstance(stmt, ReturnStmt):
            ret_slots, last_multret = self._eval_arg_or_ret_list(fb, stmt.values)
            fb.emit_unwind_scopes(0, stmt.span)
            fb.emit(IROp.RETURN, None, (tuple(ret_slots), last_multret), stmt.span)
            return

        if isinstance(stmt, BreakStmt):
            ctx = fb.loop_stack[-1]
            fb.emit_unwind_scopes(ctx.break_scope_floor, stmt.span)
            fb.emit(IROp.JUMP, None, (ctx.break_block_id,), stmt.span)
            return

        if isinstance(stmt, ContinueStmt):
            ctx = fb.loop_stack[-1]
            fb.emit_unwind_scopes(ctx.continue_scope_floor, stmt.span)
            fb.emit(IROp.JUMP, None, (ctx.continue_block_id,), stmt.span)
            return

        if isinstance(stmt, TypeDeclStmt):
            return

    def _prepare_lvalue(self, fb: _FunctionBuilder, target: Expr) -> tuple:
        if isinstance(target, Identifier):
            resolved = self.sem.ident_resolutions[id(target)]
            return ("IDENT", resolved)
        if isinstance(target, FieldExpr):
            tbl_slot = self._lower_expr(fb, target.table)
            k_idx = fb.proto.add_constant(IRConstantKind.STRING, target.field)
            k_slot = fb.alloc_temp()
            fb.emit(IROp.LOAD_CONST, k_slot, (k_idx,), target.span, type_hint="STR")
            return ("TABLE", tbl_slot, k_slot)
        if isinstance(target, IndexExpr):
            tbl_slot = self._lower_expr(fb, target.table)
            k_slot = self._lower_expr(fb, target.key)
            return ("TABLE", tbl_slot, k_slot)
        raise ValueError(f"Unsupported assignment target: {target}")

    def _read_prepared_lvalue(self, fb: _FunctionBuilder, prep: tuple, span: SourceSpan) -> int:
        kind = prep[0]
        dst = fb.alloc_temp()
        if kind == "IDENT":
            resolved = prep[1]
            self._load_resolved_symbol(fb, resolved, dst, span)
            return dst
        _, tbl_slot, k_slot = prep
        fb.emit(IROp.GET_TABLE, dst, (tbl_slot, k_slot), span)
        return dst

    def _commit_lvalue(self, fb: _FunctionBuilder, prep: tuple, val_slot: int, span: SourceSpan) -> None:
        kind = prep[0]
        if kind == "IDENT":
            resolved = prep[1]
            self._store_resolved_symbol(fb, resolved, val_slot, span)
            return
        _, tbl_slot, k_slot = prep
        fb.emit(IROp.SET_TABLE, None, (tbl_slot, k_slot, val_slot), span)

    def _load_resolved_symbol(self, fb: _FunctionBuilder, resolved, dst: int, span: SourceSpan) -> None:
        if resolved.storage == SymbolStorage.LOCAL:
            self._emit_read_local(fb, resolved.index, dst, span)
        elif resolved.storage == SymbolStorage.UPVALUE:
            fb.emit(IROp.GET_UPVAL, dst, (resolved.index,), span)
        else:
            k_idx = fb.proto.add_constant(IRConstantKind.STRING, resolved.name)
            fb.emit(IROp.GET_GLOBAL, dst, (k_idx,), span)

    def _store_resolved_symbol(self, fb: _FunctionBuilder, resolved, src: int, span: SourceSpan) -> None:
        if resolved.storage == SymbolStorage.LOCAL:
            self._emit_write_local(fb, resolved.index, src, span, is_init=False)
        elif resolved.storage == SymbolStorage.UPVALUE:
            fb.emit(IROp.SET_UPVAL, None, (resolved.index, src), span)
        else:
            k_idx = fb.proto.add_constant(IRConstantKind.STRING, resolved.name)
            fb.emit(IROp.SET_GLOBAL, None, (k_idx, src), span)

    def _eval_expr_list_to_count(
        self,
        fb: _FunctionBuilder,
        exprs: tuple[Expr, ...],
        target_count: int,
        span: SourceSpan,
    ) -> list[int]:
        if target_count <= 0:
            for e in exprs:
                self._lower_expr(fb, e)
            return []

        if not exprs:
            nil_k = fb.proto.add_constant(IRConstantKind.NIL)
            out: list[int] = []
            for _ in range(target_count):
                t = fb.alloc_temp()
                fb.emit(IROp.LOAD_CONST, t, (nil_k,), span, type_hint="NIL")
                out.append(t)
            return out

        slots: list[int] = []
        for idx, e in enumerate(exprs):
            is_last = idx == len(exprs) - 1
            if is_last and self._is_multret_expr(e) and target_count >= len(exprs):
                needed = target_count - len(slots)
                if isinstance(e, (CallExpr, MethodCallExpr)):
                    base = self._lower_call(fb, e, num_results=needed)
                    slots.extend(base + i for i in range(needed))
                elif isinstance(e, VarargExpr):
                    base = fb.alloc_temp(needed)
                    fb.emit(IROp.VARARG, base, (needed,), e.span)
                    slots.extend(base + i for i in range(needed))
            else:
                s = self._lower_expr(fb, e)
                if len(slots) < target_count:
                    slots.append(s)

        if len(slots) < target_count:
            nil_k = fb.proto.add_constant(IRConstantKind.NIL)
            while len(slots) < target_count:
                t = fb.alloc_temp()
                fb.emit(IROp.LOAD_CONST, t, (nil_k,), span, type_hint="NIL")
                slots.append(t)
        return slots[:target_count]

    def _eval_arg_or_ret_list(
        self,
        fb: _FunctionBuilder,
        exprs: tuple[Expr, ...],
    ) -> tuple[list[int], bool]:
        if not exprs:
            return [], False
        slots: list[int] = []
        last_multret = False
        for idx, e in enumerate(exprs):
            is_last = idx == len(exprs) - 1
            if is_last and self._is_multret_expr(e):
                last_multret = True
                if isinstance(e, (CallExpr, MethodCallExpr)):
                    t = self._lower_call(fb, e, num_results=-1)
                    slots.append(t)
                elif isinstance(e, VarargExpr):
                    t = fb.alloc_temp()
                    fb.emit(IROp.VARARG, t, (-1,), e.span)
                    slots.append(t)
            else:
                slots.append(self._lower_expr(fb, e))
        return slots, last_multret

    def _lower_if_stmt(self, fb: _FunctionBuilder, stmt: IfStmt) -> None:
        end_blk = fb.new_block("if_end")
        branches = [(stmt.condition, stmt.then_block)] + [
            (b.condition, b.body) for b in stmt.elseif_branches
        ]
        for idx, (cond_expr, body_blk) in enumerate(branches):
            cond_slot = self._lower_expr(fb, cond_expr)
            then_ir_blk = fb.new_block(f"if_then_{idx}")
            has_next = (idx < len(branches) - 1) or (stmt.else_block is not None)
            next_ir_blk = fb.new_block(f"if_next_{idx}") if has_next else end_blk
            fb.emit(
                IROp.BRANCH,
                None,
                (cond_slot, then_ir_blk.block_id, next_ir_blk.block_id),
                cond_expr.span,
            )
            fb.current_block = then_ir_blk
            self._lower_block(fb, body_blk, push_scope=True)
            if not fb.current_block.is_terminated:
                fb.emit(IROp.JUMP, None, (end_blk.block_id,), body_blk.span)
            fb.current_block = next_ir_blk

        if stmt.else_block is not None:
            self._lower_block(fb, stmt.else_block, push_scope=True)
            if not fb.current_block.is_terminated:
                fb.emit(IROp.JUMP, None, (end_blk.block_id,), stmt.else_block.span)
            fb.current_block = end_blk

    def _lower_while_stmt(self, fb: _FunctionBuilder, stmt: WhileStmt) -> None:
        cond_blk = fb.new_block("while_cond")
        body_blk = fb.new_block("while_body")
        exit_blk = fb.new_block("while_exit")

        fb.emit(IROp.JUMP, None, (cond_blk.block_id,), stmt.span)
        fb.current_block = cond_blk
        cond_slot = self._lower_expr(fb, stmt.condition)
        fb.emit(
            IROp.BRANCH,
            None,
            (cond_slot, body_blk.block_id, exit_blk.block_id),
            stmt.condition.span,
        )

        fb.current_block = body_blk
        outer_floor = len(fb.active_scopes)
        fb.loop_stack.append(
            LoopContext(
                break_block_id=exit_blk.block_id,
                continue_block_id=cond_blk.block_id,
                break_scope_floor=outer_floor,
                continue_scope_floor=outer_floor,
            )
        )
        self._lower_block(fb, stmt.body, push_scope=True)
        fb.loop_stack.pop()
        if not fb.current_block.is_terminated:
            fb.emit(IROp.JUMP, None, (cond_blk.block_id,), stmt.body.span)

        fb.current_block = exit_blk

    def _lower_repeat_stmt(self, fb: _FunctionBuilder, stmt: RepeatStmt) -> None:
        body_blk = fb.new_block("repeat_body")
        cond_blk = fb.new_block("repeat_cond")
        exit_blk = fb.new_block("repeat_exit")

        fb.emit(IROp.JUMP, None, (body_blk.block_id,), stmt.span)
        fb.current_block = body_blk
        outer_floor = len(fb.active_scopes)
        rep_scope = self.sem.node_to_scope.get(id(stmt))
        fb.push_lexical_scope(rep_scope)
        body_floor = len(fb.active_scopes)

        fb.loop_stack.append(
            LoopContext(
                break_block_id=exit_blk.block_id,
                continue_block_id=cond_blk.block_id,
                break_scope_floor=outer_floor,
                continue_scope_floor=body_floor,
            )
        )
        for s in stmt.body.statements:
            if fb.current_block.is_terminated:
                break
            self._lower_stmt(fb, s)
        fb.loop_stack.pop()
        if not fb.current_block.is_terminated:
            fb.emit(IROp.JUMP, None, (cond_blk.block_id,), stmt.body.span)

        fb.current_block = cond_blk
        cond_slot = self._lower_expr(fb, stmt.condition)
        fb.pop_lexical_scope(stmt.condition.span, emit_close=True)
        fb.emit(
            IROp.BRANCH,
            None,
            (cond_slot, exit_blk.block_id, body_blk.block_id),
            stmt.condition.span,
        )
        fb.current_block = exit_blk

    def _lower_numeric_for_stmt(self, fb: _FunctionBuilder, stmt: NumericForStmt) -> None:
        loop_sym = self.sem.decl_symbols[id(stmt)][0]
        idx_slot = fb.alloc_temp()
        limit_slot = fb.alloc_temp()
        step_slot = fb.alloc_temp()
        zero_slot = fb.alloc_temp()

        s_val = self._lower_expr(fb, stmt.start_expr)
        fb.emit(IROp.MOVE, idx_slot, (s_val,), stmt.start_expr.span, type_hint="NUM")
        l_val = self._lower_expr(fb, stmt.limit_expr)
        fb.emit(IROp.MOVE, limit_slot, (l_val,), stmt.limit_expr.span, type_hint="NUM")

        if stmt.step_expr is not None:
            st_val = self._lower_expr(fb, stmt.step_expr)
            fb.emit(IROp.MOVE, step_slot, (st_val,), stmt.step_expr.span, type_hint="NUM")
        else:
            one_k = fb.proto.add_constant(IRConstantKind.NUMBER, 1.0)
            fb.emit(IROp.LOAD_CONST, step_slot, (one_k,), stmt.span, type_hint="NUM")

        zero_k = fb.proto.add_constant(IRConstantKind.NUMBER, 0.0)
        fb.emit(IROp.LOAD_CONST, zero_slot, (zero_k,), stmt.span, type_hint="NUM")

        cond_blk = fb.new_block("for_cond")
        pos_step_blk = fb.new_block("for_pos_step")
        neg_step_blk = fb.new_block("for_neg_step")
        body_blk = fb.new_block("for_body")
        step_blk = fb.new_block("for_step")
        exit_blk = fb.new_block("for_exit")

        fb.emit(IROp.JUMP, None, (cond_blk.block_id,), stmt.span)
        fb.current_block = cond_blk
        step_pos_cond = fb.alloc_temp()
        fb.emit(IROp.BINARY_OP, step_pos_cond, ("GT", step_slot, zero_slot), stmt.span, type_hint="NUM")
        fb.emit(
            IROp.BRANCH,
            None,
            (step_pos_cond, pos_step_blk.block_id, neg_step_blk.block_id),
            stmt.span,
        )

        fb.current_block = pos_step_blk
        le_cond = fb.alloc_temp()
        fb.emit(IROp.BINARY_OP, le_cond, ("LE", idx_slot, limit_slot), stmt.span, type_hint="NUM")
        fb.emit(IROp.BRANCH, None, (le_cond, body_blk.block_id, exit_blk.block_id), stmt.span)

        fb.current_block = neg_step_blk
        ge_cond = fb.alloc_temp()
        fb.emit(IROp.BINARY_OP, ge_cond, ("GE", idx_slot, limit_slot), stmt.span, type_hint="NUM")
        fb.emit(IROp.BRANCH, None, (ge_cond, body_blk.block_id, exit_blk.block_id), stmt.span)

        fb.current_block = body_blk
        outer_floor = len(fb.active_scopes)
        for_scope = self.sem.node_to_scope.get(id(stmt))
        fb.push_lexical_scope(for_scope)
        self._emit_write_local(fb, loop_sym.slot, idx_slot, stmt.span, is_init=True)
        fb.loop_stack.append(
            LoopContext(
                break_block_id=exit_blk.block_id,
                continue_block_id=step_blk.block_id,
                break_scope_floor=outer_floor,
                continue_scope_floor=outer_floor,
            )
        )
        self._lower_block(fb, stmt.body, push_scope=False)
        fb.loop_stack.pop()
        fb.pop_lexical_scope(stmt.body.span, emit_close=True)
        if not fb.current_block.is_terminated:
            fb.emit(IROp.JUMP, None, (step_blk.block_id,), stmt.body.span)

        fb.current_block = step_blk
        fb.emit(IROp.BINARY_OP, idx_slot, ("ADD", idx_slot, step_slot), stmt.span, type_hint="NUM")
        fb.emit(IROp.JUMP, None, (cond_blk.block_id,), stmt.span)

        fb.current_block = exit_blk

    def _lower_generic_for_stmt(self, fb: _FunctionBuilder, stmt: GenericForStmt) -> None:
        loop_syms = self.sem.decl_symbols[id(stmt)]
        init_slots = self._eval_expr_list_to_count(fb, stmt.iter_exprs, 3, stmt.span)
        iter_base = fb.alloc_temp(3)
        fb.emit(
            IROp.PREP_ITER,
            iter_base,
            (init_slots[0], init_slots[1], init_slots[2]),
            stmt.span,
        )
        fn_slot = iter_base
        state_slot = iter_base + 1
        ctrl_slot = iter_base + 2

        cond_blk = fb.new_block("gfor_cond")
        body_blk = fb.new_block("gfor_body")
        exit_blk = fb.new_block("gfor_exit")

        fb.emit(IROp.JUMP, None, (cond_blk.block_id,), stmt.span)
        fb.current_block = cond_blk

        num_vars = len(loop_syms)
        res_base = fb.alloc_temp(num_vars)
        fb.emit(
            IROp.CALL,
            res_base,
            (fn_slot, (state_slot, ctrl_slot), False, num_vars),
            stmt.span,
        )
        nil_k = fb.proto.add_constant(IRConstantKind.NIL)
        nil_tmp = fb.alloc_temp()
        fb.emit(IROp.LOAD_CONST, nil_tmp, (nil_k,), stmt.span, type_hint="NIL")
        not_nil_tmp = fb.alloc_temp()
        fb.emit(IROp.BINARY_OP, not_nil_tmp, ("NE", res_base, nil_tmp), stmt.span)
        fb.emit(
            IROp.BRANCH,
            None,
            (not_nil_tmp, body_blk.block_id, exit_blk.block_id),
            stmt.span,
        )

        fb.current_block = body_blk
        outer_floor = len(fb.active_scopes)
        gfor_scope = self.sem.node_to_scope.get(id(stmt))
        fb.push_lexical_scope(gfor_scope)
        fb.emit(IROp.MOVE, ctrl_slot, (res_base,), stmt.span)
        for idx, sym in enumerate(loop_syms):
            self._emit_write_local(fb, sym.slot, res_base + idx, stmt.span, is_init=True)

        fb.loop_stack.append(
            LoopContext(
                break_block_id=exit_blk.block_id,
                continue_block_id=cond_blk.block_id,
                break_scope_floor=outer_floor,
                continue_scope_floor=outer_floor,
            )
        )
        self._lower_block(fb, stmt.body, push_scope=False)
        fb.loop_stack.pop()
        fb.pop_lexical_scope(stmt.body.span, emit_close=True)
        if not fb.current_block.is_terminated:
            fb.emit(IROp.JUMP, None, (cond_blk.block_id,), stmt.body.span)

        fb.current_block = exit_blk

    def _lower_expr(self, fb: _FunctionBuilder, expr: Expr) -> int:
        if isinstance(expr, NilLiteral):
            k = fb.proto.add_constant(IRConstantKind.NIL)
            dst = fb.alloc_temp()
            fb.emit(IROp.LOAD_CONST, dst, (k,), expr.span, type_hint="NIL")
            return dst

        if isinstance(expr, BoolLiteral):
            k = fb.proto.add_constant(IRConstantKind.BOOL, expr.value)
            dst = fb.alloc_temp()
            fb.emit(IROp.LOAD_CONST, dst, (k,), expr.span, type_hint="BOOL")
            return dst

        if isinstance(expr, NumberLiteral):
            k = fb.proto.add_constant(IRConstantKind.NUMBER, expr.value)
            dst = fb.alloc_temp()
            fb.emit(IROp.LOAD_CONST, dst, (k,), expr.span, type_hint="NUM")
            return dst

        if isinstance(expr, StringLiteral):
            k = fb.proto.add_constant(IRConstantKind.STRING, expr.value)
            dst = fb.alloc_temp()
            fb.emit(IROp.LOAD_CONST, dst, (k,), expr.span, type_hint="STR")
            return dst

        if isinstance(expr, VarargExpr):
            dst = fb.alloc_temp()
            fb.emit(IROp.VARARG, dst, (1,), expr.span)
            return dst

        if isinstance(expr, Identifier):
            resolved = self.sem.ident_resolutions[id(expr)]
            dst = fb.alloc_temp()
            self._load_resolved_symbol(fb, resolved, dst, expr.span)
            return dst

        if isinstance(expr, TypeAssertionExpr):
            inner_slot = self._lower_expr(fb, expr.expr)
            nt = normalize_luau_type(expr.type_repr)
            if nt.value in ("NUMBER", "STRING", "BOOL"):
                hint_code = "NUM" if nt.value == "NUMBER" else ("STR" if nt.value == "STRING" else "BOOL")
                dst = fb.alloc_temp()
                fb.emit(IROp.MOVE, dst, (inner_slot,), expr.span, type_hint=hint_code)
                return dst
            return inner_slot

        if isinstance(expr, UnaryExpr):
            if expr.op == "()":
                return self._lower_expr(fb, expr.operand)
            op_slot = self._lower_expr(fb, expr.operand)
            dst = fb.alloc_temp()
            fb.emit(IROp.UNARY_OP, dst, (UNARY_OP_MAP[expr.op], op_slot), expr.span)
            return dst

        if isinstance(expr, BinaryExpr):
            if expr.op in ("and", "or"):
                return self._lower_short_circuit(fb, expr)
            lhs = self._lower_expr(fb, expr.left)
            rhs = self._lower_expr(fb, expr.right)
            dst = fb.alloc_temp()
            fb.emit(IROp.BINARY_OP, dst, (BINARY_OP_MAP[expr.op], lhs, rhs), expr.span)
            return dst

        if isinstance(expr, IfElseExpr):
            return self._lower_if_else_expr(fb, expr)

        if isinstance(expr, InterpolatedStringExpr):
            return self._lower_interpolated_string(fb, expr)

        if isinstance(expr, FieldExpr):
            tbl = self._lower_expr(fb, expr.table)
            k = fb.proto.add_constant(IRConstantKind.STRING, expr.field)
            k_slot = fb.alloc_temp()
            fb.emit(IROp.LOAD_CONST, k_slot, (k,), expr.span, type_hint="STR")
            dst = fb.alloc_temp()
            fb.emit(IROp.GET_TABLE, dst, (tbl, k_slot), expr.span)
            return dst

        if isinstance(expr, IndexExpr):
            tbl = self._lower_expr(fb, expr.table)
            key = self._lower_expr(fb, expr.key)
            dst = fb.alloc_temp()
            fb.emit(IROp.GET_TABLE, dst, (tbl, key), expr.span)
            return dst

        if isinstance(expr, (CallExpr, MethodCallExpr)):
            return self._lower_call(fb, expr, num_results=1)

        if isinstance(expr, TableConstructorExpr):
            return self._lower_table_constructor(fb, expr)

        if isinstance(expr, FunctionExpr):
            child_fid = self._lower_child_function(fb, expr, expr.params, expr.body, expr.span)
            dst = fb.alloc_temp()
            fb.emit(IROp.CLOSURE, dst, (child_fid,), expr.span, type_hint="CLOSURE")
            return dst

        raise ValueError(f"Unsupported expression node: {expr}")

    def _lower_short_circuit(self, fb: _FunctionBuilder, expr: BinaryExpr) -> int:
        res_slot = fb.alloc_temp()
        lhs_slot = self._lower_expr(fb, expr.left)
        fb.emit(IROp.MOVE, res_slot, (lhs_slot,), expr.left.span)

        rhs_blk = fb.new_block(f"{expr.op}_rhs")
        merge_blk = fb.new_block(f"{expr.op}_merge")

        if expr.op == "and":
            fb.emit(IROp.BRANCH, None, (res_slot, rhs_blk.block_id, merge_blk.block_id), expr.span)
        else:
            fb.emit(IROp.BRANCH, None, (res_slot, merge_blk.block_id, rhs_blk.block_id), expr.span)

        fb.current_block = rhs_blk
        rhs_slot = self._lower_expr(fb, expr.right)
        fb.emit(IROp.MOVE, res_slot, (rhs_slot,), expr.right.span)
        fb.emit(IROp.JUMP, None, (merge_blk.block_id,), expr.right.span)

        fb.current_block = merge_blk
        return res_slot

    def _lower_if_else_expr(self, fb: _FunctionBuilder, expr: IfElseExpr) -> int:
        res_slot = fb.alloc_temp()
        merge_blk = fb.new_block("ifelse_merge")
        branches = [(expr.condition, expr.then_expr)] + [
            (b.condition, b.value) for b in expr.elseif_branches
        ]
        for idx, (c_expr, v_expr) in enumerate(branches):
            c_slot = self._lower_expr(fb, c_expr)
            then_blk = fb.new_block(f"ifelse_then_{idx}")
            next_blk = fb.new_block(f"ifelse_next_{idx}")
            fb.emit(IROp.BRANCH, None, (c_slot, then_blk.block_id, next_blk.block_id), c_expr.span)

            fb.current_block = then_blk
            v_slot = self._lower_expr(fb, v_expr)
            fb.emit(IROp.MOVE, res_slot, (v_slot,), v_expr.span)
            fb.emit(IROp.JUMP, None, (merge_blk.block_id,), v_expr.span)

            fb.current_block = next_blk

        else_val = self._lower_expr(fb, expr.else_expr)
        fb.emit(IROp.MOVE, res_slot, (else_val,), expr.else_expr.span)
        fb.emit(IROp.JUMP, None, (merge_blk.block_id,), expr.else_expr.span)

        fb.current_block = merge_blk
        return res_slot

    def _lower_interpolated_string(self, fb: _FunctionBuilder, expr: InterpolatedStringExpr) -> int:
        tostring_k = fb.proto.add_constant(IRConstantKind.STRING, "tostring")
        tostring_fn = fb.alloc_temp()
        fb.emit(IROp.GET_GLOBAL, tostring_fn, (tostring_k,), expr.span)

        first_k = fb.proto.add_constant(IRConstantKind.STRING, expr.segments[0])
        acc = fb.alloc_temp()
        fb.emit(IROp.LOAD_CONST, acc, (first_k,), expr.span, type_hint="STR")

        for idx, sub_expr in enumerate(expr.expressions):
            val_slot = self._lower_expr(fb, sub_expr)
            str_slot = fb.alloc_temp()
            fb.emit(IROp.CALL, str_slot, (tostring_fn, (val_slot,), False, 1), sub_expr.span, type_hint="STR")
            next_acc = fb.alloc_temp()
            fb.emit(IROp.BINARY_OP, next_acc, ("CONCAT", acc, str_slot), sub_expr.span, type_hint="STR")
            acc = next_acc

            seg_str = expr.segments[idx + 1]
            if seg_str:
                seg_k = fb.proto.add_constant(IRConstantKind.STRING, seg_str)
                seg_slot = fb.alloc_temp()
                fb.emit(IROp.LOAD_CONST, seg_slot, (seg_k,), expr.span, type_hint="STR")
                next_acc2 = fb.alloc_temp()
                fb.emit(IROp.BINARY_OP, next_acc2, ("CONCAT", acc, seg_slot), expr.span, type_hint="STR")
                acc = next_acc2

        return acc

    def _lower_call(
        self,
        fb: _FunctionBuilder,
        expr: CallExpr | MethodCallExpr,
        num_results: int,
    ) -> int:
        if isinstance(expr, CallExpr):
            fn_slot = self._lower_expr(fb, expr.callee)
            arg_slots, last_multret = self._eval_arg_or_ret_list(fb, expr.args)
        else:
            recv_slot = self._lower_expr(fb, expr.receiver)
            m_k = fb.proto.add_constant(IRConstantKind.STRING, expr.method)
            m_k_slot = fb.alloc_temp()
            fb.emit(IROp.LOAD_CONST, m_k_slot, (m_k,), expr.span, type_hint="STR")
            fn_slot = fb.alloc_temp()
            fb.emit(IROp.GET_TABLE, fn_slot, (recv_slot, m_k_slot), expr.span)
            rest_slots, last_multret = self._eval_arg_or_ret_list(fb, expr.args)
            arg_slots = [recv_slot, *rest_slots]

        alloc_count = max(1, num_results)
        dst_base = fb.alloc_temp(alloc_count)
        fb.emit(
            IROp.CALL,
            dst_base,
            (fn_slot, tuple(arg_slots), last_multret, num_results),
            expr.span,
        )
        return dst_base

    def _lower_table_constructor(self, fb: _FunctionBuilder, expr: TableConstructorExpr) -> int:
        arr_hint = sum(1 for f in expr.fields if f.key is None)
        hash_hint = len(expr.fields) - arr_hint
        tbl_slot = fb.alloc_temp()
        fb.emit(IROp.NEW_TABLE, tbl_slot, (arr_hint, hash_hint), expr.span, type_hint="TABLE")

        arr_idx = 1
        for idx, field in enumerate(expr.fields):
            is_last = idx == len(expr.fields) - 1
            if field.key is not None:
                k_slot = self._lower_expr(fb, field.key)
                v_slot = self._lower_expr(fb, field.value)
                fb.emit(IROp.SET_TABLE, None, (tbl_slot, k_slot, v_slot), field.span)
            else:
                if is_last and self._is_multret_expr(field.value):
                    if isinstance(field.value, (CallExpr, MethodCallExpr)):
                        tup_slot = self._lower_call(fb, field.value, num_results=-1)
                    else:
                        tup_slot = fb.alloc_temp()
                        fb.emit(IROp.VARARG, tup_slot, (-1,), field.value.span)
                    fb.emit(IROp.APPEND_ARRAY, None, (tbl_slot, arr_idx, tup_slot, True), field.span)
                else:
                    v_slot = self._lower_expr(fb, field.value)
                    fb.emit(IROp.APPEND_ARRAY, None, (tbl_slot, arr_idx, v_slot, False), field.span)
                    arr_idx += 1

        return tbl_slot
