from dataclasses import dataclass, field
import hashlib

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
    IfBranch,
    IfElseExpr,
    IfElseExprBranch,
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
    TableField,
    TypeAssertionExpr,
    TypeDeclStmt,
    UnaryExpr,
    VarargExpr,
    WhileStmt,
)
from wraithbyte.compiler.renamer.naming import (
    IdentifierNameGenerator,
    LUAU_RESERVED_WORDS,
    RenamingStyle,
)
from wraithbyte.diversification import WraithDRBG


@dataclass
class RenamerBinding:
    binding_id: int
    original_name: str
    scope_id: int
    func_id: int
    is_parameter: bool
    is_implicit_self: bool
    is_captured_upvalue: bool = False
    assigned_name: str = ""
    color_id: int = -1


@dataclass
class LexicalScopeNode:
    scope_id: int
    func_id: int
    parent: "LexicalScopeNode | None"
    children: list["LexicalScopeNode"] = field(default_factory=list)
    bindings_by_name: dict[str, RenamerBinding] = field(default_factory=dict)
    ordered_bindings: list[RenamerBinding] = field(default_factory=list)
    referenced_globals: set[str] = field(default_factory=set)
    visible_bindings_at_end: set[int] = field(default_factory=set)


@dataclass(frozen=True)
class SymbolMapEntry:
    binding_id: int
    original_name: str
    obfuscated_name: str
    func_id: int
    scope_id: int
    color_id: int
    is_parameter: bool
    is_captured_upvalue: bool


@dataclass(frozen=True)
class RenamerResult:
    renamed_program: Program
    symbol_map: tuple[SymbolMapEntry, ...]
    observed_globals: tuple[str, ...]
    total_bindings_renamed: int
    unique_names_emitted: int
    reuse_ratio: float


class ScopeAwareRenamer:
    def __init__(
        self,
        style: RenamingStyle = RenamingStyle.MANGLED_COMPACT,
        seed: int | str | bytes = b"\x7a\x91\x3c\x84\xd2\x0f\x55\xe1\x4b\x89\x12\x67\xa4\xc8\x30\xfe",
        enable_slot_reuse: bool = True,
        preserve_names: set[str] | None = None,
    ) -> None:
        self.style = style
        if isinstance(seed, int):
            raw_seed = seed.to_bytes(16, "little", signed=True)
        elif isinstance(seed, str):
            raw_seed = seed.encode("utf-8")
        else:
            raw_seed = bytes(seed)
        self.seed_bytes = hashlib.sha256(raw_seed).digest()
        self.enable_slot_reuse = enable_slot_reuse
        self.preserve_names = set(preserve_names) if preserve_names else set()

        self._bindings: list[RenamerBinding] = []
        self._scopes: list[LexicalScopeNode] = []
        self._ident_to_binding: dict[int, RenamerBinding] = {}
        self._decl_to_bindings: dict[int, list[RenamerBinding]] = {}
        self._global_names: set[str] = set()
        self._interference: dict[int, set[int]] = {}
        self._current_scope: LexicalScopeNode | None = None
        self._next_func_id: int = 0

    def rename_program(self, program: Program) -> RenamerResult:
        self._reset_state()
        root_scope = self._push_scope(func_id=self._alloc_func_id())
        self._collect_block(program.body, create_child_scope=False)
        self._pop_scope()
        assert self._current_scope is root_scope.parent

        self._allocate_names()
        renamed_prog = self._rewrite_program(program)

        entries = tuple(
            SymbolMapEntry(
                binding_id=b.binding_id,
                original_name=b.original_name,
                obfuscated_name=b.assigned_name,
                func_id=b.func_id,
                scope_id=b.scope_id,
                color_id=b.color_id,
                is_parameter=b.is_parameter,
                is_captured_upvalue=b.is_captured_upvalue,
            )
            for b in self._bindings
        )
        renamed_count = sum(1 for b in self._bindings if not b.is_implicit_self)
        unique_emitted = len({b.assigned_name for b in self._bindings if not b.is_implicit_self})
        reuse_ratio = (
            1.0 - (unique_emitted / renamed_count)
            if renamed_count > 0 and unique_emitted <= renamed_count
            else 0.0
        )

        return RenamerResult(
            renamed_program=renamed_prog,
            symbol_map=entries,
            observed_globals=tuple(sorted(self._global_names)),
            total_bindings_renamed=renamed_count,
            unique_names_emitted=unique_emitted,
            reuse_ratio=round(max(0.0, reuse_ratio), 4),
        )

    def _reset_state(self) -> None:
        self._bindings.clear()
        self._scopes.clear()
        self._ident_to_binding.clear()
        self._decl_to_bindings.clear()
        self._global_names.clear()
        self._interference.clear()
        self._current_scope = None
        self._next_func_id = 0

    def _alloc_func_id(self) -> int:
        fid = self._next_func_id
        self._next_func_id += 1
        return fid

    def _push_scope(self, func_id: int | None = None) -> LexicalScopeNode:
        parent = self._current_scope
        resolved_fid = func_id if func_id is not None else (parent.func_id if parent is not None else 0)
        node = LexicalScopeNode(
            scope_id=len(self._scopes),
            func_id=resolved_fid,
            parent=parent,
        )
        if parent is not None:
            parent.children.append(node)
        self._scopes.append(node)
        self._current_scope = node
        return node

    def _pop_scope(self) -> None:
        assert self._current_scope is not None
        self._current_scope.visible_bindings_at_end = self._active_binding_ids()
        self._current_scope = self._current_scope.parent

    def _active_binding_ids(self) -> set[int]:
        active: set[int] = set()
        cur = self._current_scope
        while cur is not None:
            for b in cur.ordered_bindings:
                active.add(b.binding_id)
            cur = cur.parent
        return active

    def _declare_binding(
        self,
        name: str,
        is_parameter: bool = False,
        is_implicit_self: bool = False,
    ) -> RenamerBinding:
        assert self._current_scope is not None
        bid = len(self._bindings)
        binding = RenamerBinding(
            binding_id=bid,
            original_name=name,
            scope_id=self._current_scope.scope_id,
            func_id=self._current_scope.func_id,
            is_parameter=is_parameter,
            is_implicit_self=is_implicit_self,
        )
        self._bindings.append(binding)
        self._interference[bid] = set()

        currently_visible = self._active_binding_ids()
        for other_id in currently_visible:
            if other_id != bid:
                self._interference[bid].add(other_id)
                self._interference[other_id].add(bid)

        self._current_scope.bindings_by_name[name] = binding
        self._current_scope.ordered_bindings.append(binding)
        return binding

    def _resolve_identifier(self, name: str) -> RenamerBinding | None:
        assert self._current_scope is not None
        cur: LexicalScopeNode | None = self._current_scope
        origin_func_id = cur.func_id
        traversed_scopes: list[LexicalScopeNode] = []

        while cur is not None:
            traversed_scopes.append(cur)
            if name in cur.bindings_by_name:
                target = cur.bindings_by_name[name]
                if target.func_id != origin_func_id:
                    target.is_captured_upvalue = True
                for sc in traversed_scopes:
                    for live_b in sc.ordered_bindings:
                        if live_b.binding_id != target.binding_id:
                            self._interference[target.binding_id].add(live_b.binding_id)
                            self._interference[live_b.binding_id].add(target.binding_id)
                return target
            cur = cur.parent

        self._global_names.add(name)
        for sc in traversed_scopes:
            sc.referenced_globals.add(name)
        return None

    def _collect_block(self, block: Block, create_child_scope: bool = True) -> None:
        if create_child_scope:
            self._push_scope()
        for stmt in block.statements:
            self._collect_stmt(stmt)
        if create_child_scope:
            self._pop_scope()

    def _collect_stmt(self, stmt: Stmt) -> None:
        if isinstance(stmt, LocalAssignStmt):
            for val in stmt.values:
                self._collect_expr(val)
            bindings = [self._declare_binding(name) for name in stmt.names]
            self._decl_to_bindings[id(stmt)] = bindings
            return

        if isinstance(stmt, LocalFunctionStmt):
            fn_binding = self._declare_binding(stmt.name)
            self._decl_to_bindings[id(stmt)] = [fn_binding]
            self._collect_function_body(
                node=stmt,
                params=stmt.params,
                has_implicit_self=False,
                body=stmt.body,
            )
            return

        if isinstance(stmt, FunctionDeclStmt):
            base_binding = self._resolve_identifier(stmt.base_name)
            if base_binding is not None:
                self._ident_to_binding[id(stmt)] = base_binding
            self._collect_function_body(
                node=stmt,
                params=stmt.params,
                has_implicit_self=(stmt.method_name is not None),
                body=stmt.body,
            )
            return

        if isinstance(stmt, AssignStmt):
            for target in stmt.targets:
                self._collect_expr(target)
            for val in stmt.values:
                self._collect_expr(val)
            return

        if isinstance(stmt, CompoundAssignStmt):
            self._collect_expr(stmt.target)
            self._collect_expr(stmt.value)
            return

        if isinstance(stmt, CallStmt):
            self._collect_expr(stmt.call)
            return

        if isinstance(stmt, DoStmt):
            self._collect_block(stmt.body, create_child_scope=True)
            return

        if isinstance(stmt, IfStmt):
            self._collect_expr(stmt.condition)
            self._collect_block(stmt.then_block, create_child_scope=True)
            for br in stmt.elseif_branches:
                self._collect_expr(br.condition)
                self._collect_block(br.body, create_child_scope=True)
            if stmt.else_block is not None:
                self._collect_block(stmt.else_block, create_child_scope=True)
            return

        if isinstance(stmt, WhileStmt):
            self._collect_expr(stmt.condition)
            self._collect_block(stmt.body, create_child_scope=True)
            return

        if isinstance(stmt, RepeatStmt):
            self._push_scope()
            for s in stmt.body.statements:
                self._collect_stmt(s)
            self._collect_expr(stmt.condition)
            self._pop_scope()
            return

        if isinstance(stmt, NumericForStmt):
            self._collect_expr(stmt.start_expr)
            self._collect_expr(stmt.limit_expr)
            if stmt.step_expr is not None:
                self._collect_expr(stmt.step_expr)
            self._push_scope()
            loop_b = self._declare_binding(stmt.var_name)
            self._decl_to_bindings[id(stmt)] = [loop_b]
            self._collect_block(stmt.body, create_child_scope=False)
            self._pop_scope()
            return

        if isinstance(stmt, GenericForStmt):
            for expr in stmt.iter_exprs:
                self._collect_expr(expr)
            self._push_scope()
            bindings = [self._declare_binding(v) for v in stmt.var_names]
            self._decl_to_bindings[id(stmt)] = bindings
            self._collect_block(stmt.body, create_child_scope=False)
            self._pop_scope()
            return

        if isinstance(stmt, ReturnStmt):
            for val in stmt.values:
                self._collect_expr(val)
            return

        if isinstance(stmt, (BreakStmt, ContinueStmt, TypeDeclStmt)):
            return

    def _collect_function_body(
        self,
        node: ASTNode,
        params: tuple[str, ...],
        has_implicit_self: bool,
        body: Block,
    ) -> None:
        self._push_scope(func_id=self._alloc_func_id())
        param_bindings: list[RenamerBinding] = []
        if has_implicit_self:
            self._declare_binding("self", is_parameter=True, is_implicit_self=True)
        for p in params:
            param_bindings.append(self._declare_binding(p, is_parameter=True, is_implicit_self=False))
        self._decl_to_bindings[id(body)] = param_bindings
        self._collect_block(body, create_child_scope=False)
        self._pop_scope()

    def _collect_expr(self, expr: Expr) -> None:
        if isinstance(expr, (NilLiteral, BoolLiteral, NumberLiteral, StringLiteral, VarargExpr)):
            return

        if isinstance(expr, Identifier):
            binding = self._resolve_identifier(expr.name)
            if binding is not None:
                self._ident_to_binding[id(expr)] = binding
            return

        if isinstance(expr, UnaryExpr):
            self._collect_expr(expr.operand)
            return

        if isinstance(expr, BinaryExpr):
            self._collect_expr(expr.left)
            self._collect_expr(expr.right)
            return

        if isinstance(expr, IfElseExpr):
            self._collect_expr(expr.condition)
            self._collect_expr(expr.then_expr)
            for br in expr.elseif_branches:
                self._collect_expr(br.condition)
                self._collect_expr(br.value)
            self._collect_expr(expr.else_expr)
            return

        if isinstance(expr, InterpolatedStringExpr):
            for sub in expr.expressions:
                self._collect_expr(sub)
            return

        if isinstance(expr, TypeAssertionExpr):
            self._collect_expr(expr.expr)
            return

        if isinstance(expr, IndexExpr):
            self._collect_expr(expr.table)
            self._collect_expr(expr.key)
            return

        if isinstance(expr, FieldExpr):
            self._collect_expr(expr.table)
            return

        if isinstance(expr, CallExpr):
            self._collect_expr(expr.callee)
            for arg in expr.args:
                self._collect_expr(arg)
            return

        if isinstance(expr, MethodCallExpr):
            self._collect_expr(expr.receiver)
            for arg in expr.args:
                self._collect_expr(arg)
            return

        if isinstance(expr, TableConstructorExpr):
            for f in expr.fields:
                if f.key is not None:
                    self._collect_expr(f.key)
                self._collect_expr(f.value)
            return

        if isinstance(expr, FunctionExpr):
            self._collect_function_body(
                node=expr,
                params=expr.params,
                has_implicit_self=False,
                body=expr.body,
            )
            return

    def _allocate_names(self) -> None:
        drbg = WraithDRBG(self.seed_bytes, f"RENAMER_{self.style.value}")
        forbidden = set(self._global_names) | set(self.preserve_names) | set(LUAU_RESERVED_WORDS)
        name_gen = IdentifierNameGenerator(
            style=self.style,
            drbg=drbg,
            forbidden_names=forbidden,
        )

        next_color = 0
        for b in self._bindings:
            if b.is_implicit_self or b.original_name in self.preserve_names:
                b.assigned_name = b.original_name
                b.color_id = -1
                continue

            if not self.enable_slot_reuse:
                b.color_id = next_color
                next_color += 1
                b.assigned_name = name_gen.next_unique_name()
                continue

            neighbor_colors = {
                self._bindings[nbr_id].color_id
                for nbr_id in self._interference[b.binding_id]
                if self._bindings[nbr_id].color_id >= 0
            }
            chosen_color = 0
            while chosen_color in neighbor_colors:
                chosen_color += 1
            if chosen_color >= next_color:
                next_color = chosen_color + 1
            b.color_id = chosen_color
            b.assigned_name = name_gen.name_for_color(chosen_color)

    def _rewrite_program(self, program: Program) -> Program:
        return Program(
            span=program.span,
            body=self._rewrite_block(program.body),
            source_name=program.source_name,
            source_sha256=program.source_sha256,
        )

    def _rewrite_block(self, block: Block) -> Block:
        return Block(
            span=block.span,
            statements=tuple(self._rewrite_stmt(s) for s in block.statements),
        )

    def _rewrite_stmt(self, stmt: Stmt) -> Stmt:
        if isinstance(stmt, LocalAssignStmt):
            new_vals = tuple(self._rewrite_expr(v) for v in stmt.values)
            bindings = self._decl_to_bindings[id(stmt)]
            new_names = tuple(b.assigned_name for b in bindings)
            return LocalAssignStmt(
                span=stmt.span,
                names=new_names,
                values=new_vals,
                var_types=stmt.var_types,
            )

        if isinstance(stmt, LocalFunctionStmt):
            fn_binding = self._decl_to_bindings[id(stmt)][0]
            param_bindings = self._decl_to_bindings[id(stmt.body)]
            new_params = tuple(b.assigned_name for b in param_bindings)
            return LocalFunctionStmt(
                span=stmt.span,
                name=fn_binding.assigned_name,
                params=new_params,
                is_vararg=stmt.is_vararg,
                body=self._rewrite_block(stmt.body),
                vm_hint=stmt.vm_hint,
                param_types=stmt.param_types,
                return_type=stmt.return_type,
            )

        if isinstance(stmt, FunctionDeclStmt):
            base_b = self._ident_to_binding.get(id(stmt))
            new_base = base_b.assigned_name if base_b is not None else stmt.base_name
            param_bindings = self._decl_to_bindings[id(stmt.body)]
            new_params = tuple(b.assigned_name for b in param_bindings)
            return FunctionDeclStmt(
                span=stmt.span,
                base_name=new_base,
                field_chain=stmt.field_chain,
                method_name=stmt.method_name,
                params=new_params,
                is_vararg=stmt.is_vararg,
                body=self._rewrite_block(stmt.body),
                vm_hint=stmt.vm_hint,
                param_types=stmt.param_types,
                return_type=stmt.return_type,
            )

        if isinstance(stmt, AssignStmt):
            return AssignStmt(
                span=stmt.span,
                targets=tuple(self._rewrite_expr(t) for t in stmt.targets),
                values=tuple(self._rewrite_expr(v) for v in stmt.values),
            )

        if isinstance(stmt, CompoundAssignStmt):
            return CompoundAssignStmt(
                span=stmt.span,
                op=stmt.op,
                target=self._rewrite_expr(stmt.target),
                value=self._rewrite_expr(stmt.value),
            )

        if isinstance(stmt, CallStmt):
            rewritten_call = self._rewrite_expr(stmt.call)
            assert isinstance(rewritten_call, (CallExpr, MethodCallExpr))
            return CallStmt(span=stmt.span, call=rewritten_call)

        if isinstance(stmt, DoStmt):
            return DoStmt(span=stmt.span, body=self._rewrite_block(stmt.body))

        if isinstance(stmt, IfStmt):
            return IfStmt(
                span=stmt.span,
                condition=self._rewrite_expr(stmt.condition),
                then_block=self._rewrite_block(stmt.then_block),
                elseif_branches=tuple(
                    IfBranch(
                        span=br.span,
                        condition=self._rewrite_expr(br.condition),
                        body=self._rewrite_block(br.body),
                    )
                    for br in stmt.elseif_branches
                ),
                else_block=self._rewrite_block(stmt.else_block) if stmt.else_block is not None else None,
            )

        if isinstance(stmt, WhileStmt):
            return WhileStmt(
                span=stmt.span,
                condition=self._rewrite_expr(stmt.condition),
                body=self._rewrite_block(stmt.body),
            )

        if isinstance(stmt, RepeatStmt):
            return RepeatStmt(
                span=stmt.span,
                body=self._rewrite_block(stmt.body),
                condition=self._rewrite_expr(stmt.condition),
            )

        if isinstance(stmt, NumericForStmt):
            loop_b = self._decl_to_bindings[id(stmt)][0]
            return NumericForStmt(
                span=stmt.span,
                var_name=loop_b.assigned_name,
                start_expr=self._rewrite_expr(stmt.start_expr),
                limit_expr=self._rewrite_expr(stmt.limit_expr),
                step_expr=self._rewrite_expr(stmt.step_expr) if stmt.step_expr is not None else None,
                body=self._rewrite_block(stmt.body),
            )

        if isinstance(stmt, GenericForStmt):
            bindings = self._decl_to_bindings[id(stmt)]
            return GenericForStmt(
                span=stmt.span,
                var_names=tuple(b.assigned_name for b in bindings),
                iter_exprs=tuple(self._rewrite_expr(e) for e in stmt.iter_exprs),
                body=self._rewrite_block(stmt.body),
            )

        if isinstance(stmt, ReturnStmt):
            return ReturnStmt(
                span=stmt.span,
                values=tuple(self._rewrite_expr(v) for v in stmt.values),
            )

        return stmt

    def _rewrite_expr(self, expr: Expr) -> Expr:
        if isinstance(expr, (NilLiteral, BoolLiteral, NumberLiteral, StringLiteral, VarargExpr)):
            return expr

        if isinstance(expr, Identifier):
            binding = self._ident_to_binding.get(id(expr))
            if binding is not None:
                return Identifier(span=expr.span, name=binding.assigned_name)
            return expr

        if isinstance(expr, UnaryExpr):
            return UnaryExpr(
                span=expr.span,
                op=expr.op,
                operand=self._rewrite_expr(expr.operand),
            )

        if isinstance(expr, BinaryExpr):
            return BinaryExpr(
                span=expr.span,
                op=expr.op,
                left=self._rewrite_expr(expr.left),
                right=self._rewrite_expr(expr.right),
            )

        if isinstance(expr, IfElseExpr):
            return IfElseExpr(
                span=expr.span,
                condition=self._rewrite_expr(expr.condition),
                then_expr=self._rewrite_expr(expr.then_expr),
                elseif_branches=tuple(
                    IfElseExprBranch(
                        span=br.span,
                        condition=self._rewrite_expr(br.condition),
                        value=self._rewrite_expr(br.value),
                    )
                    for br in expr.elseif_branches
                ),
                else_expr=self._rewrite_expr(expr.else_expr),
            )

        if isinstance(expr, InterpolatedStringExpr):
            return InterpolatedStringExpr(
                span=expr.span,
                segments=expr.segments,
                expressions=tuple(self._rewrite_expr(e) for e in expr.expressions),
            )

        if isinstance(expr, TypeAssertionExpr):
            return TypeAssertionExpr(
                span=expr.span,
                expr=self._rewrite_expr(expr.expr),
                type_repr=expr.type_repr,
            )

        if isinstance(expr, IndexExpr):
            return IndexExpr(
                span=expr.span,
                table=self._rewrite_expr(expr.table),
                key=self._rewrite_expr(expr.key),
            )

        if isinstance(expr, FieldExpr):
            return FieldExpr(
                span=expr.span,
                table=self._rewrite_expr(expr.table),
                field=expr.field,
            )

        if isinstance(expr, CallExpr):
            return CallExpr(
                span=expr.span,
                callee=self._rewrite_expr(expr.callee),
                args=tuple(self._rewrite_expr(a) for a in expr.args),
            )

        if isinstance(expr, MethodCallExpr):
            return MethodCallExpr(
                span=expr.span,
                receiver=self._rewrite_expr(expr.receiver),
                method=expr.method,
                args=tuple(self._rewrite_expr(a) for a in expr.args),
            )

        if isinstance(expr, TableConstructorExpr):
            return TableConstructorExpr(
                span=expr.span,
                fields=tuple(
                    TableField(
                        span=f.span,
                        key=self._rewrite_expr(f.key) if f.key is not None else None,
                        value=self._rewrite_expr(f.value),
                    )
                    for f in expr.fields
                ),
            )

        if isinstance(expr, FunctionExpr):
            param_bindings = self._decl_to_bindings[id(expr.body)]
            new_params = tuple(b.assigned_name for b in param_bindings)
            return FunctionExpr(
                span=expr.span,
                params=new_params,
                is_vararg=expr.is_vararg,
                body=self._rewrite_block(expr.body),
                debug_name="<anonymous>",
                param_types=expr.param_types,
                return_type=expr.return_type,
            )

        return expr
