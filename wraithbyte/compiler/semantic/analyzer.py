from dataclasses import dataclass, field
from enum import Enum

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
from wraithbyte.compiler.diagnostics import DiagnosticBag


class SymbolStorage(str, Enum):
    LOCAL = "LOCAL"
    UPVALUE = "UPVALUE"
    GLOBAL = "GLOBAL"


@dataclass
class LocalSymbol:
    name: str
    slot: int
    func_id: int
    scope_id: int = 0
    type_annotation: str | None = None
    is_captured: bool = False
    is_used: bool = False
    is_mutated: bool = False


@dataclass(frozen=True)
class UpvalueBinding:
    index: int
    name: str
    in_stack: bool
    parent_slot: int


@dataclass(frozen=True)
class ResolvedSymbol:
    name: str
    storage: SymbolStorage
    index: int
    local_symbol: LocalSymbol | None = None


@dataclass
class BlockScope:
    parent: "BlockScope | None"
    scope_id: int = 0
    depth: int = 0
    locals_by_name: dict[str, LocalSymbol] = field(default_factory=dict)
    declared_locals: list[LocalSymbol] = field(default_factory=list)


@dataclass
class FunctionScope:
    func_id: int
    debug_name: str
    parent: "FunctionScope | None"
    is_vararg: bool
    root_block: BlockScope
    current_block: BlockScope
    locals_list: list[LocalSymbol] = field(default_factory=list)
    upvalues: list[UpvalueBinding] = field(default_factory=list)
    all_scopes: list[BlockScope] = field(default_factory=list)
    param_types: tuple[str | None, ...] = ()
    return_type: str | None = None
    vm_hint: str | None = None
    loop_depth: int = 0
    _next_scope_id: int = 1

    def __post_init__(self) -> None:
        if not self.all_scopes:
            self.all_scopes.append(self.root_block)

    def declare_local(self, name: str, type_annotation: str | None = None) -> LocalSymbol:
        slot = len(self.locals_list)
        sym = LocalSymbol(
            name=name,
            slot=slot,
            func_id=self.func_id,
            scope_id=self.current_block.scope_id,
            type_annotation=type_annotation,
        )
        self.locals_list.append(sym)
        self.current_block.locals_by_name[name] = sym
        self.current_block.declared_locals.append(sym)
        return sym

    def push_block(self) -> BlockScope:
        sid = self._next_scope_id
        self._next_scope_id += 1
        blk = BlockScope(
            parent=self.current_block,
            scope_id=sid,
            depth=self.current_block.depth + 1,
        )
        self.all_scopes.append(blk)
        self.current_block = blk
        return blk

    def pop_block(self) -> None:
        if self.current_block.parent is not None:
            self.current_block = self.current_block.parent

    def lookup_local(self, name: str) -> LocalSymbol | None:
        blk: BlockScope | None = self.current_block
        while blk is not None:
            if name in blk.locals_by_name:
                return blk.locals_by_name[name]
            blk = blk.parent
        return None

    def register_upvalue(self, name: str, in_stack: bool, parent_slot: int) -> int:
        for existing in self.upvalues:
            if existing.in_stack == in_stack and existing.parent_slot == parent_slot:
                return existing.index
        idx = len(self.upvalues)
        self.upvalues.append(
            UpvalueBinding(
                index=idx,
                name=name,
                in_stack=in_stack,
                parent_slot=parent_slot,
            )
        )
        return idx


@dataclass
class SemanticAnalysisResult:
    program: Program
    function_scopes: dict[int, FunctionScope]
    node_to_func_id: dict[int, int]
    ident_resolutions: dict[int, ResolvedSymbol]
    decl_symbols: dict[int, list[LocalSymbol]]
    unused_locals: frozenset[tuple[int, int]] = frozenset()
    node_to_scope: dict[int, BlockScope] = field(default_factory=dict)


class LuauSemanticAnalyzer:
    def __init__(self, diagnostics: DiagnosticBag | None = None) -> None:
        self.diagnostics = diagnostics if diagnostics is not None else DiagnosticBag()
        self.function_scopes: dict[int, FunctionScope] = {}
        self.node_to_func_id: dict[int, int] = {}
        self.ident_resolutions: dict[int, ResolvedSymbol] = {}
        self.decl_symbols: dict[int, list[LocalSymbol]] = {}
        self.node_to_scope: dict[int, BlockScope] = {}
        self._current_func: FunctionScope | None = None
        self._next_func_id = 0

    def analyze(self, program: Program) -> SemanticAnalysisResult:
        root_block = BlockScope(parent=None, scope_id=0, depth=0)
        top_func = FunctionScope(
            func_id=self._alloc_func_id(),
            debug_name="<main>",
            parent=None,
            is_vararg=True,
            root_block=root_block,
            current_block=root_block,
        )
        self.function_scopes[top_func.func_id] = top_func
        self.node_to_func_id[id(program)] = top_func.func_id
        self.node_to_scope[id(program.body)] = root_block
        self._current_func = top_func

        self._analyze_block(program.body, push_new_scope=False)
        self.diagnostics.raise_if_errors()

        unused: set[tuple[int, int]] = set()
        for fid, scope in self.function_scopes.items():
            for sym in scope.locals_list:
                if not sym.is_used and not sym.is_captured:
                    unused.add((fid, sym.slot))

        return SemanticAnalysisResult(
            program=program,
            function_scopes=self.function_scopes,
            node_to_func_id=self.node_to_func_id,
            ident_resolutions=self.ident_resolutions,
            decl_symbols=self.decl_symbols,
            unused_locals=frozenset(unused),
            node_to_scope=self.node_to_scope,
        )

    def _alloc_func_id(self) -> int:
        fid = self._next_func_id
        self._next_func_id += 1
        return fid

    def _resolve_name(self, func: FunctionScope, name: str, is_write: bool = False) -> ResolvedSymbol:
        local_sym = func.lookup_local(name)
        if local_sym is not None:
            local_sym.is_used = True
            if is_write:
                local_sym.is_mutated = True
            return ResolvedSymbol(
                name=name,
                storage=SymbolStorage.LOCAL,
                index=local_sym.slot,
                local_symbol=local_sym,
            )

        if func.parent is not None:
            parent_resolved = self._resolve_name(func.parent, name, is_write=is_write)
            if parent_resolved.storage == SymbolStorage.LOCAL:
                assert parent_resolved.local_symbol is not None
                parent_resolved.local_symbol.is_captured = True
                if is_write:
                    parent_resolved.local_symbol.is_mutated = True
                up_idx = func.register_upvalue(
                    name=name,
                    in_stack=True,
                    parent_slot=parent_resolved.index,
                )
                return ResolvedSymbol(
                    name=name,
                    storage=SymbolStorage.UPVALUE,
                    index=up_idx,
                    local_symbol=parent_resolved.local_symbol,
                )
            if parent_resolved.storage == SymbolStorage.UPVALUE:
                if is_write and parent_resolved.local_symbol is not None:
                    parent_resolved.local_symbol.is_mutated = True
                up_idx = func.register_upvalue(
                    name=name,
                    in_stack=False,
                    parent_slot=parent_resolved.index,
                )
                return ResolvedSymbol(
                    name=name,
                    storage=SymbolStorage.UPVALUE,
                    index=up_idx,
                    local_symbol=parent_resolved.local_symbol,
                )

        return ResolvedSymbol(name=name, storage=SymbolStorage.GLOBAL, index=-1)

    def _analyze_block(self, block: Block, push_new_scope: bool = True) -> None:
        assert self._current_func is not None
        if push_new_scope:
            blk_scope = self._current_func.push_block()
            self.node_to_scope[id(block)] = blk_scope
        else:
            self.node_to_scope[id(block)] = self._current_func.current_block
        for stmt in block.statements:
            self._analyze_stmt(stmt)
        if push_new_scope:
            self._current_func.pop_block()

    def _analyze_lvalue_target(self, target: Expr) -> None:
        assert self._current_func is not None
        if isinstance(target, Identifier):
            resolved = self._resolve_name(self._current_func, target.name, is_write=True)
            self.ident_resolutions[id(target)] = resolved
            return
        self._analyze_expr(target)

    def _analyze_stmt(self, stmt: Stmt) -> None:
        assert self._current_func is not None

        if isinstance(stmt, LocalAssignStmt):
            for val in stmt.values:
                self._analyze_expr(val)
            syms: list[LocalSymbol] = []
            for idx, name in enumerate(stmt.names):
                t_ann = stmt.var_types[idx] if idx < len(stmt.var_types) else None
                syms.append(self._current_func.declare_local(name, type_annotation=t_ann))
            self.decl_symbols[id(stmt)] = syms
            return

        if isinstance(stmt, LocalFunctionStmt):
            sym = self._current_func.declare_local(stmt.name, type_annotation="function")
            self.decl_symbols[id(stmt)] = [sym]
            self._analyze_child_function(
                node=stmt,
                debug_name=stmt.name,
                params=stmt.params,
                param_types=stmt.param_types,
                return_type=stmt.return_type,
                vm_hint=stmt.vm_hint,
                is_vararg=stmt.is_vararg,
                body=stmt.body,
            )
            return

        if isinstance(stmt, FunctionDeclStmt):
            is_direct_var = (not stmt.field_chain) and (stmt.method_name is None)
            resolved = self._resolve_name(self._current_func, stmt.base_name, is_write=is_direct_var)
            self.ident_resolutions[id(stmt)] = resolved
            extra_params = ("self",) if stmt.method_name is not None else ()
            extra_types: tuple[str | None, ...] = ("table",) if stmt.method_name is not None else ()
            full_params = extra_params + stmt.params
            full_types = extra_types + stmt.param_types if stmt.param_types else ()
            debug_parts = [stmt.base_name, *stmt.field_chain]
            if stmt.method_name:
                debug_parts.append(stmt.method_name)
            self._analyze_child_function(
                node=stmt,
                debug_name=".".join(debug_parts),
                params=full_params,
                param_types=full_types,
                return_type=stmt.return_type,
                vm_hint=stmt.vm_hint,
                is_vararg=stmt.is_vararg,
                body=stmt.body,
            )
            return

        if isinstance(stmt, AssignStmt):
            for target in stmt.targets:
                self._analyze_lvalue_target(target)
            for val in stmt.values:
                self._analyze_expr(val)
            return

        if isinstance(stmt, CompoundAssignStmt):
            self._analyze_lvalue_target(stmt.target)
            self._analyze_expr(stmt.value)
            return

        if isinstance(stmt, CallStmt):
            self._analyze_expr(stmt.call)
            return

        if isinstance(stmt, DoStmt):
            self._analyze_block(stmt.body, push_new_scope=True)
            return

        if isinstance(stmt, IfStmt):
            self._analyze_expr(stmt.condition)
            self._analyze_block(stmt.then_block, push_new_scope=True)
            for br in stmt.elseif_branches:
                self._analyze_expr(br.condition)
                self._analyze_block(br.body, push_new_scope=True)
            if stmt.else_block is not None:
                self._analyze_block(stmt.else_block, push_new_scope=True)
            return

        if isinstance(stmt, WhileStmt):
            self._analyze_expr(stmt.condition)
            self._current_func.loop_depth += 1
            self._analyze_block(stmt.body, push_new_scope=True)
            self._current_func.loop_depth -= 1
            return

        if isinstance(stmt, RepeatStmt):
            self._current_func.loop_depth += 1
            rep_scope = self._current_func.push_block()
            self.node_to_scope[id(stmt)] = rep_scope
            self.node_to_scope[id(stmt.body)] = rep_scope
            for s in stmt.body.statements:
                self._analyze_stmt(s)
            self._analyze_expr(stmt.condition)
            self._current_func.pop_block()
            self._current_func.loop_depth -= 1
            return

        if isinstance(stmt, NumericForStmt):
            self._analyze_expr(stmt.start_expr)
            self._analyze_expr(stmt.limit_expr)
            if stmt.step_expr is not None:
                self._analyze_expr(stmt.step_expr)
            self._current_func.loop_depth += 1
            for_scope = self._current_func.push_block()
            self.node_to_scope[id(stmt)] = for_scope
            loop_sym = self._current_func.declare_local(
                stmt.var_name,
                type_annotation=stmt.var_type or "number",
            )
            self.decl_symbols[id(stmt)] = [loop_sym]
            self._analyze_block(stmt.body, push_new_scope=False)
            self._current_func.pop_block()
            self._current_func.loop_depth -= 1
            return

        if isinstance(stmt, GenericForStmt):
            for expr in stmt.iter_exprs:
                self._analyze_expr(expr)
            self._current_func.loop_depth += 1
            gfor_scope = self._current_func.push_block()
            self.node_to_scope[id(stmt)] = gfor_scope
            syms: list[LocalSymbol] = []
            for idx, v in enumerate(stmt.var_names):
                vt = stmt.var_types[idx] if idx < len(stmt.var_types) else None
                syms.append(self._current_func.declare_local(v, type_annotation=vt))
            self.decl_symbols[id(stmt)] = syms
            self._analyze_block(stmt.body, push_new_scope=False)
            self._current_func.pop_block()
            self._current_func.loop_depth -= 1
            return

        if isinstance(stmt, ReturnStmt):
            for val in stmt.values:
                self._analyze_expr(val)
            return

        if isinstance(stmt, BreakStmt):
            if self._current_func.loop_depth <= 0:
                self.diagnostics.error(
                    "E3001",
                    "'break' statement must be inside an enclosing loop",
                    stmt.span,
                )
            return

        if isinstance(stmt, ContinueStmt):
            if self._current_func.loop_depth <= 0:
                self.diagnostics.error(
                    "E3002",
                    "'continue' statement must be inside an enclosing loop",
                    stmt.span,
                )
            return

        if isinstance(stmt, TypeDeclStmt):
            return

    def _analyze_child_function(
        self,
        node: ASTNode,
        debug_name: str,
        params: tuple[str, ...],
        is_vararg: bool,
        body: Block,
        param_types: tuple[str | None, ...] = (),
        return_type: str | None = None,
        vm_hint: str | None = None,
    ) -> None:
        parent_func = self._current_func
        root_blk = BlockScope(parent=None, scope_id=0, depth=0)
        child_func = FunctionScope(
            func_id=self._alloc_func_id(),
            debug_name=debug_name,
            parent=parent_func,
            is_vararg=is_vararg,
            root_block=root_blk,
            current_block=root_blk,
            param_types=param_types,
            return_type=return_type,
            vm_hint=vm_hint,
        )
        self.function_scopes[child_func.func_id] = child_func
        self.node_to_func_id[id(node)] = child_func.func_id
        self.node_to_scope[id(body)] = root_blk

        self._current_func = child_func
        param_syms: list[LocalSymbol] = []
        for idx, p in enumerate(params):
            pt = param_types[idx] if idx < len(param_types) else None
            param_syms.append(child_func.declare_local(p, type_annotation=pt))
        self.decl_symbols[id(body)] = param_syms
        self._analyze_block(body, push_new_scope=False)
        self._current_func = parent_func

    def _analyze_expr(self, expr: Expr) -> None:
        assert self._current_func is not None

        if isinstance(expr, (NilLiteral, BoolLiteral, NumberLiteral, StringLiteral)):
            return

        if isinstance(expr, VarargExpr):
            if not self._current_func.is_vararg:
                self.diagnostics.error(
                    "E3003",
                    "Cannot use '...' outside a variadic function",
                    expr.span,
                )
            return

        if isinstance(expr, Identifier):
            resolved = self._resolve_name(self._current_func, expr.name, is_write=False)
            self.ident_resolutions[id(expr)] = resolved
            return

        if isinstance(expr, UnaryExpr):
            self._analyze_expr(expr.operand)
            return

        if isinstance(expr, BinaryExpr):
            self._analyze_expr(expr.left)
            self._analyze_expr(expr.right)
            return

        if isinstance(expr, IfElseExpr):
            self._analyze_expr(expr.condition)
            self._analyze_expr(expr.then_expr)
            for br in expr.elseif_branches:
                self._analyze_expr(br.condition)
                self._analyze_expr(br.value)
            self._analyze_expr(expr.else_expr)
            return

        if isinstance(expr, InterpolatedStringExpr):
            for sub in expr.expressions:
                self._analyze_expr(sub)
            return

        if isinstance(expr, TypeAssertionExpr):
            self._analyze_expr(expr.expr)
            return

        if isinstance(expr, IndexExpr):
            self._analyze_expr(expr.table)
            self._analyze_expr(expr.key)
            return

        if isinstance(expr, FieldExpr):
            self._analyze_expr(expr.table)
            return

        if isinstance(expr, CallExpr):
            if isinstance(expr.callee, Identifier) and expr.callee.name in ("getfenv", "setfenv"):
                if expr.args and isinstance(expr.args[0], NumberLiteral) and expr.args[0].value >= 2:
                    self.diagnostics.warning(
                        "W3001",
                        f"'{expr.callee.name}({int(expr.args[0].value)})' numeric stack depth introspection may observe VM frames",
                        expr.span,
                    )
            self._analyze_expr(expr.callee)
            for arg in expr.args:
                self._analyze_expr(arg)
            return

        if isinstance(expr, MethodCallExpr):
            self._analyze_expr(expr.receiver)
            for arg in expr.args:
                self._analyze_expr(arg)
            return

        if isinstance(expr, TableConstructorExpr):
            for f in expr.fields:
                if f.key is not None:
                    self._analyze_expr(f.key)
                self._analyze_expr(f.value)
            return

        if isinstance(expr, FunctionExpr):
            self._analyze_child_function(
                node=expr,
                debug_name=expr.debug_name,
                params=expr.params,
                param_types=expr.param_types,
                return_type=expr.return_type,
                is_vararg=expr.is_vararg,
                body=expr.body,
            )
            return
