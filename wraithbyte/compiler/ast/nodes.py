from dataclasses import dataclass
from typing import Sequence

from wraithbyte.compiler.diagnostics import SourceSpan


@dataclass(frozen=True)
class ASTNode:
    span: SourceSpan


@dataclass(frozen=True)
class Expr(ASTNode):
    pass


@dataclass(frozen=True)
class Stmt(ASTNode):
    pass


@dataclass(frozen=True)
class NilLiteral(Expr):
    pass


@dataclass(frozen=True)
class BoolLiteral(Expr):
    value: bool


@dataclass(frozen=True)
class NumberLiteral(Expr):
    value: float
    raw: str


@dataclass(frozen=True)
class StringLiteral(Expr):
    value: str


@dataclass(frozen=True)
class VarargExpr(Expr):
    pass


@dataclass(frozen=True)
class Identifier(Expr):
    name: str


@dataclass(frozen=True)
class UnaryExpr(Expr):
    op: str
    operand: Expr


@dataclass(frozen=True)
class BinaryExpr(Expr):
    op: str
    left: Expr
    right: Expr


@dataclass(frozen=True)
class IfElseExprBranch(ASTNode):
    condition: Expr
    value: Expr


@dataclass(frozen=True)
class IfElseExpr(Expr):
    condition: Expr
    then_expr: Expr
    elseif_branches: tuple[IfElseExprBranch, ...]
    else_expr: Expr


@dataclass(frozen=True)
class InterpolatedStringExpr(Expr):
    segments: tuple[str, ...]
    expressions: tuple[Expr, ...]


@dataclass(frozen=True)
class TypeAssertionExpr(Expr):
    expr: Expr
    type_repr: str


@dataclass(frozen=True)
class IndexExpr(Expr):
    table: Expr
    key: Expr


@dataclass(frozen=True)
class FieldExpr(Expr):
    table: Expr
    field: str


@dataclass(frozen=True)
class CallExpr(Expr):
    callee: Expr
    args: tuple[Expr, ...]


@dataclass(frozen=True)
class MethodCallExpr(Expr):
    receiver: Expr
    method: str
    args: tuple[Expr, ...]


@dataclass(frozen=True)
class TableField(ASTNode):
    key: Expr | None
    value: Expr


@dataclass(frozen=True)
class TableConstructorExpr(Expr):
    fields: tuple[TableField, ...]


@dataclass(frozen=True)
class Block(ASTNode):
    statements: tuple[Stmt, ...]


@dataclass(frozen=True)
class FunctionExpr(Expr):
    params: tuple[str, ...]
    is_vararg: bool
    body: Block
    debug_name: str = "<anonymous>"
    param_types: tuple[str | None, ...] = ()
    return_type: str | None = None


@dataclass(frozen=True)
class LocalAssignStmt(Stmt):
    names: tuple[str, ...]
    values: tuple[Expr, ...]
    var_types: tuple[str | None, ...] = ()


@dataclass(frozen=True)
class AssignStmt(Stmt):
    targets: tuple[Expr, ...]
    values: tuple[Expr, ...]


@dataclass(frozen=True)
class CompoundAssignStmt(Stmt):
    op: str
    target: Expr
    value: Expr


@dataclass(frozen=True)
class CallStmt(Stmt):
    call: CallExpr | MethodCallExpr


@dataclass(frozen=True)
class DoStmt(Stmt):
    body: Block


@dataclass(frozen=True)
class IfBranch(ASTNode):
    condition: Expr
    body: Block


@dataclass(frozen=True)
class IfStmt(Stmt):
    condition: Expr
    then_block: Block
    elseif_branches: tuple[IfBranch, ...]
    else_block: Block | None


@dataclass(frozen=True)
class WhileStmt(Stmt):
    condition: Expr
    body: Block


@dataclass(frozen=True)
class RepeatStmt(Stmt):
    body: Block
    condition: Expr


@dataclass(frozen=True)
class NumericForStmt(Stmt):
    var_name: str
    start_expr: Expr
    limit_expr: Expr
    step_expr: Expr | None
    body: Block
    var_type: str | None = None


@dataclass(frozen=True)
class GenericForStmt(Stmt):
    var_names: tuple[str, ...]
    iter_exprs: tuple[Expr, ...]
    body: Block
    var_types: tuple[str | None, ...] = ()


@dataclass(frozen=True)
class FunctionDeclStmt(Stmt):
    base_name: str
    field_chain: tuple[str, ...]
    method_name: str | None
    params: tuple[str, ...]
    is_vararg: bool
    body: Block
    vm_hint: str | None = None
    param_types: tuple[str | None, ...] = ()
    return_type: str | None = None


@dataclass(frozen=True)
class LocalFunctionStmt(Stmt):
    name: str
    params: tuple[str, ...]
    is_vararg: bool
    body: Block
    vm_hint: str | None = None
    param_types: tuple[str | None, ...] = ()
    return_type: str | None = None


@dataclass(frozen=True)
class ReturnStmt(Stmt):
    values: tuple[Expr, ...]


@dataclass(frozen=True)
class BreakStmt(Stmt):
    pass


@dataclass(frozen=True)
class ContinueStmt(Stmt):
    pass


@dataclass(frozen=True)
class TypeDeclStmt(Stmt):
    name: str
    is_exported: bool
    type_repr: str


@dataclass(frozen=True)
class Program(ASTNode):
    body: Block
    source_name: str
    source_sha256: str
