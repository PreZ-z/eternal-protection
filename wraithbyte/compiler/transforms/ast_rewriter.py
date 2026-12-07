from dataclasses import dataclass
from typing import Callable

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
from wraithbyte.compiler.diagnostics import SourcePosition, SourceSpan
from wraithbyte.diversification import WraithDRBG


_SYNTH_POS = SourcePosition(offset=0, line=1, column=1)
SYNTH_SPAN = SourceSpan(file_name="<wraith_transform>", start=_SYNTH_POS, end=_SYNTH_POS)


def num_lit(val: int | float, drbg: WraithDRBG | None = None, style_mix: bool = False) -> NumberLiteral:
    if isinstance(val, float) and not val.is_integer():
        return NumberLiteral(span=SYNTH_SPAN, value=float(val), raw=repr(float(val)))
    ival = int(val)
    if not style_mix or drbg is None or ival < 0:
        return NumberLiteral(span=SYNTH_SPAN, value=float(ival), raw=str(ival))

    mode = drbg.rand_range(0, 3)
    if mode == 0 or ival < 4:
        return NumberLiteral(span=SYNTH_SPAN, value=float(ival), raw=str(ival))
    if mode == 1:
        return NumberLiteral(span=SYNTH_SPAN, value=float(ival), raw=f"0x{ival:X}")
    return NumberLiteral(span=SYNTH_SPAN, value=float(ival), raw=f"0b{ival:b}")


def ident(name: str) -> Identifier:
    return Identifier(span=SYNTH_SPAN, name=name)


def str_lit(val: str) -> StringLiteral:
    return StringLiteral(span=SYNTH_SPAN, value=val)


def bool_lit(val: bool) -> BoolLiteral:
    return BoolLiteral(span=SYNTH_SPAN, value=val)


def nil_lit() -> NilLiteral:
    return NilLiteral(span=SYNTH_SPAN)


def bin_op(op: str, left: Expr, right: Expr) -> BinaryExpr:
    return BinaryExpr(span=SYNTH_SPAN, op=op, left=left, right=right)


def un_op(op: str, operand: Expr) -> UnaryExpr:
    return UnaryExpr(span=SYNTH_SPAN, op=op, operand=operand)


def bit32_call(method: str, *args: Expr) -> CallExpr:
    return CallExpr(
        span=SYNTH_SPAN,
        callee=FieldExpr(span=SYNTH_SPAN, table=ident("bit32"), field=method),
        args=tuple(args),
    )


def map_expr_children(expr: Expr, fn: Callable[[Expr], Expr], stmt_fn: Callable[[Block], Block] | None = None) -> Expr:
    if isinstance(expr, (NilLiteral, BoolLiteral, NumberLiteral, StringLiteral, VarargExpr, Identifier)):
        return expr
    if isinstance(expr, UnaryExpr):
        return UnaryExpr(span=expr.span, op=expr.op, operand=fn(expr.operand))
    if isinstance(expr, BinaryExpr):
        return BinaryExpr(span=expr.span, op=expr.op, left=fn(expr.left), right=fn(expr.right))
    if isinstance(expr, IfElseExpr):
        return IfElseExpr(
            span=expr.span,
            condition=fn(expr.condition),
            then_expr=fn(expr.then_expr),
            elseif_branches=tuple(
                IfElseExprBranch(span=b.span, condition=fn(b.condition), value=fn(b.value))
                for b in expr.elseif_branches
            ),
            else_expr=fn(expr.else_expr),
        )
    if isinstance(expr, InterpolatedStringExpr):
        return InterpolatedStringExpr(
            span=expr.span,
            segments=expr.segments,
            expressions=tuple(fn(e) for e in expr.expressions),
        )
    if isinstance(expr, TypeAssertionExpr):
        return TypeAssertionExpr(span=expr.span, expr=fn(expr.expr), type_repr=expr.type_repr)
    if isinstance(expr, IndexExpr):
        return IndexExpr(span=expr.span, table=fn(expr.table), key=fn(expr.key))
    if isinstance(expr, FieldExpr):
        return FieldExpr(span=expr.span, table=fn(expr.table), field=expr.field)
    if isinstance(expr, CallExpr):
        return CallExpr(span=expr.span, callee=fn(expr.callee), args=tuple(fn(a) for a in expr.args))
    if isinstance(expr, MethodCallExpr):
        return MethodCallExpr(
            span=expr.span,
            receiver=fn(expr.receiver),
            method=expr.method,
            args=tuple(fn(a) for a in expr.args),
        )
    if isinstance(expr, TableConstructorExpr):
        return TableConstructorExpr(
            span=expr.span,
            fields=tuple(
                TableField(span=f.span, key=fn(f.key) if f.key is not None else None, value=fn(f.value))
                for f in expr.fields
            ),
        )
    if isinstance(expr, FunctionExpr):
        new_body = stmt_fn(expr.body) if stmt_fn is not None else expr.body
        return FunctionExpr(
            span=expr.span,
            params=expr.params,
            is_vararg=expr.is_vararg,
            body=new_body,
            debug_name=expr.debug_name,
            param_types=expr.param_types,
            return_type=expr.return_type,
        )
    return expr


def map_stmt_children(stmt: Stmt, expr_fn: Callable[[Expr], Expr], block_fn: Callable[[Block], Block]) -> Stmt:
    if isinstance(stmt, LocalAssignStmt):
        return LocalAssignStmt(
            span=stmt.span,
            names=stmt.names,
            values=tuple(expr_fn(v) for v in stmt.values),
            var_types=stmt.var_types,
        )
    if isinstance(stmt, AssignStmt):
        return AssignStmt(
            span=stmt.span,
            targets=tuple(expr_fn(t) for t in stmt.targets),
            values=tuple(expr_fn(v) for v in stmt.values),
        )
    if isinstance(stmt, CompoundAssignStmt):
        return CompoundAssignStmt(
            span=stmt.span,
            op=stmt.op,
            target=expr_fn(stmt.target),
            value=expr_fn(stmt.value),
        )
    if isinstance(stmt, CallStmt):
        c = expr_fn(stmt.call)
        if isinstance(c, (CallExpr, MethodCallExpr)):
            return CallStmt(span=stmt.span, call=c)
        return stmt
    if isinstance(stmt, DoStmt):
        return DoStmt(span=stmt.span, body=block_fn(stmt.body))
    if isinstance(stmt, IfStmt):
        return IfStmt(
            span=stmt.span,
            condition=expr_fn(stmt.condition),
            then_block=block_fn(stmt.then_block),
            elseif_branches=tuple(
                IfBranch(span=b.span, condition=expr_fn(b.condition), body=block_fn(b.body))
                for b in stmt.elseif_branches
            ),
            else_block=block_fn(stmt.else_block) if stmt.else_block is not None else None,
        )
    if isinstance(stmt, WhileStmt):
        return WhileStmt(span=stmt.span, condition=expr_fn(stmt.condition), body=block_fn(stmt.body))
    if isinstance(stmt, RepeatStmt):
        return RepeatStmt(span=stmt.span, body=block_fn(stmt.body), condition=expr_fn(stmt.condition))
    if isinstance(stmt, NumericForStmt):
        return NumericForStmt(
            span=stmt.span,
            var_name=stmt.var_name,
            start_expr=expr_fn(stmt.start_expr),
            limit_expr=expr_fn(stmt.limit_expr),
            step_expr=expr_fn(stmt.step_expr) if stmt.step_expr is not None else None,
            body=block_fn(stmt.body),
            var_type=stmt.var_type,
        )
    if isinstance(stmt, GenericForStmt):
        return GenericForStmt(
            span=stmt.span,
            var_names=stmt.var_names,
            iter_exprs=tuple(expr_fn(e) for e in stmt.iter_exprs),
            body=block_fn(stmt.body),
            var_types=stmt.var_types,
        )
    if isinstance(stmt, FunctionDeclStmt):
        return FunctionDeclStmt(
            span=stmt.span,
            base_name=stmt.base_name,
            field_chain=stmt.field_chain,
            method_name=stmt.method_name,
            params=stmt.params,
            is_vararg=stmt.is_vararg,
            body=block_fn(stmt.body),
            vm_hint=stmt.vm_hint,
            param_types=stmt.param_types,
            return_type=stmt.return_type,
        )
    if isinstance(stmt, LocalFunctionStmt):
        return LocalFunctionStmt(
            span=stmt.span,
            name=stmt.name,
            params=stmt.params,
            is_vararg=stmt.is_vararg,
            body=block_fn(stmt.body),
            vm_hint=stmt.vm_hint,
            param_types=stmt.param_types,
            return_type=stmt.return_type,
        )
    if isinstance(stmt, ReturnStmt):
        return ReturnStmt(span=stmt.span, values=tuple(expr_fn(v) for v in stmt.values))
    return stmt
