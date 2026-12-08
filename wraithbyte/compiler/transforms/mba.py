from __future__ import annotations

from dataclasses import replace
import struct

from wraithbyte.compiler.ast import (
    AssignStmt,
    BinaryExpr,
    Block,
    BreakStmt,
    CallExpr,
    ContinueStmt,
    DoStmt,
    Expr,
    FunctionDeclStmt,
    FunctionExpr,
    GenericForStmt,
    Identifier,
    IfStmt,
    IndexExpr,
    LocalFunctionStmt,
    NumberLiteral,
    NumericForStmt,
    Program,
    RepeatStmt,
    ReturnStmt,
    Stmt,
    TableConstructorExpr,
    TableField,
    UnaryExpr,
    WhileStmt,
)
from wraithbyte.compiler.parser import LuauParser
from wraithbyte.compiler.transforms.ast_rewriter import (
    SYNTH_SPAN,
    bin_op,
    bit32_call,
    ident,
    map_expr_children,
    map_stmt_children,
    num_lit,
    un_op,
)
from wraithbyte.diversification import WraithDRBG
from wraithbyte.security.crypto import rotr32


def _paren(expr: Expr) -> Expr:
    return un_op("()", expr)


def _extract_outer_iife_fn(program: Program) -> tuple[ReturnStmt, CallExpr, int, FunctionExpr] | None:
    stmts = program.body.statements
    if len(stmts) != 1 or not isinstance(stmts[0], ReturnStmt):
        return None
    ret = stmts[0]
    if len(ret.values) != 1 or not isinstance(ret.values[0], CallExpr):
        return None
    call = ret.values[0]
    callee = call.callee
    parens = 0
    while isinstance(callee, UnaryExpr) and callee.op == "()":
        parens += 1
        callee = callee.operand
    if isinstance(callee, FunctionExpr):
        return ret, call, parens, callee
    return None


def _build_state_bootstrap_stmts(
    st_name: str,
    drbg: WraithDRBG,
) -> tuple[tuple[Stmt, ...], list[int]]:
    cal_odd = drbg.rand_range(23, 499) * 2 + 1
    cal_sub = drbg.rand_range(1009, 65519) * 2 + 1
    fval = -(cal_odd / 16.0) - (cal_sub / 4294967296.0)
    ulo, uhi = struct.unpack("<II", struct.pack("<d", fval))

    co_s = drbg.rand_range(19, 97)
    co_m1 = drbg.rand_range(5, 19)
    co_k1 = drbg.rand_range(11, 73)
    co_m2 = drbg.rand_range(7, 23)
    co_k2 = drbg.rand_range(13, 89)
    w1 = co_s * co_m1 + co_k1
    w2 = (co_s + w1) * co_m2 + co_k2

    xp_s = drbg.rand_range(31, 149)
    xp_m = drbg.rand_range(9, 29)
    xp_k = drbg.rand_range(17, 97)
    xr = xp_s * xp_m + xp_k

    mod_p1 = 4093
    mod_p2 = 8191
    refl = 7 * 13 + 6 * 11 + 5

    c1 = ((ulo % mod_p1) + w1) % mod_p2
    c2 = ((uhi % mod_p1) + w2) % mod_p2
    c3 = (((ulo % 2039) * 3 + xr) % mod_p1) + 137
    c4 = (((uhi % 2039) * 5 + w2 + refl) % mod_p1) + 211
    c5 = (((w1 * 17 + xr * 7 + refl) % mod_p1)) + 307

    src = f"""
local {st_name} = {{ 0, 0, 0, 0, 0 }}
do
    local _t0 = type(0)
    local _tb = type(true)
    local _tt = type({{}})
    local _bf = buffer.create(8)
    buffer.writef64(_bf, 0, (-{cal_odd} / 16) - ({cal_sub} / 4294967296))
    local _lo = buffer.readu32(_bf, 0)
    local _hi = buffer.readu32(_bf, 4)
    buffer.fill(_bf, 0, 0)
    local _cw = coroutine.wrap(function(_x)
        local _y = coroutine.yield(_x * {co_m1} + {co_k1})
        return (_x + _y) * {co_m2} + {co_k2}
    end)
    local _w1 = _cw({co_s})
    local _w2 = _cw(_w1)
    local _xr = 0
    xpcall(function() error({xp_s}, 0) end, function(_e)
        _xr = (if type(_e) == _t0 then _e else 0) * {xp_m} + {xp_k}
    end)
    local _rf = #_tb * 13 + #_t0 * 11 + #_tt
    if not rawequal({{}}, {{}}) then
        {st_name}[1] = ((_lo % {mod_p1}) + _w1) % {mod_p2}
        {st_name}[2] = ((_hi % {mod_p1}) + _w2) % {mod_p2}
        {st_name}[3] = (((_lo % 2039) * 3 + _xr) % {mod_p1}) + 137
        {st_name}[4] = (((_hi % 2039) * 5 + _w2 + _rf) % {mod_p1}) + 211
        {st_name}[5] = ((_w1 * 17 + _xr * 7 + _rf) % {mod_p1}) + 307
    end
end
"""
    parsed = LuauParser.parse_source(src, file_name="<mba_state.luau>")
    return parsed.body.statements, [c1, c2, c3, c4, c5]


class PolymorphicMBARewriter:
    def __init__(self, seed: bytes, depth: int = 2) -> None:
        self.drbg = WraithDRBG(seed, "POLYMORPHIC_MBA_V3")
        self.max_depth = max(1, min(depth, 3))
        self._cur_depth = 0
        self._nested_depth = 0
        self._st_name = f"_wb_ms_{self.drbg.rand_range(1000, 9999)}"
        self._cells: list[int] = [0, 0, 0, 0, 0]

    def _cell_expr(self, idx_1based: int) -> Expr:
        return IndexExpr(
            span=SYNTH_SPAN,
            table=ident(self._st_name),
            key=num_lit(idx_1based),
        )

    def _make_ratchet_stmt(self) -> Stmt:
        lane = 1 if self.drbg.rand_range(0, 2) == 0 else 2
        aux = 3 + self.drbg.rand_range(0, 3)
        rm = self.drbg.rand_range(3, 19)
        ra = self.drbg.rand_range(11, 197)
        mod_m = 8191
        new_val = (self._cells[lane - 1] * rm + self._cells[aux - 1] + ra) % mod_m
        self._cells[lane - 1] = new_val
        lhs = self._cell_expr(lane)
        aux_e = self._cell_expr(aux)
        rhs = bin_op(
            "%",
            _paren(bin_op("+", bin_op("+", bin_op("*", lhs, num_lit(rm)), aux_e), num_lit(ra))),
            num_lit(mod_m),
        )
        return AssignStmt(span=SYNTH_SPAN, targets=(lhs,), values=(rhs,))

    def transform_program(self, program: Program) -> Program:
        boot_stmts, init_cells = _build_state_bootstrap_stmts(self._st_name, self.drbg)
        self._cells = list(init_cells)

        iife = _extract_outer_iife_fn(program)
        if iife is not None:
            ret, call, parens, fn = iife
            rewritten_body = self._visit_top_block(fn.body)
            merged_body = Block(
                span=rewritten_body.span,
                statements=boot_stmts + rewritten_body.statements,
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
            self._nested_depth += 1
            new_args = tuple(self._visit_expr(a) for a in call.args)
            self._nested_depth -= 1
            new_call = CallExpr(span=call.span, callee=new_fn, args=new_args)
            new_ret = ReturnStmt(span=ret.span, values=(new_call,))
            return replace(program, body=Block(span=program.body.span, statements=(new_ret,)))

        rewritten = self._visit_top_block(program.body)
        return replace(
            program,
            body=Block(span=rewritten.span, statements=boot_stmts + rewritten.statements),
        )

    def _visit_top_block(self, block: Block) -> Block:
        out: list[Stmt] = []
        for idx, stmt in enumerate(block.statements):
            rewritten = self._visit_stmt(stmt)
            out.append(rewritten)
            is_term = isinstance(rewritten, (ReturnStmt, BreakStmt, ContinueStmt))
            if not is_term and (idx % 3 == 0):
                out.append(self._make_ratchet_stmt())
        return Block(span=block.span, statements=tuple(out))

    def _visit_block(self, block: Block) -> Block:
        self._nested_depth += 1
        try:
            return Block(
                span=block.span,
                statements=tuple(self._visit_stmt(s) for s in block.statements),
            )
        finally:
            self._nested_depth -= 1

    def _visit_stmt(self, stmt: Stmt) -> Stmt:
        if isinstance(
            stmt,
            (
                LocalFunctionStmt,
                FunctionDeclStmt,
                WhileStmt,
                RepeatStmt,
                NumericForStmt,
                GenericForStmt,
                IfStmt,
                DoStmt,
            ),
        ):
            self._nested_depth += 1
            try:
                return map_stmt_children(stmt, self._visit_expr, self._visit_block)
            finally:
                self._nested_depth -= 1
        return map_stmt_children(stmt, self._visit_expr, self._visit_block)

    def _encode_int_constant(self, ival: int) -> Expr:
        c = int(ival)
        if self._nested_depth == 0:
            i1 = 1 if self.drbg.rand_range(0, 2) == 0 else 2
            i2 = 3 + self.drbg.rand_range(0, 3)
        else:
            i1 = 3 + self.drbg.rand_range(0, 3)
            i2 = 3 + ((i1 - 3 + 1 + self.drbg.rand_range(0, 2)) % 3)

        v1 = self._cells[i1 - 1]
        v2 = self._cells[i2 - 1]
        e1 = self._cell_expr(i1)
        e2 = self._cell_expr(i2)
        mode = self.drbg.rand_range(0, 8)

        if mode == 0:
            p_mod = (997, 1493, 2039, 3079)[self.drbg.rand_range(0, 4)]
            prod_m = (v1 * v2) % p_mod
            k = c - prod_m
            core = bin_op("%", _paren(bin_op("*", e1, e2)), num_lit(p_mod))
            return _paren(bin_op("+", core, num_lit(k)) if k >= 0 else bin_op("-", core, num_lit(-k)))

        if mode == 1:
            m1 = self.drbg.rand_range(3, 19)
            m2 = self.drbg.rand_range(2, 17)
            k = c - (v1 * m1 - v2 * m2)
            core = bin_op("-", bin_op("*", e1, num_lit(m1)), bin_op("*", e2, num_lit(m2)))
            return _paren(bin_op("+", core, num_lit(k)) if k >= 0 else bin_op("-", core, num_lit(-k)))

        if mode == 2:
            d_mod = self.drbg.rand_range(11, 37)
            s = self.drbg.rand_range(5, 43)
            dyn = (v1 + s) * ((v2 % d_mod) + 2)
            k = c - dyn
            rhs = _paren(bin_op("+", _paren(bin_op("%", e2, num_lit(d_mod))), num_lit(2)))
            core = bin_op("*", _paren(bin_op("+", e1, num_lit(s))), rhs)
            return _paren(bin_op("+", core, num_lit(k)) if k >= 0 else bin_op("-", core, num_lit(-k)))

        if mode == 3:
            p_mod = (1021, 2027, 4093)[self.drbg.rand_range(0, 3)]
            sq_m = (v1 * v1 + v2) % p_mod
            k = c - sq_m
            core = bin_op("%", _paren(bin_op("+", bin_op("*", e1, e1), e2)), num_lit(p_mod))
            return _paren(bin_op("+", core, num_lit(k)) if k >= 0 else bin_op("-", core, num_lit(-k)))

        if mode == 4:
            m1 = self.drbg.rand_range(2, 13)
            k = c - (v1 + v2) * m1
            core = bin_op("*", _paren(bin_op("+", e1, e2)), num_lit(m1))
            return _paren(bin_op("+", core, num_lit(k)) if k >= 0 else bin_op("-", core, num_lit(-k)))

        if mode == 5:
            m1 = self.drbg.rand_range(3, 15)
            dyn = (int(v1) * m1 ^ int(v2)) & 0xFFFFFFFF
            xk = (c ^ dyn) & 0xFFFFFFFF
            return bit32_call("bxor", bin_op("*", e1, num_lit(m1)), e2, num_lit(xk))

        if mode == 6:
            r = self.drbg.rand_range(3, 13)
            dyn = ((int(v1) >> r) ^ int(v2)) & 0xFFFFFFFF
            xk = (c ^ dyn) & 0xFFFFFFFF
            return bit32_call("bxor", bit32_call("rshift", e1, num_lit(r)), e2, num_lit(xk))

        rot = self.drbg.rand_range(3, 29)
        m1 = self.drbg.rand_range(3, 15)
        dyn = (rotr32(int(v1) * m1 & 0xFFFFFFFF, rot) ^ int(v2)) & 0xFFFFFFFF
        xk = (c ^ dyn) & 0xFFFFFFFF
        return bit32_call("bxor", bit32_call("rrotate", bin_op("*", e1, num_lit(m1)), num_lit(rot)), e2, num_lit(xk))

    def _visit_expr(self, expr: Expr) -> Expr:
        if isinstance(expr, FunctionExpr):
            self._nested_depth += 1
            try:
                return map_expr_children(expr, self._visit_expr, self._visit_block)
            finally:
                self._nested_depth -= 1

        if isinstance(expr, TableConstructorExpr) and len(expr.fields) >= 4:
            num_indices = [
                idx
                for idx, f in enumerate(expr.fields)
                if isinstance(f.value, NumberLiteral)
                and f.value.value.is_integer()
                and 0 <= int(f.value.value) <= 0xFFFFFFFF
            ]
            forced_idx = num_indices[self.drbg.rand_range(0, len(num_indices))] if num_indices else -1
            new_fields: list[TableField] = []
            for idx, f in enumerate(expr.fields):
                nk = self._visit_expr(f.key) if f.key is not None else None
                if idx == forced_idx and isinstance(f.value, NumberLiteral):
                    nv = self._encode_int_constant(int(f.value.value))
                elif len(expr.fields) > 32 and isinstance(f.value, NumberLiteral):
                    if idx % 7 == 0 and f.value.value.is_integer() and 0 <= int(f.value.value) <= 0xFFFFFFFF:
                        nv = self._encode_int_constant(int(f.value.value))
                    else:
                        nv = f.value
                else:
                    nv = self._visit_expr(f.value)
                new_fields.append(TableField(span=f.span, key=nk, value=nv))
            return TableConstructorExpr(span=expr.span, fields=tuple(new_fields))

        if self._cur_depth >= self.max_depth:
            return map_expr_children(expr, self._visit_expr, self._visit_block)

        if isinstance(expr, NumberLiteral):
            v = expr.value
            if v.is_integer():
                ival = int(v)
                if 2 <= ival <= 0xFFFFFFFF and self.drbg.rand_range(0, 100) < 75:
                    return self._encode_int_constant(ival)
                if ival in (0, 1) and self.drbg.rand_range(0, 100) < 35:
                    return self._encode_int_constant(ival)
            return expr

        if isinstance(expr, BinaryExpr):
            self._cur_depth += 1
            rewritten = map_expr_children(expr, self._visit_expr, self._visit_block)
            self._cur_depth -= 1
            return rewritten

        return map_expr_children(expr, self._visit_expr, self._visit_block)
