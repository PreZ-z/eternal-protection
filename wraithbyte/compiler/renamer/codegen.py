from wraithbyte.compiler.ast import (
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
from wraithbyte.diversification import WraithDRBG


class LuauASTCodegen:
    def __init__(
        self,
        minify: bool = False,
        obfuscate_numerals: bool = False,
        seed: bytes = b"",
    ) -> None:
        self.minify = minify
        self.obfuscate_numerals = obfuscate_numerals
        self._num_drbg = WraithDRBG(seed or b"WRAITH_CODEGEN_NUM", "LUAU_NUMERAL_OBF") if obfuscate_numerals else None

    @classmethod
    def emit(
        cls,
        program: Program,
        minify: bool = False,
        obfuscate_numerals: bool = False,
        seed: bytes = b"",
    ) -> str:
        gen = cls(minify=minify, obfuscate_numerals=obfuscate_numerals, seed=seed)
        return gen._emit_block(program.body, depth=0)

    def _ind(self, depth: int) -> str:
        if self.minify:
            return ""
        return "    " * depth

    def _sep(self) -> str:
        return " " if self.minify else "\n"

    def _emit_block(self, block: Block, depth: int) -> str:
        lines: list[str] = []
        for stmt in block.statements:
            rendered = self._emit_stmt(stmt, depth)
            if rendered:
                lines.append(rendered)
        return self._sep().join(lines)

    def _emit_stmt(self, stmt: Stmt, depth: int) -> str:
        pad = self._ind(depth)

        if isinstance(stmt, LocalAssignStmt):
            lhs = ",".join(stmt.names) if self.minify else ", ".join(stmt.names)
            if stmt.values:
                sep = "," if self.minify else ", "
                rhs = sep.join(self._emit_expr(v) for v in stmt.values)
                if self.minify:
                    return f"local {lhs}={rhs};"
                return f"{pad}local {lhs} = {rhs};"
            return f"{pad}local {lhs};"

        if isinstance(stmt, LocalFunctionStmt):
            params = list(stmt.params)
            if stmt.is_vararg:
                params.append("...")
            p_str = ",".join(params) if self.minify else ", ".join(params)
            body_str = self._emit_block(stmt.body, depth + 1)
            if self.minify:
                return f"local function {stmt.name}({p_str}){body_str} end"
            if body_str:
                return f"{pad}local function {stmt.name}({p_str})\n{body_str}\n{pad}end"
            return f"{pad}local function {stmt.name}({p_str})\n{pad}end"

        if isinstance(stmt, FunctionDeclStmt):
            name_chain = ".".join([stmt.base_name, *stmt.field_chain])
            if stmt.method_name is not None:
                name_chain = f"{name_chain}:{stmt.method_name}"
            params = list(stmt.params)
            if stmt.is_vararg:
                params.append("...")
            p_str = ",".join(params) if self.minify else ", ".join(params)
            body_str = self._emit_block(stmt.body, depth + 1)
            if self.minify:
                return f"function {name_chain}({p_str}){body_str} end"
            if body_str:
                return f"{pad}function {name_chain}({p_str})\n{body_str}\n{pad}end"
            return f"{pad}function {name_chain}({p_str})\n{pad}end"

        if isinstance(stmt, AssignStmt):
            lhs = ", ".join(self._emit_expr(t) for t in stmt.targets)
            rhs = ", ".join(self._emit_expr(v) for v in stmt.values)
            if self.minify:
                return f"{lhs}={rhs};"
            return f"{pad}{lhs} = {rhs};"

        if isinstance(stmt, CompoundAssignStmt):
            if self.minify:
                return f"{self._emit_expr(stmt.target)}{stmt.op}={self._emit_expr(stmt.value)};"
            return f"{pad}{self._emit_expr(stmt.target)} {stmt.op}= {self._emit_expr(stmt.value)};"

        if isinstance(stmt, CallStmt):
            if self.minify:
                return f"{self._emit_expr(stmt.call)};"
            return f"{pad}{self._emit_expr(stmt.call)};"

        if isinstance(stmt, DoStmt):
            body_str = self._emit_block(stmt.body, depth + 1)
            if self.minify:
                return f"do {body_str} end"
            return f"{pad}do\n{body_str}\n{pad}end"

        if isinstance(stmt, IfStmt):
            cond_s = self._emit_expr(stmt.condition)
            then_s = self._emit_block(stmt.then_block, depth + 1)
            if self.minify:
                parts = [f"if {cond_s} then {then_s}"]
                for br in stmt.elseif_branches:
                    parts.append(f"elseif {self._emit_expr(br.condition)} then {self._emit_block(br.body, depth + 1)}")
                if stmt.else_block is not None:
                    parts.append(f"else {self._emit_block(stmt.else_block, depth + 1)}")
                parts.append("end")
                return " ".join(p for p in parts if p)
            parts = [f"{pad}if {cond_s} then", then_s]
            for br in stmt.elseif_branches:
                parts.append(f"{pad}elseif {self._emit_expr(br.condition)} then")
                parts.append(self._emit_block(br.body, depth + 1))
            if stmt.else_block is not None:
                parts.append(f"{pad}else")
                parts.append(self._emit_block(stmt.else_block, depth + 1))
            parts.append(f"{pad}end")
            return "\n".join(p for p in parts if p != "")

        if isinstance(stmt, WhileStmt):
            cond_s = self._emit_expr(stmt.condition)
            body_s = self._emit_block(stmt.body, depth + 1)
            if self.minify:
                return f"while {cond_s} do {body_s} end"
            return f"{pad}while {cond_s} do\n{body_s}\n{pad}end"

        if isinstance(stmt, RepeatStmt):
            body_s = self._emit_block(stmt.body, depth + 1)
            cond_s = self._emit_expr(stmt.condition)
            if self.minify:
                return f"repeat {body_s} until {cond_s}"
            return f"{pad}repeat\n{body_s}\n{pad}until {cond_s}"

        if isinstance(stmt, NumericForStmt):
            s_expr = self._emit_expr(stmt.start_expr)
            l_expr = self._emit_expr(stmt.limit_expr)
            header = f"{stmt.var_name} = {s_expr}, {l_expr}"
            if stmt.step_expr is not None:
                header += f", {self._emit_expr(stmt.step_expr)}"
            body_s = self._emit_block(stmt.body, depth + 1)
            if self.minify:
                return f"for {header} do {body_s} end"
            return f"{pad}for {header} do\n{body_s}\n{pad}end"

        if isinstance(stmt, GenericForStmt):
            v_str = ", ".join(stmt.var_names)
            it_str = ", ".join(self._emit_expr(e) for e in stmt.iter_exprs)
            body_s = self._emit_block(stmt.body, depth + 1)
            if self.minify:
                return f"for {v_str} in {it_str} do {body_s} end"
            return f"{pad}for {v_str} in {it_str} do\n{body_s}\n{pad}end"

        if isinstance(stmt, ReturnStmt):
            if stmt.values:
                vals = ", ".join(self._emit_expr(v) for v in stmt.values)
                return f"{pad}return {vals}"
            return f"{pad}return"

        if isinstance(stmt, BreakStmt):
            return f"{pad}break"

        if isinstance(stmt, ContinueStmt):
            return f"{pad}continue"

        if isinstance(stmt, TypeDeclStmt):
            return ""

        raise ValueError(f"Unsupported statement in LuauASTCodegen: {stmt}")

    def _emit_expr(self, expr: Expr) -> str:
        if isinstance(expr, NilLiteral):
            return "nil"
        if isinstance(expr, BoolLiteral):
            return "true" if expr.value else "false"
        if isinstance(expr, NumberLiteral):
            if self._num_drbg is not None:
                return self._format_luau_numeral(expr)
            return expr.raw
        if isinstance(expr, StringLiteral):
            if "\n" not in expr.value and "]==]" not in expr.value and len(expr.value) > 64:
                return f"[=======[{expr.value}]=======]"
            return self._escape_luau_string(expr.value)
        if isinstance(expr, VarargExpr):
            return "..."
        if isinstance(expr, Identifier):
            return expr.name
        if isinstance(expr, TypeAssertionExpr):
            return self._emit_expr(expr.expr)
        if isinstance(expr, UnaryExpr):
            if expr.op == "()":
                return f"({self._emit_expr(expr.operand)})"
            if expr.op == "not":
                return f"(not {self._emit_expr(expr.operand)})"
            return f"({expr.op}{self._emit_expr(expr.operand)})"
        if isinstance(expr, BinaryExpr):
            return f"({self._emit_expr(expr.left)} {expr.op} {self._emit_expr(expr.right)})"
        if isinstance(expr, IfElseExpr):
            parts = [f"if {self._emit_expr(expr.condition)} then {self._emit_expr(expr.then_expr)}"]
            for br in expr.elseif_branches:
                parts.append(f"elseif {self._emit_expr(br.condition)} then {self._emit_expr(br.value)}")
            parts.append(f"else {self._emit_expr(expr.else_expr)}")
            return "(" + " ".join(parts) + ")"
        if isinstance(expr, InterpolatedStringExpr):
            chunks: list[str] = []
            if expr.segments[0]:
                chunks.append(self._escape_luau_string(expr.segments[0]))
            for idx, sub in enumerate(expr.expressions):
                chunks.append(f"tostring({self._emit_expr(sub)})")
                seg = expr.segments[idx + 1]
                if seg:
                    chunks.append(self._escape_luau_string(seg))
            if not chunks:
                return '""'
            return "(" + " .. ".join(chunks) + ")"
        if isinstance(expr, IndexExpr):
            t_s = self._emit_prefix_expr(expr.table)
            return f"{t_s}[{self._emit_expr(expr.key)}]"
        if isinstance(expr, FieldExpr):
            t_s = self._emit_prefix_expr(expr.table)
            return f"{t_s}.{expr.field}"
        if isinstance(expr, CallExpr):
            c_s = self._emit_prefix_expr(expr.callee)
            sep = "," if self.minify else ", "
            a_s = sep.join(self._emit_expr(a) for a in expr.args)
            return f"{c_s}({a_s})"
        if isinstance(expr, MethodCallExpr):
            r_s = self._emit_prefix_expr(expr.receiver)
            sep = "," if self.minify else ", "
            a_s = sep.join(self._emit_expr(a) for a in expr.args)
            return f"{r_s}:{expr.method}({a_s})"
        if isinstance(expr, TableConstructorExpr):
            f_parts: list[str] = []
            eq = "=" if self.minify else " = "
            for f in expr.fields:
                if f.key is None:
                    f_parts.append(self._emit_expr(f.value))
                elif isinstance(f.key, StringLiteral) and f.key.value.isidentifier():
                    f_parts.append(f"[{self._escape_luau_string(f.key.value)}]{eq}{self._emit_expr(f.value)}")
                else:
                    f_parts.append(f"[{self._emit_expr(f.key)}]{eq}{self._emit_expr(f.value)}")
            sep = "," if self.minify else ", "
            if self.minify:
                return "{" + sep.join(f_parts) + "}"
            return "{ " + sep.join(f_parts) + " }"
        if isinstance(expr, FunctionExpr):
            params = list(expr.params)
            if expr.is_vararg:
                params.append("...")
            p_str = ",".join(params) if self.minify else ", ".join(params)
            body_s = self._emit_block(expr.body, depth=1)
            if self.minify:
                return f"(function({p_str}){body_s} end)"
            return f"(function({p_str})\n{body_s}\nend)"

        raise ValueError(f"Unsupported expression in LuauASTCodegen: {expr}")

    def _emit_prefix_expr(self, expr: Expr) -> str:
        s = self._emit_expr(expr)
        if isinstance(expr, (Identifier, IndexExpr, FieldExpr, CallExpr, MethodCallExpr)):
            return s
        return f"({s})"

    def _format_luau_numeral(self, expr: NumberLiteral) -> str:
        raw = expr.raw
        if not raw.isdigit() or self._num_drbg is None:
            return raw
        ival = int(raw)
        if ival < 0 or ival > 0xFFFFFFFF:
            return raw
        mode = self._num_drbg.rand_range(0, 4)
        if mode == 0:
            if ival <= 255:
                return f"0B{ival:b}_"
            return f"0X{ival:X}_"
        if mode == 1:
            return f"0X{ival:X}__"
        if mode == 2:
            hx = f"{ival:x}"
            if len(hx) >= 2:
                return f"0x{hx[:1]}_{hx[1:]}_"
            return f"0x{hx}_"
        return raw

    @staticmethod
    def _escape_luau_string(val: str) -> str:
        out = ['"']
        for ch in val:
            code = ord(ch)
            if ch == '"':
                out.append('\\"')
            elif ch == "\\":
                out.append("\\\\")
            elif ch == "\n":
                out.append("\\n")
            elif ch == "\r":
                out.append("\\r")
            elif ch == "\t":
                out.append("\\t")
            elif ch == "-" and out[-1] == "-":
                out.append("\\x2D")
            elif 32 <= code <= 126:
                out.append(ch)
            else:
                out.append(f"\\x{code:02X}")
        out.append('"')
        return "".join(out)
