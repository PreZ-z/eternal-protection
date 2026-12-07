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
from wraithbyte.compiler.diagnostics import DiagnosticBag, SourceSpan
from wraithbyte.compiler.lexer import LuauLexer, SourceFile, Token, TokenKind


COMPOUND_OPS: dict[TokenKind, str] = {
    TokenKind.PLUS_EQ: "+",
    TokenKind.MINUS_EQ: "-",
    TokenKind.STAR_EQ: "*",
    TokenKind.SLASH_EQ: "/",
    TokenKind.DSLASH_EQ: "//",
    TokenKind.PERCENT_EQ: "%",
    TokenKind.CARET_EQ: "^",
    TokenKind.CONCAT_EQ: "..",
}


BINARY_PRECEDENCE: dict[TokenKind, tuple[int, int]] = {
    TokenKind.OR: (1, 2),
    TokenKind.AND: (3, 4),
    TokenKind.LT: (5, 6),
    TokenKind.GT: (5, 6),
    TokenKind.LE: (5, 6),
    TokenKind.GE: (5, 6),
    TokenKind.NE: (5, 6),
    TokenKind.EQ: (5, 6),
    TokenKind.CONCAT: (8, 7),
    TokenKind.PLUS: (9, 10),
    TokenKind.MINUS: (9, 10),
    TokenKind.STAR: (11, 12),
    TokenKind.SLASH: (11, 12),
    TokenKind.DSLASH: (11, 12),
    TokenKind.PERCENT: (11, 12),
    TokenKind.CARET: (16, 15),
}

UNARY_PRECEDENCE = 13


class LuauParser:
    def __init__(
        self,
        tokens: list[Token],
        source: SourceFile,
        diagnostics: DiagnosticBag | None = None,
    ) -> None:
        self.tokens = tokens
        self.source = source
        self.pos = 0
        self.diagnostics = diagnostics if diagnostics is not None else DiagnosticBag(source.content)

    @classmethod
    def parse_source(cls, code: str, file_name: str = "<input.luau>") -> Program:
        source = SourceFile.from_string(code, name=file_name)
        diagnostics = DiagnosticBag(source.content)
        lexer = LuauLexer(source, diagnostics=diagnostics)
        tokens = lexer.tokenize()
        parser = cls(tokens, source, diagnostics=diagnostics)
        return parser.parse_program()

    def parse_program(self) -> Program:
        start_span = self._current().span
        body = self._parse_block(terminators={TokenKind.EOF})
        self._expect(TokenKind.EOF, "Expected end of file")
        self.diagnostics.raise_if_errors()
        end_span = self._current().span
        return Program(
            span=self._merge_spans(start_span, end_span),
            body=body,
            source_name=self.source.name,
            source_sha256=self.source.sha256,
        )

    def _current(self) -> Token:
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return self.tokens[-1]

    def _peek(self, offset: int = 1) -> Token:
        idx = self.pos + offset
        if 0 <= idx < len(self.tokens):
            return self.tokens[idx]
        return self.tokens[-1]

    def _advance(self) -> Token:
        tok = self._current()
        if self.pos < len(self.tokens) - 1:
            self.pos += 1
        return tok

    def _match(self, *kinds: TokenKind) -> Token | None:
        if self._current().kind in kinds:
            return self._advance()
        return None

    def _expect(self, kind: TokenKind, message: str) -> Token:
        tok = self._current()
        if tok.kind == kind:
            return self._advance()
        self.diagnostics.error("E2001", f"{message} (got '{tok.lexeme or tok.kind.value}')", tok.span)
        return self._advance()

    def _merge_spans(self, a: SourceSpan, b: SourceSpan) -> SourceSpan:
        return SourceSpan(file_name=a.file_name, start=a.start, end=b.end)

    def _parse_block(self, terminators: set[TokenKind]) -> Block:
        start_span = self._current().span
        stmts: list[Stmt] = []
        while self._current().kind != TokenKind.EOF and self._current().kind not in terminators:
            if self._current().kind == TokenKind.SEMICOLON:
                self._advance()
                continue
            stmt = self._parse_statement()
            stmts.append(stmt)
            while self._current().kind == TokenKind.SEMICOLON:
                self._advance()
            if isinstance(stmt, (ReturnStmt, BreakStmt, ContinueStmt)):
                break
        end_span = stmts[-1].span if stmts else start_span
        return Block(span=self._merge_spans(start_span, end_span), statements=tuple(stmts))

    def _parse_statement(self) -> Stmt:
        tok = self._current()

        if tok.kind == TokenKind.LOCAL:
            return self._parse_local_stmt()
        if tok.kind == TokenKind.FUNCTION:
            return self._parse_function_decl_stmt()
        if tok.kind == TokenKind.IF:
            return self._parse_if_stmt()
        if tok.kind == TokenKind.WHILE:
            return self._parse_while_stmt()
        if tok.kind == TokenKind.REPEAT:
            return self._parse_repeat_stmt()
        if tok.kind == TokenKind.FOR:
            return self._parse_for_stmt()
        if tok.kind == TokenKind.DO:
            return self._parse_do_stmt()
        if tok.kind == TokenKind.RETURN:
            return self._parse_return_stmt()
        if tok.kind == TokenKind.BREAK:
            b_tok = self._advance()
            return BreakStmt(span=b_tok.span)

        if tok.kind == TokenKind.IDENT and tok.lexeme == "continue":
            if self._looks_like_continue_statement():
                c_tok = self._advance()
                return ContinueStmt(span=c_tok.span)

        if tok.kind == TokenKind.IDENT and tok.lexeme == "export" and self._peek().kind == TokenKind.IDENT and self._peek().lexeme == "type":
            return self._parse_type_decl_stmt(is_exported=True)

        if tok.kind == TokenKind.IDENT and tok.lexeme == "type" and self._peek().kind == TokenKind.IDENT:
            if self._looks_like_type_decl():
                return self._parse_type_decl_stmt(is_exported=False)

        return self._parse_expr_or_assign_stmt()

    def _looks_like_continue_statement(self) -> bool:
        nxt = self._peek()
        if nxt.kind in (
            TokenKind.ASSIGN,
            TokenKind.COMMA,
            TokenKind.DOT,
            TokenKind.COLON,
            TokenKind.LBRACKET,
            TokenKind.LPAREN,
            TokenKind.LBRACE,
            TokenKind.STRING,
        ) or nxt.kind in COMPOUND_OPS:
            return False
        return True

    def _looks_like_type_decl(self) -> bool:
        save_pos = self.pos
        self._advance()
        if self._current().kind != TokenKind.IDENT:
            self.pos = save_pos
            return False
        self._advance()
        if self._current().kind == TokenKind.LT:
            self._skip_generic_type_params()
        is_decl = self._current().kind == TokenKind.ASSIGN
        self.pos = save_pos
        return is_decl

    def _parse_type_decl_stmt(self, is_exported: bool) -> TypeDeclStmt:
        start_span = self._current().span
        if is_exported:
            self._advance()
        self._advance()
        name_tok = self._expect(TokenKind.IDENT, "Expected type alias name")
        if self._current().kind == TokenKind.LT:
            self._skip_generic_type_params()
        self._expect(TokenKind.ASSIGN, "Expected '=' in type declaration")
        type_repr, end_span = self._parse_type_annotation()
        return TypeDeclStmt(
            span=self._merge_spans(start_span, end_span),
            name=name_tok.lexeme,
            is_exported=is_exported,
            type_repr=type_repr,
        )

    def _parse_local_stmt(self) -> Stmt:
        start_tok = self._expect(TokenKind.LOCAL, "Expected 'local'")
        if self._current().kind == TokenKind.FUNCTION:
            self._advance()
            name_tok = self._expect(TokenKind.IDENT, "Expected function name after 'local function'")
            params, param_types, is_vararg, return_type, body, end_span = self._parse_function_body()
            return LocalFunctionStmt(
                span=self._merge_spans(start_tok.span, end_span),
                name=name_tok.lexeme,
                params=params,
                is_vararg=is_vararg,
                body=body,
                param_types=param_types,
                return_type=return_type,
            )

        names: list[str] = []
        var_types: list[str | None] = []
        first_tok = self._expect(TokenKind.IDENT, "Expected variable name after 'local'")
        names.append(first_tok.lexeme)
        if self._current().kind == TokenKind.COLON:
            self._advance()
            t_repr, _ = self._parse_type_annotation()
            var_types.append(t_repr)
        else:
            var_types.append(None)

        while self._match(TokenKind.COMMA):
            ident_tok = self._expect(TokenKind.IDENT, "Expected variable name after ','")
            names.append(ident_tok.lexeme)
            if self._current().kind == TokenKind.COLON:
                self._advance()
                t_repr, _ = self._parse_type_annotation()
                var_types.append(t_repr)
            else:
                var_types.append(None)

        values: list[Expr] = []
        end_span = self.tokens[max(0, self.pos - 1)].span
        if self._match(TokenKind.ASSIGN):
            values = self._parse_expr_list()
            if values:
                end_span = values[-1].span

        return LocalAssignStmt(
            span=self._merge_spans(start_tok.span, end_span),
            names=tuple(names),
            values=tuple(values),
            var_types=tuple(var_types),
        )

    def _parse_function_decl_stmt(self) -> FunctionDeclStmt:
        start_tok = self._expect(TokenKind.FUNCTION, "Expected 'function'")
        base_tok = self._expect(TokenKind.IDENT, "Expected function name")
        fields: list[str] = []
        while self._match(TokenKind.DOT):
            f_tok = self._expect(TokenKind.IDENT, "Expected field name after '.'")
            fields.append(f_tok.lexeme)
        method_name: str | None = None
        if self._match(TokenKind.COLON):
            m_tok = self._expect(TokenKind.IDENT, "Expected method name after ':'")
            method_name = m_tok.lexeme

        params, param_types, is_vararg, return_type, body, end_span = self._parse_function_body()
        return FunctionDeclStmt(
            span=self._merge_spans(start_tok.span, end_span),
            base_name=base_tok.lexeme,
            field_chain=tuple(fields),
            method_name=method_name,
            params=params,
            is_vararg=is_vararg,
            body=body,
            param_types=param_types,
            return_type=return_type,
        )

    def _parse_function_body(
        self,
    ) -> tuple[tuple[str, ...], tuple[str | None, ...], bool, str | None, Block, SourceSpan]:
        if self._current().kind == TokenKind.LT:
            self._skip_generic_type_params()

        self._expect(TokenKind.LPAREN, "Expected '(' in function parameter list")
        params: list[str] = []
        param_types: list[str | None] = []
        is_vararg = False

        if self._current().kind != TokenKind.RPAREN:
            while True:
                if self._match(TokenKind.ELLIPSIS):
                    is_vararg = True
                    if self._current().kind == TokenKind.COLON:
                        self._advance()
                        self._parse_type_annotation()
                    break
                p_tok = self._expect(TokenKind.IDENT, "Expected parameter name or '...'")
                params.append(p_tok.lexeme)
                if self._current().kind == TokenKind.COLON:
                    self._advance()
                    pt_repr, _ = self._parse_type_annotation()
                    param_types.append(pt_repr)
                else:
                    param_types.append(None)
                if not self._match(TokenKind.COMMA):
                    break

        self._expect(TokenKind.RPAREN, "Expected ')' after function parameters")
        return_type: str | None = None
        if self._current().kind == TokenKind.COLON:
            self._advance()
            return_type, _ = self._parse_return_type_annotation()

        body = self._parse_block(terminators={TokenKind.END})
        end_tok = self._expect(TokenKind.END, "Expected 'end' to close function body")
        return tuple(params), tuple(param_types), is_vararg, return_type, body, end_tok.span

    def _parse_if_stmt(self) -> IfStmt:
        start_tok = self._expect(TokenKind.IF, "Expected 'if'")
        cond = self._parse_expr()
        self._expect(TokenKind.THEN, "Expected 'then' after 'if' condition")
        then_block = self._parse_block(terminators={TokenKind.ELSEIF, TokenKind.ELSE, TokenKind.END})

        elseif_branches: list[IfBranch] = []
        while self._current().kind == TokenKind.ELSEIF:
            ei_tok = self._advance()
            ei_cond = self._parse_expr()
            self._expect(TokenKind.THEN, "Expected 'then' after 'elseif' condition")
            ei_body = self._parse_block(terminators={TokenKind.ELSEIF, TokenKind.ELSE, TokenKind.END})
            elseif_branches.append(
                IfBranch(
                    span=self._merge_spans(ei_tok.span, ei_body.span),
                    condition=ei_cond,
                    body=ei_body,
                )
            )

        else_block: Block | None = None
        if self._match(TokenKind.ELSE):
            else_block = self._parse_block(terminators={TokenKind.END})

        end_tok = self._expect(TokenKind.END, "Expected 'end' to close 'if' statement")
        return IfStmt(
            span=self._merge_spans(start_tok.span, end_tok.span),
            condition=cond,
            then_block=then_block,
            elseif_branches=tuple(elseif_branches),
            else_block=else_block,
        )

    def _parse_while_stmt(self) -> WhileStmt:
        start_tok = self._expect(TokenKind.WHILE, "Expected 'while'")
        cond = self._parse_expr()
        self._expect(TokenKind.DO, "Expected 'do' after 'while' condition")
        body = self._parse_block(terminators={TokenKind.END})
        end_tok = self._expect(TokenKind.END, "Expected 'end' to close 'while' loop")
        return WhileStmt(
            span=self._merge_spans(start_tok.span, end_tok.span),
            condition=cond,
            body=body,
        )

    def _parse_repeat_stmt(self) -> RepeatStmt:
        start_tok = self._expect(TokenKind.REPEAT, "Expected 'repeat'")
        body = self._parse_block(terminators={TokenKind.UNTIL})
        self._expect(TokenKind.UNTIL, "Expected 'until' to close 'repeat' loop")
        cond = self._parse_expr()
        return RepeatStmt(
            span=self._merge_spans(start_tok.span, cond.span),
            body=body,
            condition=cond,
        )

    def _parse_for_stmt(self) -> Stmt:
        start_tok = self._expect(TokenKind.FOR, "Expected 'for'")
        first_ident = self._expect(TokenKind.IDENT, "Expected loop variable name after 'for'")
        first_type: str | None = None
        if self._current().kind == TokenKind.COLON:
            self._advance()
            first_type, _ = self._parse_type_annotation()

        if self._match(TokenKind.ASSIGN):
            start_expr = self._parse_expr()
            self._expect(TokenKind.COMMA, "Expected ',' after numeric 'for' start expression")
            limit_expr = self._parse_expr()
            step_expr: Expr | None = None
            if self._match(TokenKind.COMMA):
                step_expr = self._parse_expr()
            self._expect(TokenKind.DO, "Expected 'do' in numeric 'for' loop")
            body = self._parse_block(terminators={TokenKind.END})
            end_tok = self._expect(TokenKind.END, "Expected 'end' to close numeric 'for' loop")
            return NumericForStmt(
                span=self._merge_spans(start_tok.span, end_tok.span),
                var_name=first_ident.lexeme,
                start_expr=start_expr,
                limit_expr=limit_expr,
                step_expr=step_expr,
                body=body,
                var_type=first_type or "number",
            )

        var_names = [first_ident.lexeme]
        var_types: list[str | None] = [first_type]
        while self._match(TokenKind.COMMA):
            v_tok = self._expect(TokenKind.IDENT, "Expected loop variable name after ','")
            var_names.append(v_tok.lexeme)
            if self._current().kind == TokenKind.COLON:
                self._advance()
                vt_repr, _ = self._parse_type_annotation()
                var_types.append(vt_repr)
            else:
                var_types.append(None)

        self._expect(TokenKind.IN, "Expected 'in' or '=' in 'for' loop")
        iter_exprs = self._parse_expr_list()
        self._expect(TokenKind.DO, "Expected 'do' in generic 'for' loop")
        body = self._parse_block(terminators={TokenKind.END})
        end_tok = self._expect(TokenKind.END, "Expected 'end' to close generic 'for' loop")
        return GenericForStmt(
            span=self._merge_spans(start_tok.span, end_tok.span),
            var_names=tuple(var_names),
            iter_exprs=tuple(iter_exprs),
            body=body,
            var_types=tuple(var_types),
        )

    def _parse_do_stmt(self) -> DoStmt:
        start_tok = self._expect(TokenKind.DO, "Expected 'do'")
        body = self._parse_block(terminators={TokenKind.END})
        end_tok = self._expect(TokenKind.END, "Expected 'end' to close 'do' block")
        return DoStmt(span=self._merge_spans(start_tok.span, end_tok.span), body=body)

    def _parse_return_stmt(self) -> ReturnStmt:
        start_tok = self._expect(TokenKind.RETURN, "Expected 'return'")
        values: list[Expr] = []
        if self._current().kind not in (
            TokenKind.END,
            TokenKind.ELSE,
            TokenKind.ELSEIF,
            TokenKind.UNTIL,
            TokenKind.EOF,
            TokenKind.SEMICOLON,
        ):
            values = self._parse_expr_list()
        end_span = values[-1].span if values else start_tok.span
        return ReturnStmt(
            span=self._merge_spans(start_tok.span, end_span),
            values=tuple(values),
        )

    def _parse_expr_or_assign_stmt(self) -> Stmt:
        first_expr = self._parse_suffixed_expr()

        if self._current().kind in COMPOUND_OPS:
            op_tok = self._advance()
            op_str = COMPOUND_OPS[op_tok.kind]
            if not isinstance(first_expr, (Identifier, IndexExpr, FieldExpr)):
                self.diagnostics.error(
                    "E2002",
                    "Invalid target for compound assignment",
                    first_expr.span,
                )
            rhs = self._parse_expr()
            return CompoundAssignStmt(
                span=self._merge_spans(first_expr.span, rhs.span),
                op=op_str,
                target=first_expr,
                value=rhs,
            )

        if self._current().kind in (TokenKind.ASSIGN, TokenKind.COMMA):
            targets: list[Expr] = [first_expr]
            while self._match(TokenKind.COMMA):
                t_expr = self._parse_suffixed_expr()
                targets.append(t_expr)
            for t in targets:
                if not isinstance(t, (Identifier, IndexExpr, FieldExpr)):
                    self.diagnostics.error(
                        "E2003",
                        "Invalid left-hand side target in assignment",
                        t.span,
                    )
            self._expect(TokenKind.ASSIGN, "Expected '=' in assignment statement")
            values = self._parse_expr_list()
            end_span = values[-1].span if values else targets[-1].span
            return AssignStmt(
                span=self._merge_spans(first_expr.span, end_span),
                targets=tuple(targets),
                values=tuple(values),
            )

        if isinstance(first_expr, (CallExpr, MethodCallExpr)):
            return CallStmt(span=first_expr.span, call=first_expr)

        self.diagnostics.error(
            "E2004",
            "Expected assignment or function call as statement",
            first_expr.span,
        )
        return CallStmt(
            span=first_expr.span,
            call=CallExpr(span=first_expr.span, callee=first_expr, args=()),
        )

    def _parse_expr_list(self) -> list[Expr]:
        exprs = [self._parse_expr()]
        while self._match(TokenKind.COMMA):
            exprs.append(self._parse_expr())
        return exprs

    def _parse_expr(self, min_prec: int = 0) -> Expr:
        lhs = self._parse_unary_expr()

        while True:
            if self._current().kind == TokenKind.DCOLON:
                self._advance()
                type_repr, end_span = self._parse_type_annotation()
                lhs = TypeAssertionExpr(
                    span=self._merge_spans(lhs.span, end_span),
                    expr=lhs,
                    type_repr=type_repr,
                )
                continue

            prec = BINARY_PRECEDENCE.get(self._current().kind)
            if prec is None:
                break
            left_bp, right_bp = prec
            if left_bp < min_prec:
                break
            op_tok = self._advance()
            rhs = self._parse_expr(right_bp)
            lhs = BinaryExpr(
                span=self._merge_spans(lhs.span, rhs.span),
                op=op_tok.lexeme,
                left=lhs,
                right=rhs,
            )

        return lhs

    def _parse_unary_expr(self) -> Expr:
        tok = self._current()
        if tok.kind in (TokenKind.NOT, TokenKind.MINUS, TokenKind.HASH):
            self._advance()
            operand = self._parse_expr(UNARY_PRECEDENCE)
            return UnaryExpr(
                span=self._merge_spans(tok.span, operand.span),
                op=tok.lexeme,
                operand=operand,
            )
        return self._parse_suffixed_expr()

    def _parse_suffixed_expr(self) -> Expr:
        expr = self._parse_primary_expr()

        while True:
            tok = self._current()
            if tok.kind == TokenKind.DOT:
                self._advance()
                field_tok = self._expect(TokenKind.IDENT, "Expected field identifier after '.'")
                expr = FieldExpr(
                    span=self._merge_spans(expr.span, field_tok.span),
                    table=expr,
                    field=field_tok.lexeme,
                )
            elif tok.kind == TokenKind.LBRACKET:
                self._advance()
                key_expr = self._parse_expr()
                rbrack = self._expect(TokenKind.RBRACKET, "Expected ']' after index expression")
                expr = IndexExpr(
                    span=self._merge_spans(expr.span, rbrack.span),
                    table=expr,
                    key=key_expr,
                )
            elif tok.kind == TokenKind.COLON:
                if self._peek().kind != TokenKind.IDENT:
                    break
                self._advance()
                method_tok = self._expect(TokenKind.IDENT, "Expected method identifier after ':'")
                args, end_span = self._parse_call_args()
                expr = MethodCallExpr(
                    span=self._merge_spans(expr.span, end_span),
                    receiver=expr,
                    method=method_tok.lexeme,
                    args=args,
                )
            elif tok.kind in (TokenKind.LPAREN, TokenKind.LBRACE, TokenKind.STRING, TokenKind.INTERP_FULL, TokenKind.INTERP_BEGIN):
                args, end_span = self._parse_call_args()
                expr = CallExpr(
                    span=self._merge_spans(expr.span, end_span),
                    callee=expr,
                    args=args,
                )
            else:
                break

        return expr

    def _parse_call_args(self) -> tuple[tuple[Expr, ...], SourceSpan]:
        tok = self._current()
        if tok.kind == TokenKind.LPAREN:
            self._advance()
            args: list[Expr] = []
            if self._current().kind != TokenKind.RPAREN:
                args = self._parse_expr_list()
            rparen = self._expect(TokenKind.RPAREN, "Expected ')' after call arguments")
            return tuple(args), rparen.span
        if tok.kind == TokenKind.LBRACE:
            tbl = self._parse_table_constructor()
            return (tbl,), tbl.span
        if tok.kind == TokenKind.STRING:
            s_tok = self._advance()
            lit = StringLiteral(span=s_tok.span, value=s_tok.str_value or "")
            return (lit,), lit.span
        if tok.kind in (TokenKind.INTERP_FULL, TokenKind.INTERP_BEGIN):
            interp = self._parse_interpolated_string()
            return (interp,), interp.span

        self.diagnostics.error("E2005", "Expected function arguments", tok.span)
        return (), tok.span

    def _parse_primary_expr(self) -> Expr:
        tok = self._current()

        if tok.kind == TokenKind.NIL:
            self._advance()
            return NilLiteral(span=tok.span)
        if tok.kind == TokenKind.TRUE:
            self._advance()
            return BoolLiteral(span=tok.span, value=True)
        if tok.kind == TokenKind.FALSE:
            self._advance()
            return BoolLiteral(span=tok.span, value=False)
        if tok.kind == TokenKind.NUMBER:
            self._advance()
            return NumberLiteral(span=tok.span, value=tok.num_value or 0.0, raw=tok.lexeme)
        if tok.kind == TokenKind.STRING:
            self._advance()
            return StringLiteral(span=tok.span, value=tok.str_value or "")
        if tok.kind in (TokenKind.INTERP_FULL, TokenKind.INTERP_BEGIN):
            return self._parse_interpolated_string()
        if tok.kind == TokenKind.ELLIPSIS:
            self._advance()
            return VarargExpr(span=tok.span)
        if tok.kind == TokenKind.IDENT:
            self._advance()
            return Identifier(span=tok.span, name=tok.lexeme)
        if tok.kind == TokenKind.FUNCTION:
            f_tok = self._advance()
            params, param_types, is_vararg, return_type, body, end_span = self._parse_function_body()
            return FunctionExpr(
                span=self._merge_spans(f_tok.span, end_span),
                params=params,
                is_vararg=is_vararg,
                body=body,
                param_types=param_types,
                return_type=return_type,
            )
        if tok.kind == TokenKind.LBRACE:
            return self._parse_table_constructor()
        if tok.kind == TokenKind.IF:
            return self._parse_if_else_expr()
        if tok.kind == TokenKind.LPAREN:
            lp = self._advance()
            inner = self._parse_expr()
            rp = self._expect(TokenKind.RPAREN, "Expected ')' after parenthesized expression")
            return UnaryExpr(
                span=self._merge_spans(lp.span, rp.span),
                op="()",
                operand=inner,
            )

        self.diagnostics.error(
            "E2006",
            f"Unexpected token '{tok.lexeme or tok.kind.value}' in expression",
            tok.span,
        )
        self._advance()
        return NilLiteral(span=tok.span)

    def _parse_interpolated_string(self) -> Expr:
        first_tok = self._current()
        if first_tok.kind == TokenKind.INTERP_FULL:
            self._advance()
            return StringLiteral(span=first_tok.span, value=first_tok.str_value or "")

        begin_tok = self._expect(TokenKind.INTERP_BEGIN, "Expected start of interpolated string")
        segments: list[str] = [begin_tok.str_value or ""]
        exprs: list[Expr] = []

        while True:
            exprs.append(self._parse_expr())
            if self._current().kind == TokenKind.INTERP_MID:
                mid_tok = self._advance()
                segments.append(mid_tok.str_value or "")
            elif self._current().kind == TokenKind.INTERP_END:
                end_tok = self._advance()
                segments.append(end_tok.str_value or "")
                return InterpolatedStringExpr(
                    span=self._merge_spans(begin_tok.span, end_tok.span),
                    segments=tuple(segments),
                    expressions=tuple(exprs),
                )
            else:
                self.diagnostics.error(
                    "E2007",
                    "Unterminated interpolated string expression",
                    self._current().span,
                )
                break

        return InterpolatedStringExpr(
            span=self._merge_spans(begin_tok.span, self._current().span),
            segments=tuple(segments),
            expressions=tuple(exprs),
        )

    def _parse_if_else_expr(self) -> IfElseExpr:
        start_tok = self._expect(TokenKind.IF, "Expected 'if' in conditional expression")
        cond = self._parse_expr()
        self._expect(TokenKind.THEN, "Expected 'then' in conditional expression")
        then_expr = self._parse_expr()

        elseif_branches: list[IfElseExprBranch] = []
        while self._current().kind == TokenKind.ELSEIF:
            ei_tok = self._advance()
            ei_cond = self._parse_expr()
            self._expect(TokenKind.THEN, "Expected 'then' after 'elseif' in conditional expression")
            ei_val = self._parse_expr()
            elseif_branches.append(
                IfElseExprBranch(
                    span=self._merge_spans(ei_tok.span, ei_val.span),
                    condition=ei_cond,
                    value=ei_val,
                )
            )

        self._expect(TokenKind.ELSE, "Expected 'else' in conditional expression")
        else_expr = self._parse_expr()
        return IfElseExpr(
            span=self._merge_spans(start_tok.span, else_expr.span),
            condition=cond,
            then_expr=then_expr,
            elseif_branches=tuple(elseif_branches),
            else_expr=else_expr,
        )

    def _parse_table_constructor(self) -> TableConstructorExpr:
        start_tok = self._expect(TokenKind.LBRACE, "Expected '{'")
        fields: list[TableField] = []

        while self._current().kind not in (TokenKind.RBRACE, TokenKind.EOF):
            f_start = self._current().span
            if self._match(TokenKind.LBRACKET):
                key_expr = self._parse_expr()
                self._expect(TokenKind.RBRACKET, "Expected ']' in table key")
                self._expect(TokenKind.ASSIGN, "Expected '=' after table key")
                val_expr = self._parse_expr()
                fields.append(
                    TableField(
                        span=self._merge_spans(f_start, val_expr.span),
                        key=key_expr,
                        value=val_expr,
                    )
                )
            elif self._current().kind == TokenKind.IDENT and self._peek().kind == TokenKind.ASSIGN:
                ident_tok = self._advance()
                self._advance()
                val_expr = self._parse_expr()
                key_lit = StringLiteral(span=ident_tok.span, value=ident_tok.lexeme)
                fields.append(
                    TableField(
                        span=self._merge_spans(f_start, val_expr.span),
                        key=key_lit,
                        value=val_expr,
                    )
                )
            else:
                val_expr = self._parse_expr()
                fields.append(
                    TableField(
                        span=val_expr.span,
                        key=None,
                        value=val_expr,
                    )
                )

            if not self._match(TokenKind.COMMA, TokenKind.SEMICOLON):
                break

        end_tok = self._expect(TokenKind.RBRACE, "Expected '}' to close table constructor")
        return TableConstructorExpr(
            span=self._merge_spans(start_tok.span, end_tok.span),
            fields=tuple(fields),
        )

    def _skip_generic_type_params(self) -> None:
        if self._current().kind != TokenKind.LT:
            return
        depth = 0
        while self._current().kind != TokenKind.EOF:
            k = self._current().kind
            if k == TokenKind.LT:
                depth += 1
                self._advance()
            elif k == TokenKind.GT:
                depth -= 1
                self._advance()
                if depth <= 0:
                    break
            else:
                self._advance()

    def _parse_return_type_annotation(self) -> tuple[str, SourceSpan]:
        return self._parse_type_annotation()

    def _parse_type_annotation(self) -> tuple[str, SourceSpan]:
        start_span = self._current().span
        parts: list[str] = []
        end_span = start_span

        while True:
            part, sp = self._parse_single_type_atom()
            parts.append(part)
            end_span = sp
            if self._current().kind == TokenKind.QUESTION:
                q_tok = self._advance()
                parts.append("?")
                end_span = q_tok.span
            if self._current().kind in (TokenKind.PIPE, TokenKind.AMP):
                op_tok = self._advance()
                parts.append(op_tok.lexeme)
                continue
            if self._current().kind == TokenKind.ARROW:
                arr_tok = self._advance()
                parts.append("->")
                end_span = arr_tok.span
                continue
            break

        return "".join(parts), end_span

    def _parse_single_type_atom(self) -> tuple[str, SourceSpan]:
        tok = self._current()
        if tok.kind in (TokenKind.PIPE, TokenKind.AMP):
            self._advance()
            tok = self._current()

        if tok.kind == TokenKind.IDENT and tok.lexeme == "typeof" and self._peek().kind == TokenKind.LPAREN:
            self._advance()
            self._advance()
            inner = self._parse_expr()
            rp = self._expect(TokenKind.RPAREN, "Expected ')' after typeof(...)")
            return "typeof(...)", rp.span

        if tok.kind in (TokenKind.IDENT, TokenKind.NIL, TokenKind.TRUE, TokenKind.FALSE, TokenKind.STRING):
            self._advance()
            text = tok.lexeme
            end_span = tok.span
            while self._match(TokenKind.DOT):
                f_tok = self._expect(TokenKind.IDENT, "Expected type member after '.'")
                text += "." + f_tok.lexeme
                end_span = f_tok.span
            if self._current().kind == TokenKind.LT:
                self._skip_generic_type_params()
                end_span = self.tokens[max(0, self.pos - 1)].span
                text += "<...>"
            return text, end_span

        if tok.kind == TokenKind.LPAREN:
            self._advance()
            depth = 1
            while self._current().kind != TokenKind.EOF and depth > 0:
                if self._current().kind == TokenKind.LPAREN:
                    depth += 1
                elif self._current().kind == TokenKind.RPAREN:
                    depth -= 1
                self._advance()
            end_span = self.tokens[max(0, self.pos - 1)].span
            if self._current().kind == TokenKind.ARROW:
                self._advance()
                _, end_span = self._parse_type_annotation()
            return "(...)", end_span

        if tok.kind == TokenKind.LBRACE:
            self._advance()
            depth = 1
            while self._current().kind != TokenKind.EOF and depth > 0:
                if self._current().kind == TokenKind.LBRACE:
                    depth += 1
                elif self._current().kind == TokenKind.RBRACE:
                    depth -= 1
                self._advance()
            end_span = self.tokens[max(0, self.pos - 1)].span
            return "{...}", end_span

        if tok.kind == TokenKind.ELLIPSIS:
            self._advance()
            _, end_span = self._parse_type_annotation()
            return "...", end_span

        self.diagnostics.error("E2008", f"Expected type annotation (got '{tok.lexeme}')", tok.span)
        self._advance()
        return "<invalid_type>", tok.span
