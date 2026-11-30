from wraithbyte.compiler.diagnostics import DiagnosticBag
from wraithbyte.compiler.lexer.tokens import KEYWORDS, SourceFile, Token, TokenKind


class LuauLexer:
    def __init__(self, source: SourceFile, diagnostics: DiagnosticBag | None = None) -> None:
        self.source = source
        self.text = source.content
        self.length = len(self.text)
        self.pos = 0
        self.diagnostics = diagnostics if diagnostics is not None else DiagnosticBag(source.content)
        self._interp_brace_stack: list[int] = []

    def tokenize(self) -> list[Token]:
        tokens: list[Token] = []
        while True:
            self._skip_whitespace_and_comments()
            if self.pos >= self.length:
                eof_span = self.source.span(self.pos, self.pos)
                tokens.append(Token(TokenKind.EOF, "", eof_span))
                break
            tok = self._next_token()
            if tok is not None:
                tokens.append(tok)
        self.diagnostics.raise_if_errors()
        return tokens

    def _peek(self, offset: int = 0) -> str:
        idx = self.pos + offset
        if 0 <= idx < self.length:
            return self.text[idx]
        return ""

    def _advance(self, count: int = 1) -> str:
        ch = self.text[self.pos : self.pos + count]
        self.pos += count
        return ch

    def _skip_whitespace_and_comments(self) -> None:
        while self.pos < self.length:
            ch = self._peek()
            if ch in (" ", "\t", "\n", "\r", "\f", "\v"):
                self.pos += 1
                continue
            if ch == "-" and self._peek(1) == "-":
                self.pos += 2
                if self._peek() == "[":
                    sep = self._match_long_bracket_open()
                    if sep is not None:
                        self._consume_long_bracket_body(sep, is_comment=True)
                        continue
                while self.pos < self.length and self._peek() != "\n":
                    self.pos += 1
                continue
            break

    def _match_long_bracket_open(self) -> int | None:
        if self._peek() != "[":
            return None
        idx = self.pos + 1
        eq_count = 0
        while idx < self.length and self.text[idx] == "=":
            eq_count += 1
            idx += 1
        if idx < self.length and self.text[idx] == "[":
            return eq_count
        return None

    def _consume_long_bracket_body(self, eq_count: int, is_comment: bool) -> str:
        start_pos = self.pos
        self.pos += 2 + eq_count
        if self._peek() == "\n":
            self.pos += 1
        body_start = self.pos
        closing = "]" + ("=" * eq_count) + "]"
        close_idx = self.text.find(closing, self.pos)
        if close_idx == -1:
            self.pos = self.length
            kind_name = "comment" if is_comment else "string"
            self.diagnostics.error(
                "E1001",
                f"Unterminated long bracket {kind_name} (expected '{closing}')",
                self.source.span(start_pos, self.pos),
            )
            return ""
        content = self.text[body_start:close_idx]
        self.pos = close_idx + len(closing)
        return content

    def _next_token(self) -> Token | None:
        start = self.pos
        ch = self._peek()

        if ch == "}" and self._interp_brace_stack and self._interp_brace_stack[-1] == 0:
            self._interp_brace_stack.pop()
            self.pos += 1
            return self._scan_interpolated_string(start, is_start=False)

        if ch == "{":
            if self._interp_brace_stack:
                self._interp_brace_stack[-1] += 1
            self.pos += 1
            return Token(TokenKind.LBRACE, "{", self.source.span(start, self.pos))

        if ch == "}":
            if self._interp_brace_stack and self._interp_brace_stack[-1] > 0:
                self._interp_brace_stack[-1] -= 1
            self.pos += 1
            return Token(TokenKind.RBRACE, "}", self.source.span(start, self.pos))

        if ch == "`":
            self.pos += 1
            return self._scan_interpolated_string(start, is_start=True)

        if ch in ("'", '"'):
            return self._scan_short_string()

        if ch == "[":
            sep = self._match_long_bracket_open()
            if sep is not None:
                content = self._consume_long_bracket_body(sep, is_comment=False)
                span = self.source.span(start, self.pos)
                return Token(TokenKind.STRING, self.text[start : self.pos], span, str_value=content)
            self.pos += 1
            return Token(TokenKind.LBRACKET, "[", self.source.span(start, self.pos))

        if ch.isdigit() or (ch == "." and self._peek(1).isdigit()):
            return self._scan_number()

        if ch.isalpha() or ch == "_":
            return self._scan_identifier_or_keyword()

        return self._scan_operator_or_punct()

    def _scan_identifier_or_keyword(self) -> Token:
        start = self.pos
        while self.pos < self.length and (self._peek().isalnum() or self._peek() == "_"):
            self.pos += 1
        lexeme = self.text[start : self.pos]
        kind = KEYWORDS.get(lexeme, TokenKind.IDENT)
        span = self.source.span(start, self.pos)
        return Token(kind, lexeme, span)

    def _scan_number(self) -> Token:
        start = self.pos
        if self._peek() == "0" and self._peek(1) in ("x", "X"):
            self.pos += 2
            while self.pos < self.length and (self._peek() in "0123456789abcdefABCDEF_"):
                self.pos += 1
            if self._peek() == ".":
                self.pos += 1
                while self.pos < self.length and (self._peek() in "0123456789abcdefABCDEF_"):
                    self.pos += 1
            if self._peek() in ("p", "P"):
                self.pos += 1
                if self._peek() in ("+", "-"):
                    self.pos += 1
                while self.pos < self.length and (self._peek().isdigit() or self._peek() == "_"):
                    self.pos += 1
            raw = self.text[start : self.pos]
            cleaned = raw.replace("_", "")
            try:
                if "." in cleaned or "p" in cleaned.lower():
                    val = float.fromhex(cleaned)
                else:
                    val = float(int(cleaned, 16))
            except ValueError:
                self.diagnostics.error("E1002", f"Malformed hexadecimal number literal '{raw}'", self.source.span(start, self.pos))
                val = 0.0
            return Token(TokenKind.NUMBER, raw, self.source.span(start, self.pos), num_value=val)

        if self._peek() == "0" and self._peek(1) in ("b", "B"):
            self.pos += 2
            while self.pos < self.length and self._peek() in ("0", "1", "_"):
                self.pos += 1
            raw = self.text[start : self.pos]
            cleaned = raw[2:].replace("_", "")
            if not cleaned:
                self.diagnostics.error("E1003", f"Malformed binary number literal '{raw}'", self.source.span(start, self.pos))
                val = 0.0
            else:
                val = float(int(cleaned, 2))
            return Token(TokenKind.NUMBER, raw, self.source.span(start, self.pos), num_value=val)

        while self.pos < self.length and (self._peek().isdigit() or self._peek() == "_"):
            self.pos += 1
        if self._peek() == "." and self._peek(1) != ".":
            self.pos += 1
            while self.pos < self.length and (self._peek().isdigit() or self._peek() == "_"):
                self.pos += 1
        if self._peek() in ("e", "E"):
            self.pos += 1
            if self._peek() in ("+", "-"):
                self.pos += 1
            exp_start = self.pos
            while self.pos < self.length and (self._peek().isdigit() or self._peek() == "_"):
                self.pos += 1
            if self.pos == exp_start:
                self.diagnostics.error("E1004", "Malformed exponent in number literal", self.source.span(start, self.pos))

        raw = self.text[start : self.pos]
        cleaned = raw.replace("_", "")
        try:
            val = float(cleaned)
        except ValueError:
            self.diagnostics.error("E1004", f"Malformed number literal '{raw}'", self.source.span(start, self.pos))
            val = 0.0
        return Token(TokenKind.NUMBER, raw, self.source.span(start, self.pos), num_value=val)

    def _scan_escape_sequence(self, start_pos: int) -> str:
        esc = self._advance()
        simple = {
            "a": "\a",
            "b": "\b",
            "f": "\f",
            "n": "\n",
            "r": "\r",
            "t": "\t",
            "v": "\v",
            "\\": "\\",
            "'": "'",
            '"': '"',
            "`": "`",
            "{": "{",
            "}": "}",
            "\n": "\n",
        }
        if esc in simple:
            return simple[esc]
        if esc == "z":
            while self.pos < self.length and self._peek() in (" ", "\t", "\n", "\r", "\f", "\v"):
                self.pos += 1
            return ""
        if esc == "x":
            hex_digits = self._advance(2)
            if len(hex_digits) == 2 and all(c in "0123456789abcdefABCDEF" for c in hex_digits):
                return chr(int(hex_digits, 16))
            self.diagnostics.error("E1005", "Invalid \\xHH hex escape sequence in string", self.source.span(start_pos, self.pos))
            return ""
        if esc == "u":
            if self._peek() != "{":
                self.diagnostics.error("E1006", "Expected '{' after \\u in unicode escape", self.source.span(start_pos, self.pos))
                return ""
            self.pos += 1
            u_start = self.pos
            while self.pos < self.length and self._peek() not in ("}", "\n"):
                self.pos += 1
            hex_str = self.text[u_start : self.pos].replace("_", "")
            if self._peek() == "}":
                self.pos += 1
            else:
                self.diagnostics.error("E1006", "Unterminated \\u{...} escape", self.source.span(start_pos, self.pos))
                return ""
            try:
                codepoint = int(hex_str, 16)
                return chr(codepoint)
            except (ValueError, OverflowError):
                self.diagnostics.error("E1006", f"Invalid unicode codepoint '\\u{{{hex_str}}}'", self.source.span(start_pos, self.pos))
                return ""
        if esc.isdigit():
            digits = esc
            for _ in range(2):
                if self._peek().isdigit():
                    digits += self._advance()
                else:
                    break
            val = int(digits, 10)
            if val > 255:
                self.diagnostics.error("E1007", f"Decimal escape \\{digits} exceeds 255", self.source.span(start_pos, self.pos))
                return ""
            return chr(val)
        return esc

    def _scan_short_string(self) -> Token:
        start = self.pos
        quote = self._advance()
        chars: list[str] = []
        while self.pos < self.length:
            ch = self._peek()
            if ch == quote:
                self.pos += 1
                raw = self.text[start : self.pos]
                return Token(TokenKind.STRING, raw, self.source.span(start, self.pos), str_value="".join(chars))
            if ch == "\n":
                self.diagnostics.error("E1008", "Unterminated string literal before newline", self.source.span(start, self.pos))
                return Token(TokenKind.STRING, self.text[start : self.pos], self.source.span(start, self.pos), str_value="".join(chars))
            if ch == "\\":
                self.pos += 1
                if self.pos < self.length:
                    chars.append(self._scan_escape_sequence(start))
                continue
            chars.append(self._advance())
        self.diagnostics.error("E1008", "Unterminated string literal at end of file", self.source.span(start, self.pos))
        return Token(TokenKind.STRING, self.text[start : self.pos], self.source.span(start, self.pos), str_value="".join(chars))

    def _scan_interpolated_string(self, start: int, is_start: bool) -> Token:
        chars: list[str] = []
        while self.pos < self.length:
            ch = self._peek()
            if ch == "`":
                self.pos += 1
                kind = TokenKind.INTERP_FULL if is_start else TokenKind.INTERP_END
                return Token(kind, self.text[start : self.pos], self.source.span(start, self.pos), str_value="".join(chars))
            if ch == "{":
                self.pos += 1
                if self._peek() == "{":
                    self.diagnostics.error(
                        "E1009",
                        "Double brace '{{' is not permitted in Luau interpolated strings; escape with '\\{'",
                        self.source.span(start, self.pos),
                    )
                self._interp_brace_stack.append(0)
                kind = TokenKind.INTERP_BEGIN if is_start else TokenKind.INTERP_MID
                return Token(kind, self.text[start : self.pos], self.source.span(start, self.pos), str_value="".join(chars))
            if ch == "\n":
                self.diagnostics.error("E1010", "Unterminated interpolated string literal", self.source.span(start, self.pos))
                break
            if ch == "\\":
                self.pos += 1
                if self.pos < self.length:
                    chars.append(self._scan_escape_sequence(start))
                continue
            chars.append(self._advance())
        self.diagnostics.error("E1010", "Unterminated interpolated string literal at EOF", self.source.span(start, self.pos))
        kind = TokenKind.INTERP_FULL if is_start else TokenKind.INTERP_END
        return Token(kind, self.text[start : self.pos], self.source.span(start, self.pos), str_value="".join(chars))

    def _scan_operator_or_punct(self) -> Token | None:
        start = self.pos
        three = self.text[self.pos : self.pos + 3]
        if three == "...":
            self.pos += 3
            return Token(TokenKind.ELLIPSIS, "...", self.source.span(start, self.pos))
        if three == "//=":
            self.pos += 3
            return Token(TokenKind.DSLASH_EQ, "//=", self.source.span(start, self.pos))
        if three == "..=":
            self.pos += 3
            return Token(TokenKind.CONCAT_EQ, "..=", self.source.span(start, self.pos))

        two = self.text[self.pos : self.pos + 2]
        two_map = {
            "//": TokenKind.DSLASH,
            "+=": TokenKind.PLUS_EQ,
            "-=": TokenKind.MINUS_EQ,
            "*=": TokenKind.STAR_EQ,
            "/=": TokenKind.SLASH_EQ,
            "%=": TokenKind.PERCENT_EQ,
            "^=": TokenKind.CARET_EQ,
            "==": TokenKind.EQ,
            "~=": TokenKind.NE,
            "<=": TokenKind.LE,
            ">=": TokenKind.GE,
            "..": TokenKind.CONCAT,
            "::": TokenKind.DCOLON,
            "->": TokenKind.ARROW,
        }
        if two in two_map:
            self.pos += 2
            return Token(two_map[two], two, self.source.span(start, self.pos))

        one = self._advance()
        one_map = {
            "+": TokenKind.PLUS,
            "-": TokenKind.MINUS,
            "*": TokenKind.STAR,
            "/": TokenKind.SLASH,
            "%": TokenKind.PERCENT,
            "^": TokenKind.CARET,
            "#": TokenKind.HASH,
            "&": TokenKind.AMP,
            "|": TokenKind.PIPE,
            "?": TokenKind.QUESTION,
            "<": TokenKind.LT,
            ">": TokenKind.GT,
            "=": TokenKind.ASSIGN,
            "(": TokenKind.LPAREN,
            ")": TokenKind.RPAREN,
            "]": TokenKind.RBRACKET,
            ";": TokenKind.SEMICOLON,
            ":": TokenKind.COLON,
            ",": TokenKind.COMMA,
            ".": TokenKind.DOT,
        }
        if one in one_map:
            return Token(one_map[one], one, self.source.span(start, self.pos))

        self.diagnostics.error("E1011", f"Unexpected character {one!r}", self.source.span(start, self.pos))
        return None
