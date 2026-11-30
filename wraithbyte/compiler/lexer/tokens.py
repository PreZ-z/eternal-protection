from bisect import bisect_right
from dataclasses import dataclass
from enum import Enum
import hashlib

from wraithbyte.compiler.diagnostics import SourcePosition, SourceSpan


@dataclass(frozen=True)
class SourceFile:
    name: str
    content: str
    sha256: str
    line_starts: tuple[int, ...]

    @classmethod
    def from_string(cls, content: str, name: str = "<input.luau>") -> "SourceFile":
        normalized = content.replace("\r\n", "\n").replace("\r", "\n")
        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        starts = [0]
        for idx, ch in enumerate(normalized):
            if ch == "\n":
                starts.append(idx + 1)
        return cls(
            name=name,
            content=normalized,
            sha256=digest,
            line_starts=tuple(starts),
        )

    def position_at(self, offset: int) -> SourcePosition:
        clamped = max(0, min(offset, len(self.content)))
        line_idx = bisect_right(self.line_starts, clamped) - 1
        line_num = line_idx + 1
        col_num = (clamped - self.line_starts[line_idx]) + 1
        return SourcePosition(offset=clamped, line=line_num, column=col_num)

    def span(self, start_offset: int, end_offset: int) -> SourceSpan:
        return SourceSpan(
            file_name=self.name,
            start=self.position_at(start_offset),
            end=self.position_at(max(start_offset, end_offset)),
        )


class TokenKind(str, Enum):
    EOF = "EOF"
    IDENT = "IDENT"
    NUMBER = "NUMBER"
    STRING = "STRING"
    INTERP_FULL = "INTERP_FULL"
    INTERP_BEGIN = "INTERP_BEGIN"
    INTERP_MID = "INTERP_MID"
    INTERP_END = "INTERP_END"

    AND = "and"
    BREAK = "break"
    DO = "do"
    ELSE = "else"
    ELSEIF = "elseif"
    END = "end"
    FALSE = "false"
    FOR = "for"
    FUNCTION = "function"
    IF = "if"
    IN = "in"
    LOCAL = "local"
    NIL = "nil"
    NOT = "not"
    OR = "or"
    REPEAT = "repeat"
    RETURN = "return"
    THEN = "then"
    TRUE = "true"
    UNTIL = "until"
    WHILE = "while"

    PLUS = "+"
    MINUS = "-"
    STAR = "*"
    SLASH = "/"
    DSLASH = "//"
    PERCENT = "%"
    CARET = "^"
    HASH = "#"
    AMP = "&"
    PIPE = "|"
    QUESTION = "?"

    PLUS_EQ = "+="
    MINUS_EQ = "-="
    STAR_EQ = "*="
    SLASH_EQ = "/="
    DSLASH_EQ = "//="
    PERCENT_EQ = "%="
    CARET_EQ = "^="
    CONCAT_EQ = "..="

    EQ = "=="
    NE = "~="
    LE = "<="
    GE = ">="
    LT = "<"
    GT = ">"
    ASSIGN = "="

    LPAREN = "("
    RPAREN = ")"
    LBRACE = "{"
    RBRACE = "}"
    LBRACKET = "["
    RBRACKET = "]"
    SEMICOLON = ";"
    COLON = ":"
    DCOLON = "::"
    COMMA = ","
    DOT = "."
    CONCAT = ".."
    ELLIPSIS = "..."
    ARROW = "->"


KEYWORDS: dict[str, TokenKind] = {
    "and": TokenKind.AND,
    "break": TokenKind.BREAK,
    "do": TokenKind.DO,
    "else": TokenKind.ELSE,
    "elseif": TokenKind.ELSEIF,
    "end": TokenKind.END,
    "false": TokenKind.FALSE,
    "for": TokenKind.FOR,
    "function": TokenKind.FUNCTION,
    "if": TokenKind.IF,
    "in": TokenKind.IN,
    "local": TokenKind.LOCAL,
    "nil": TokenKind.NIL,
    "not": TokenKind.NOT,
    "or": TokenKind.OR,
    "repeat": TokenKind.REPEAT,
    "return": TokenKind.RETURN,
    "then": TokenKind.THEN,
    "true": TokenKind.TRUE,
    "until": TokenKind.UNTIL,
    "while": TokenKind.WHILE,
}


@dataclass(frozen=True)
class Token:
    kind: TokenKind
    lexeme: str
    span: SourceSpan
    num_value: float | None = None
    str_value: str | None = None
