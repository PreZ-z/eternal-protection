from dataclasses import dataclass
from enum import Enum
from typing import Sequence


class DiagnosticSeverity(str, Enum):
    ERROR = "ERROR"
    WARNING = "WARNING"
    INFO = "INFO"


@dataclass(frozen=True)
class SourcePosition:
    offset: int
    line: int
    column: int


@dataclass(frozen=True)
class SourceSpan:
    file_name: str
    start: SourcePosition
    end: SourcePosition

    def format_short(self) -> str:
        return f"{self.file_name}:{self.start.line}:{self.start.column}"


@dataclass(frozen=True)
class Diagnostic:
    code: str
    severity: DiagnosticSeverity
    message: str
    span: SourceSpan
    hint: str | None = None

    def format(self, source_text: str | None = None) -> str:
        header = f"[{self.severity.value} {self.code}] {self.span.format_short()}: {self.message}"
        lines = [header]
        if source_text is not None:
            raw_lines = source_text.splitlines()
            if 1 <= self.span.start.line <= len(raw_lines):
                src_line = raw_lines[self.span.start.line - 1]
                lines.append(f"  {self.span.start.line:4d} | {src_line}")
                caret_len = max(
                    1,
                    (self.span.end.column - self.span.start.column)
                    if self.span.end.line == self.span.start.line
                    else 1,
                )
                padding = " " * max(0, self.span.start.column - 1)
                lines.append(f"       | {padding}{'^' * caret_len}")
        if self.hint:
            lines.append(f"  Hint: {self.hint}")
        return "\n".join(lines)


class WraithCompilerError(Exception):
    def __init__(self, diagnostics: Sequence[Diagnostic], source_text: str | None = None) -> None:
        self.diagnostics = list(diagnostics)
        self.source_text = source_text
        formatted = "\n".join(d.format(source_text) for d in self.diagnostics)
        super().__init__(formatted)


class DiagnosticBag:
    def __init__(self, source_text: str | None = None) -> None:
        self._diagnostics: list[Diagnostic] = []
        self._source_text = source_text

    @property
    def diagnostics(self) -> list[Diagnostic]:
        return list(self._diagnostics)

    @property
    def has_errors(self) -> bool:
        return any(d.severity == DiagnosticSeverity.ERROR for d in self._diagnostics)

    def error(self, code: str, message: str, span: SourceSpan, hint: str | None = None) -> Diagnostic:
        diag = Diagnostic(
            code=code,
            severity=DiagnosticSeverity.ERROR,
            message=message,
            span=span,
            hint=hint,
        )
        self._diagnostics.append(diag)
        return diag

    def warning(self, code: str, message: str, span: SourceSpan, hint: str | None = None) -> Diagnostic:
        diag = Diagnostic(
            code=code,
            severity=DiagnosticSeverity.WARNING,
            message=message,
            span=span,
            hint=hint,
        )
        self._diagnostics.append(diag)
        return diag

    def raise_if_errors(self) -> None:
        if self.has_errors:
            raise WraithCompilerError(self._diagnostics, self._source_text)
