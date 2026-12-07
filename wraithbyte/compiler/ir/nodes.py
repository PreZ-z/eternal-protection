from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from wraithbyte.compiler.diagnostics import SourceSpan


class IRConstantKind(str, Enum):
    NIL = "NIL"
    BOOL = "BOOL"
    NUMBER = "NUMBER"
    STRING = "STRING"


class IRValueType(str, Enum):
    UNKNOWN = "UNKNOWN"
    NIL = "NIL"
    BOOL = "BOOL"
    NUMBER = "NUMBER"
    STRING = "STRING"
    TABLE = "TABLE"
    CLOSURE = "CLOSURE"
    DYNAMIC = "DYNAMIC"


@dataclass(frozen=True)
class IRConstant:
    kind: IRConstantKind
    value: Any = None


@dataclass(frozen=True)
class IRUpvalueDesc:
    index: int
    name: str
    in_stack: bool
    parent_slot: int


@dataclass(frozen=True)
class IRScopeDesc:
    scope_id: int
    parent_scope_id: int | None
    depth: int
    local_slots: tuple[int, ...]
    captured_slots: tuple[int, ...]


class IROp(str, Enum):
    LOAD_CONST = "LOAD_CONST"
    MOVE = "MOVE"
    BOX_CELL = "BOX_CELL"
    GET_CELL = "GET_CELL"
    SET_CELL = "SET_CELL"
    CLOSE_SCOPE = "CLOSE_SCOPE"
    ENV_GUARD = "ENV_GUARD"
    GET_UPVAL = "GET_UPVAL"
    SET_UPVAL = "SET_UPVAL"
    GET_GLOBAL = "GET_GLOBAL"
    SET_GLOBAL = "SET_GLOBAL"
    NEW_TABLE = "NEW_TABLE"
    GET_TABLE = "GET_TABLE"
    SET_TABLE = "SET_TABLE"
    APPEND_ARRAY = "APPEND_ARRAY"
    BINARY_OP = "BINARY_OP"
    UNARY_OP = "UNARY_OP"
    CLOSURE = "CLOSURE"
    CALL = "CALL"
    VARARG = "VARARG"
    UNPACK_TUPLE = "UNPACK_TUPLE"
    PREP_ITER = "PREP_ITER"
    JUMP = "JUMP"
    BRANCH = "BRANCH"
    RETURN = "RETURN"


TERMINATOR_OPS = frozenset({IROp.JUMP, IROp.BRANCH, IROp.RETURN})


@dataclass(frozen=True)
class IRInstruction:
    op: IROp
    dst: int | None
    args: tuple[Any, ...]
    span: SourceSpan
    type_hint: str = "ANY"


@dataclass
class IRBasicBlock:
    block_id: int
    label: str
    instructions: list[IRInstruction] = field(default_factory=list)
    predecessors: list[int] = field(default_factory=list)
    successors: list[int] = field(default_factory=list)
    scope_id: int = 0

    @property
    def is_terminated(self) -> bool:
        return bool(self.instructions) and self.instructions[-1].op in TERMINATOR_OPS


@dataclass
class IRFunctionProto:
    func_id: int
    debug_name: str
    num_params: int
    is_vararg: bool
    num_locals: int
    num_temps: int
    captured_locals: tuple[int, ...]
    upvalues: tuple[IRUpvalueDesc, ...]
    constants: list[IRConstant]
    child_protos: list[int]
    blocks: list[IRBasicBlock]
    span: SourceSpan
    scopes: tuple[IRScopeDesc, ...] = ()
    slot_types: dict[int, str] = field(default_factory=dict)
    return_type: str | None = None
    vm_hint: str | None = None
    is_guardian: bool = False

    @property
    def total_slots(self) -> int:
        return self.num_locals + self.num_temps

    def add_constant(self, kind: IRConstantKind, value: Any = None) -> int:
        import math
        cand = IRConstant(kind=kind, value=value)
        for idx, existing in enumerate(self.constants):
            if existing.kind == cand.kind and existing.value == cand.value and type(existing.value) is type(cand.value):
                if kind == IRConstantKind.NUMBER and existing.value == 0.0:
                    if math.copysign(1.0, float(existing.value)) != math.copysign(1.0, float(cand.value)):
                        continue
                return idx
        idx = len(self.constants)
        self.constants.append(cand)
        return idx


@dataclass
class IRModule:
    source_name: str
    source_sha256: str
    functions: list[IRFunctionProto]
    entry_func_id: int = 0
