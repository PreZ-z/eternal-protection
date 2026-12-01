from dataclasses import dataclass
from enum import Enum
import struct
from typing import Any


class VMBOp(str, Enum):
    B_PUSHK = "B_PUSHK"
    B_PUSHNIL = "B_PUSHNIL"
    B_PUSHTRUE = "B_PUSHTRUE"
    B_PUSHFALSE = "B_PUSHFALSE"
    B_POP = "B_POP"
    B_DUP = "B_DUP"
    B_LOADL = "B_LOADL"
    B_STOREL = "B_STOREL"
    B_BOXCELL = "B_BOXCELL"
    B_LOADCELL = "B_LOADCELL"
    B_STORECELL = "B_STORECELL"
    B_LOADUP = "B_LOADUP"
    B_STOREUP = "B_STOREUP"
    B_LOADENV = "B_LOADENV"
    B_STOREENV = "B_STOREENV"
    B_NEWTBL = "B_NEWTBL"
    B_GETTBL = "B_GETTBL"
    B_SETTBL = "B_SETTBL"
    B_APPARR = "B_APPARR"
    B_ADD = "B_ADD"
    B_SUB = "B_SUB"
    B_MUL = "B_MUL"
    B_DIV = "B_DIV"
    B_IDIV = "B_IDIV"
    B_MOD = "B_MOD"
    B_POW = "B_POW"
    B_CONCAT = "B_CONCAT"
    B_EQ = "B_EQ"
    B_NE = "B_NE"
    B_LT = "B_LT"
    B_LE = "B_LE"
    B_GT = "B_GT"
    B_GE = "B_GE"
    B_NEG = "B_NEG"
    B_NOT = "B_NOT"
    B_LEN = "B_LEN"
    B_JMP = "B_JMP"
    B_JMPT = "B_JMPT"
    B_JMPF = "B_JMPF"
    B_CLOSURE = "B_CLOSURE"
    B_CALL = "B_CALL"
    B_VARARG = "B_VARARG"
    B_PREPITER = "B_PREPITER"
    B_RET = "B_RET"
    B_LOAD2 = "B_LOAD2"
    B_LOADK_STOREL = "B_LOADK_STOREL"
    B_ADD_STOREL = "B_ADD_STOREL"
    B_SUB_STOREL = "B_SUB_STOREL"
    B_MUL_STOREL = "B_MUL_STOREL"


VMB_ALL_MNEMONICS: tuple[str, ...] = tuple(op.value for op in VMBOp)


VMB_OPERAND_ARITY: dict[VMBOp, int] = {
    VMBOp.B_PUSHK: 1,
    VMBOp.B_PUSHNIL: 0,
    VMBOp.B_PUSHTRUE: 0,
    VMBOp.B_PUSHFALSE: 0,
    VMBOp.B_POP: 0,
    VMBOp.B_DUP: 0,
    VMBOp.B_LOADL: 1,
    VMBOp.B_STOREL: 1,
    VMBOp.B_BOXCELL: 1,
    VMBOp.B_LOADCELL: 1,
    VMBOp.B_STORECELL: 1,
    VMBOp.B_LOADUP: 1,
    VMBOp.B_STOREUP: 1,
    VMBOp.B_LOADENV: 1,
    VMBOp.B_STOREENV: 1,
    VMBOp.B_NEWTBL: 2,
    VMBOp.B_GETTBL: 0,
    VMBOp.B_SETTBL: 0,
    VMBOp.B_APPARR: 2,
    VMBOp.B_ADD: 0,
    VMBOp.B_SUB: 0,
    VMBOp.B_MUL: 0,
    VMBOp.B_DIV: 0,
    VMBOp.B_IDIV: 0,
    VMBOp.B_MOD: 0,
    VMBOp.B_POW: 0,
    VMBOp.B_CONCAT: 0,
    VMBOp.B_EQ: 0,
    VMBOp.B_NE: 0,
    VMBOp.B_LT: 0,
    VMBOp.B_LE: 0,
    VMBOp.B_GT: 0,
    VMBOp.B_GE: 0,
    VMBOp.B_NEG: 0,
    VMBOp.B_NOT: 0,
    VMBOp.B_LEN: 0,
    VMBOp.B_JMP: 1,
    VMBOp.B_JMPT: 1,
    VMBOp.B_JMPF: 1,
    VMBOp.B_CLOSURE: 1,
    VMBOp.B_CALL: 2,
    VMBOp.B_VARARG: 1,
    VMBOp.B_PREPITER: 0,
    VMBOp.B_RET: 2,
    VMBOp.B_LOAD2: 2,
    VMBOp.B_LOADK_STOREL: 2,
    VMBOp.B_ADD_STOREL: 1,
    VMBOp.B_SUB_STOREL: 1,
    VMBOp.B_MUL_STOREL: 1,
}


VMB_TAG_NIL = 0x10
VMB_TAG_BOOL_F = 0x20
VMB_TAG_BOOL_T = 0x21
VMB_TAG_F64_BE = 0x30
VMB_TAG_UTF8 = 0x40


@dataclass(frozen=True)
class VMBConstant:
    tag: int
    value: Any = None


@dataclass(frozen=True)
class VMBInstruction:
    op: VMBOp
    operands: tuple[int, ...] = ()


@dataclass
class VMBPrototype:
    proto_id: int
    debug_name: str
    num_params: int
    is_vararg: bool
    num_locals: int
    max_stack_depth: int
    constants: list[VMBConstant]
    upvalues: tuple[tuple[int, int], ...]
    captured_locals: tuple[int, ...]
    instructions: list[VMBInstruction]


def encode_uleb128(value: int) -> bytes:
    if value < 0:
        raise ValueError(f"ULEB128 requires non-negative integer (got {value})")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value != 0:
            byte |= 0x80
        out.append(byte)
        if value == 0:
            break
    return bytes(out)


def decode_uleb128(buf: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    pos = offset
    while True:
        if pos >= len(buf):
            raise ValueError("Truncated ULEB128 integer in WB1B stream")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
        if shift >= 35:
            raise ValueError("ULEB128 integer overflow (>32 bits) in WB1B stream")


def fnv1a_32(data: bytes, init: int = 0x811C9DC5) -> int:
    h = init & 0xFFFFFFFF
    for b in data:
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def mask_vmb_instruction_stream(
    raw_stream: bytes,
    stream_iv: int,
    proto_id: int,
    stream_step: int = 19,
    stream_add: int = 0x5A,
) -> bytes:
    state = (stream_iv ^ ((proto_id + 11) * 0x45D9F3B)) & 0xFF
    out = bytearray(len(raw_stream))
    for i, b in enumerate(raw_stream):
        k = (state + i * stream_step + stream_add) & 0xFF
        enc = b ^ k
        out[i] = enc
        state = (enc ^ k ^ ((i + 1) * 7)) & 0xFF
    return bytes(out)


def unmask_vmb_instruction_stream(
    enc_stream: bytes,
    stream_iv: int,
    proto_id: int,
    stream_step: int = 19,
    stream_add: int = 0x5A,
) -> bytes:
    state = (stream_iv ^ ((proto_id + 11) * 0x45D9F3B)) & 0xFF
    out = bytearray(len(enc_stream))
    for i, enc in enumerate(enc_stream):
        k = (state + i * stream_step + stream_add) & 0xFF
        out[i] = enc ^ k
        state = (enc ^ k ^ ((i + 1) * 7)) & 0xFF
    return bytes(out)


class WB1BSerializer:
    MAGIC = b"WB1B"
    VERSION = 0x03

    @classmethod
    def serialize(
        cls,
        prototypes: list[VMBPrototype],
        opcode_map: dict[str, int],
        stream_iv: int,
        const_add_key: int,
        opcode_aliases: dict[str, tuple[int, ...]] | None = None,
        handler_shuffle: tuple[str, ...] | None = None,
        const_stride: int = 17,
        stream_step: int = 19,
        stream_add: int = 0x5A,
        str_iv_lo: int = 11,
        str_iv_hi: int = 17,
    ) -> bytes:
        mnem_to_hidx: dict[str, int] = {}
        if handler_shuffle:
            mnem_to_hidx = {m: i + 1 for i, m in enumerate(handler_shuffle)}

        inv_map: dict[int, str] = {v: k for k, v in opcode_map.items()}
        dispatch_entries: list[tuple[int, int]] = []
        for code, mnem in sorted(inv_map.items()):
            h = mnem_to_hidx.get(mnem, 0)
            if h:
                dispatch_entries.append((code & 0xFF, h & 0xFF))
        if opcode_aliases:
            seen_codes = {c for c, _ in dispatch_entries}
            for mnem, alias_codes in opcode_aliases.items():
                h = mnem_to_hidx.get(mnem, 0)
                if not h:
                    continue
                for ac in alias_codes:
                    if ac not in seen_codes:
                        dispatch_entries.append((ac & 0xFF, h & 0xFF))
                        seen_codes.add(ac)

        arity_entries: list[tuple[int, int]] = []
        if handler_shuffle:
            for i, mnem in enumerate(handler_shuffle):
                try:
                    op = VMBOp(mnem)
                    arity_entries.append(((i + 1) & 0xFF, VMB_OPERAND_ARITY[op] & 0xFF))
                except (KeyError, ValueError):
                    pass

        chunks: list[bytes] = [
            cls.MAGIC,
            struct.pack(">BI", cls.VERSION, stream_iv & 0xFFFFFFFF),
            struct.pack(">B", len(dispatch_entries)),
        ]
        for code, hidx in dispatch_entries:
            chunks.append(struct.pack(">BB", code, hidx))
        chunks.append(struct.pack(">B", len(arity_entries)))
        for hidx, arity in arity_entries:
            chunks.append(struct.pack(">BB", hidx, arity))
        chunks.append(encode_uleb128(len(prototypes)))

        for proto in prototypes:
            p_buf: list[bytes] = []
            flags = 0x01 if proto.is_vararg else 0x00
            p_buf.append(encode_uleb128(proto.proto_id))
            p_buf.append(struct.pack(">B", flags))
            p_buf.append(encode_uleb128(proto.num_params))
            p_buf.append(encode_uleb128(proto.num_locals))
            p_buf.append(encode_uleb128(proto.max_stack_depth))

            p_buf.append(encode_uleb128(len(proto.constants)))
            for k_idx, c in enumerate(proto.constants):
                p_buf.append(struct.pack(">B", c.tag))
                if c.tag in (VMB_TAG_NIL, VMB_TAG_BOOL_F, VMB_TAG_BOOL_T):
                    pass
                elif c.tag == VMB_TAG_F64_BE:
                    p_buf.append(struct.pack(">d", float(c.value)))
                elif c.tag == VMB_TAG_UTF8:
                    raw_s = str(c.value).encode("utf-8")
                    str_iv = (proto.proto_id * str_iv_lo + k_idx * str_iv_hi) & 0xFF
                    enc_s = bytes(((b + const_add_key + idx * const_stride + str_iv) & 0xFF) for idx, b in enumerate(raw_s))
                    p_buf.append(encode_uleb128(len(enc_s)))
                    p_buf.append(enc_s)
                else:
                    raise ValueError(f"Unknown WB1B constant tag {c.tag:#x}")

            p_buf.append(encode_uleb128(len(proto.upvalues)))
            for mode, p_slot in proto.upvalues:
                p_buf.append(struct.pack(">B", mode))
                p_buf.append(encode_uleb128(p_slot))

            p_buf.append(encode_uleb128(len(proto.captured_locals)))
            for cap in proto.captured_locals:
                p_buf.append(encode_uleb128(cap))

            inst_bytes_list: list[bytes] = []
            for idx, inst in enumerate(proto.instructions):
                arity = VMB_OPERAND_ARITY[inst.op]
                if len(inst.operands) != arity:
                    raise ValueError(f"Operand count mismatch for {inst.op}")
                aliases = opcode_aliases.get(inst.op.value) if opcode_aliases else None
                if aliases and len(aliases) > 1:
                    op_num = aliases[(proto.proto_id + idx) % len(aliases)]
                else:
                    op_num = opcode_map[inst.op.value]
                inst_bytes_list.append(struct.pack(">B", op_num))
                for operand in inst.operands:
                    inst_bytes_list.append(encode_uleb128(operand))

            raw_inst_stream = b"".join(inst_bytes_list)
            masked_stream = mask_vmb_instruction_stream(raw_inst_stream, stream_iv, proto.proto_id, stream_step, stream_add)

            p_buf.append(encode_uleb128(len(proto.instructions)))
            p_buf.append(encode_uleb128(len(masked_stream)))
            p_buf.append(masked_stream)

            proto_payload = b"".join(p_buf)
            tag = fnv1a_32(proto_payload, init=stream_iv & 0xFFFFFFFF)
            chunks.append(proto_payload)
            chunks.append(struct.pack(">I", tag))

        return b"".join(chunks)
