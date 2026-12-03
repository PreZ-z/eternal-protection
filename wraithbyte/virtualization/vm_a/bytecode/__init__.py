from dataclasses import dataclass
from enum import Enum
import struct
import zlib
from typing import Any

from wraithbyte.diversification import WraithDRBG


class VMAOp(str, Enum):
    A_LOADK = "A_LOADK"
    A_MOVE = "A_MOVE"
    A_BOXCELL = "A_BOXCELL"
    A_GETCELL = "A_GETCELL"
    A_SETCELL = "A_SETCELL"
    A_GETUPVAL = "A_GETUPVAL"
    A_SETUPVAL = "A_SETUPVAL"
    A_GETENV = "A_GETENV"
    A_SETENV = "A_SETENV"
    A_NEWTBL = "A_NEWTBL"
    A_GETTBL = "A_GETTBL"
    A_SETTBL = "A_SETTBL"
    A_APPARR = "A_APPARR"
    A_ADD = "A_ADD"
    A_SUB = "A_SUB"
    A_MUL = "A_MUL"
    A_DIV = "A_DIV"
    A_IDIV = "A_IDIV"
    A_MOD = "A_MOD"
    A_POW = "A_POW"
    A_CONCAT = "A_CONCAT"
    A_EQ = "A_EQ"
    A_NE = "A_NE"
    A_LT = "A_LT"
    A_LE = "A_LE"
    A_GT = "A_GT"
    A_GE = "A_GE"
    A_NEG = "A_NEG"
    A_NOT = "A_NOT"
    A_LEN = "A_LEN"
    A_JMP = "A_JMP"
    A_JMPTRUE = "A_JMPTRUE"
    A_JMPFALSE = "A_JMPFALSE"
    A_CLOSURE = "A_CLOSURE"
    A_CALL = "A_CALL"
    A_VARARG = "A_VARARG"
    A_PREPITER = "A_PREPITER"
    A_RET = "A_RET"
    A_FMA = "A_FMA"
    A_FMS = "A_FMS"
    A_GETTBLK = "A_GETTBLK"
    A_SETTBLK = "A_SETTBLK"
    A_NEZERO = "A_NEZERO"
    A_JMPNZ = "A_JMPNZ"
    A_INCR = "A_INCR"
    A_DECR = "A_DECR"
    A_ADD_K = "A_ADD_K"
    A_MUL_K = "A_MUL_K"
    A_EQ_K = "A_EQ_K"
    A_NEQ_K = "A_NEQ_K"


VMA_ALL_MNEMONICS: tuple[str, ...] = tuple(op.value for op in VMAOp)


LAYOUT_PERMUTATIONS: dict[int, tuple[int, int, int]] = {
    0: (0, 1, 2),
    1: (0, 2, 1),
    2: (1, 0, 2),
    3: (1, 2, 0),
    4: (2, 0, 1),
    5: (2, 1, 0),
}


@dataclass(frozen=True)
class VMAInstruction:
    op: VMAOp
    a: int
    b: int
    c: int


@dataclass(frozen=True)
class VMACallDescriptor:
    arg_regs: tuple[int, ...]
    last_is_multret: bool
    num_results: int


@dataclass(frozen=True)
class VMAConstant:
    tag: int
    value: Any = None


VMA_TAG_NIL = 0xA0
VMA_TAG_FALSE = 0xA1
VMA_TAG_TRUE = 0xA2
VMA_TAG_F64 = 0xA3
VMA_TAG_STR = 0xA4
VMA_TAG_STR_IDX = 0xA5


@dataclass
class VMAPrototype:
    proto_id: int
    debug_name: str
    num_params: int
    is_vararg: bool
    max_regs: int
    upvalues: tuple[tuple[int, int], ...]
    captured_locals: tuple[int, ...]
    constants: list[VMAConstant]
    call_descriptors: list[VMACallDescriptor]
    instructions: list[VMAInstruction]


def vma_word_mask(
    seed_salt: int,
    proto_id: int,
    inst_idx: int,
    pmix_lo: int = 0x9E3779B9,
    pmix_hi: int = 0xC2B2AE35,
    imix_lo: int = 0x85EBCA6B,
    imix_hi: int = 0x27D4EB2F,
) -> tuple[int, int]:
    lo = ((seed_salt ^ ((proto_id + 1) * pmix_lo) ^ ((inst_idx + 1) * imix_lo)) & 0xFFFFFFFF)
    hi = (((seed_salt >> 1) ^ ((proto_id + 7) * pmix_hi) ^ ((inst_idx + 3) * imix_hi)) & 0xFFFFFFFF)
    return lo, hi


def pack_vma_instruction_word(
    opcode_num: int,
    a: int,
    b: int,
    c: int,
    layout_id: int,
    mask_lo: int,
    mask_hi: int,
) -> bytes:
    fields = [a & 0xFFFF, b & 0xFFFF, c & 0xFFFF]
    p0, p1, p2 = LAYOUT_PERMUTATIONS[layout_id]
    f0, f1, f2 = fields[p0], fields[p1], fields[p2]
    chk = ((opcode_num * 31) + f0 + (f1 * 7) + (f2 * 13)) & 0xFF
    word_lo = ((opcode_num & 0xFF) | ((f0 & 0xFFFF) << 8) | ((f1 & 0xFF) << 24)) & 0xFFFFFFFF
    word_hi = (((f1 >> 8) & 0xFF) | ((f2 & 0xFFFF) << 8) | ((chk & 0xFF) << 24)) & 0xFFFFFFFF
    enc_lo = (word_lo ^ mask_lo) & 0xFFFFFFFF
    enc_hi = (word_hi ^ mask_hi) & 0xFFFFFFFF
    return struct.pack("<II", enc_lo, enc_hi)


def unpack_vma_instruction_word(
    raw_8bytes: bytes,
    layout_id: int,
    mask_lo: int,
    mask_hi: int,
) -> tuple[int, int, int, int, int]:
    enc_lo, enc_hi = struct.unpack("<II", raw_8bytes)
    word_lo = (enc_lo ^ mask_lo) & 0xFFFFFFFF
    word_hi = (enc_hi ^ mask_hi) & 0xFFFFFFFF
    opcode_num = word_lo & 0xFF
    f0 = (word_lo >> 8) & 0xFFFF
    f1 = ((word_lo >> 24) & 0xFF) | ((word_hi & 0xFF) << 8)
    f2 = (word_hi >> 8) & 0xFFFF
    chk = (word_hi >> 24) & 0xFF
    expected_chk = ((opcode_num * 31) + f0 + (f1 * 7) + (f2 * 13)) & 0xFF
    if chk != expected_chk:
        raise ValueError(f"WB1A instruction word checksum mismatch ({chk} != {expected_chk})")
    p0, p1, p2 = LAYOUT_PERMUTATIONS[layout_id]
    out = [0, 0, 0]
    out[p0] = f0
    out[p1] = f1
    out[p2] = f2
    return opcode_num, out[0], out[1], out[2], chk


def _derive_proto_key_a(master_seed: bytes, proto_id: int) -> int:
    drbg = WraithDRBG(master_seed + struct.pack("<I", proto_id), "PROTO_KEY_A_V1")
    return drbg.rand_u32() | 0x01010101


class WB1ASerializer:
    MAGIC = b"WB1A"
    VERSION = 0x03

    @classmethod
    def serialize(
        cls,
        prototypes: list[VMAPrototype],
        opcode_map: dict[str, int],
        layout_id: int,
        key_seed_salt: int,
        const_xor_key: int,
        master_seed: bytes = b"",
        header_order_a: int = 0,
        opcode_aliases: dict[str, tuple[int, ...]] | None = None,
        handler_shuffle: tuple[str, ...] | None = None,
        const_stride: int = 13,
        inst_pmix_lo: int = 0x9E3779B9,
        inst_pmix_hi: int = 0xC2B2AE35,
        inst_imix_lo: int = 0x85EBCA6B,
        inst_imix_hi: int = 0x27D4EB2F,
        str_iv_lo: int = 7,
        str_iv_hi: int = 13,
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

        pool: list[str] = []
        pool_lookup: dict[tuple[int, int], int] = {}
        for proto in prototypes:
            for k_idx, c in enumerate(proto.constants):
                if c.tag == VMA_TAG_STR:
                    s = str(c.value)
                    if s not in pool:
                        pool.append(s)
                    pool_lookup[(proto.proto_id, k_idx)] = pool.index(s)

        chunks: list[bytes] = [
            cls.MAGIC,
            struct.pack("<BBBIB", cls.VERSION, header_order_a & 0xFF, layout_id, key_seed_salt & 0xFFFFFFFF, len(dispatch_entries)),
        ]
        for code, hidx in dispatch_entries:
            chunks.append(struct.pack("<BB", code, hidx))

        pool_chunks: list[bytes] = [struct.pack("<H", len(pool))]
        for pi, s in enumerate(pool):
            raw_s = s.encode("utf-8")
            pool_key = (const_xor_key ^ ((pi * 55 + 19) & 0xFF)) & 0xFF
            enc_s = bytes(b ^ ((pool_key + j * const_stride) & 0xFF) for j, b in enumerate(raw_s))
            pool_chunks.append(struct.pack("<I", len(enc_s)))
            pool_chunks.append(enc_s)
        chunks.append(b"".join(pool_chunks))

        chunks.append(struct.pack("<H", len(prototypes)))

        for proto in prototypes:
            proto_key = _derive_proto_key_a(master_seed, proto.proto_id) if master_seed else (key_seed_salt | 0x01010101)
            p_buf: list[bytes] = []

            pid = proto.proto_id
            np_ = proto.num_params
            va = 1 if proto.is_vararg else 0
            mr = proto.max_regs

            if header_order_a == 0:
                p_buf.append(struct.pack("<HBBH", pid, np_, va, mr))
            elif header_order_a == 1:
                p_buf.append(struct.pack("<HHBB", mr, pid, va, np_))
            elif header_order_a == 2:
                p_buf.append(struct.pack("<BHHB", np_, mr, pid, va))
            else:
                p_buf.append(struct.pack("<BBHH", va, np_, mr, pid))

            p_buf.append(struct.pack("<HHH", len(proto.upvalues), len(proto.captured_locals), len(proto.constants)))
            p_buf.append(struct.pack("<I", proto_key & 0xFFFFFFFF))

            for in_stack, parent_slot in proto.upvalues:
                p_buf.append(struct.pack("<BH", in_stack, parent_slot))
            for cap_reg in proto.captured_locals:
                p_buf.append(struct.pack("<H", cap_reg))

            for k_idx, c in enumerate(proto.constants):
                p_buf.append(struct.pack("<B", c.tag if c.tag != VMA_TAG_STR else VMA_TAG_STR_IDX))
                if c.tag in (VMA_TAG_NIL, VMA_TAG_FALSE, VMA_TAG_TRUE):
                    pass
                elif c.tag == VMA_TAG_F64:
                    raw_bytes = struct.pack("<d", float(c.value))
                    f64_iv = (proto.proto_id * str_iv_lo + k_idx * str_iv_hi) & 0xFF
                    eff_key = (const_xor_key ^ f64_iv) & 0xFF
                    enc_bytes = bytes(b ^ ((eff_key + j * const_stride) & 0xFF) for j, b in enumerate(raw_bytes))
                    p_buf.append(enc_bytes)
                elif c.tag == VMA_TAG_STR:
                    pi = pool_lookup[(proto.proto_id, k_idx)]
                    p_buf.append(struct.pack("<H", pi))
                else:
                    raise ValueError(f"Unknown WB1A constant tag {c.tag:#x}")

            p_buf.append(struct.pack("<H", len(proto.call_descriptors)))
            for cd in proto.call_descriptors:
                flags = 1 if cd.last_is_multret else 0
                res_enc = 0xFFFF if cd.num_results == -1 else (cd.num_results & 0x7FFF)
                p_buf.append(struct.pack("<BHH", flags, res_enc, len(cd.arg_regs)))
                for r in cd.arg_regs:
                    p_buf.append(struct.pack("<H", r))

            p_buf.append(struct.pack("<I", len(proto.instructions)))
            for idx, inst in enumerate(proto.instructions):
                aliases = opcode_aliases.get(inst.op.value) if opcode_aliases else None
                if aliases and len(aliases) > 1:
                    op_num = aliases[(proto.proto_id + idx) % len(aliases)]
                else:
                    op_num = opcode_map[inst.op.value]
                m_lo, m_hi = vma_word_mask(proto_key, proto.proto_id, idx, inst_pmix_lo, inst_pmix_hi, inst_imix_lo, inst_imix_hi)
                word_bytes = pack_vma_instruction_word(
                    opcode_num=op_num,
                    a=inst.a,
                    b=inst.b,
                    c=inst.c,
                    layout_id=layout_id,
                    mask_lo=m_lo,
                    mask_hi=m_hi,
                )
                p_buf.append(word_bytes)

            proto_payload = b"".join(p_buf)
            crc = zlib.crc32(proto_payload) & 0xFFFFFFFF
            chunks.append(proto_payload)
            chunks.append(struct.pack("<I", crc))

        return b"".join(chunks)
