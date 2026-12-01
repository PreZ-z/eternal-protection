import struct
import zlib

from wraithbyte.diversification import WraithDRBG
from wraithbyte.virtualization.vm_a.bytecode import (
    LAYOUT_PERMUTATIONS,
    VMAOp,
    VMA_TAG_F64,
    VMA_TAG_FALSE,
    VMA_TAG_NIL,
    VMA_TAG_STR,
    VMA_TAG_STR_IDX,
    VMA_TAG_TRUE,
    WB1ASerializer,
    unpack_vma_instruction_word,
    vma_word_mask,
)


class VMABytecodeValidationError(Exception):
    pass


def _derive_proto_key_a(master_seed: bytes, proto_id: int) -> int:
    drbg = WraithDRBG(master_seed + struct.pack("<I", proto_id), "PROTO_KEY_A_V1")
    return drbg.rand_u32() | 0x01010101


class VMABytecodeValidator:
    MAX_REGS_LIMIT = 4096
    MAX_INSTS_LIMIT = 262144
    MAX_CONSTS_LIMIT = 65535

    def validate_blob(
        self,
        blob: bytes,
        inverse_opcode_map: dict[int, str],
        const_xor_key: int,
        master_seed: bytes = b"",
        header_order_a: int = 0,
        known_proto_ids: set[int] | None = None,
        const_stride: int = 13,
        inst_pmix_lo: int = 0x9E3779B9,
        inst_pmix_hi: int = 0xC2B2AE35,
        inst_imix_lo: int = 0x85EBCA6B,
        inst_imix_hi: int = 0x27D4EB2F,
        str_iv_lo: int = 7,
        str_iv_hi: int = 13,
    ) -> int:
        if len(blob) < 12:
            raise VMABytecodeValidationError("WB1A payload truncated before header completion")

        magic = blob[:4]
        if magic != WB1ASerializer.MAGIC:
            raise VMABytecodeValidationError(f"Invalid WB1A magic header: {magic!r}")

        version = blob[4]
        _hoa = blob[5]
        layout_id = blob[6]
        (key_seed_salt,) = struct.unpack_from("<I", blob, 7)

        if version != WB1ASerializer.VERSION:
            raise VMABytecodeValidationError(f"Unsupported WB1A format version {version:#x}")

        if layout_id not in LAYOUT_PERMUTATIONS:
            raise VMABytecodeValidationError(f"Invalid WB1A layout permutation ID {layout_id}")

        offset = 11
        dispatch_count = blob[offset]
        offset += 1
        offset += dispatch_count * 2

        if offset + 2 > len(blob):
            raise VMABytecodeValidationError("WB1A pool count truncated after dispatch table")
        (pool_count,) = struct.unpack_from("<H", blob, offset)
        offset += 2

        for _ in range(pool_count):
            if offset + 4 > len(blob):
                raise VMABytecodeValidationError("WB1A pool entry length truncated")
            (slen,) = struct.unpack_from("<I", blob, offset)
            offset += 4
            if offset + slen > len(blob):
                raise VMABytecodeValidationError("WB1A pool entry data truncated")
            offset += slen

        if offset + 2 > len(blob):
            raise VMABytecodeValidationError("WB1A proto count truncated after pool")
        (proto_count,) = struct.unpack_from("<H", blob, offset)
        offset += 2

        for _ in range(proto_count):
            offset = self._validate_single_prototype(
                blob=blob,
                offset=offset,
                layout_id=layout_id,
                key_seed_salt=key_seed_salt,
                master_seed=master_seed,
                header_order_a=header_order_a,
                inverse_opcode_map=inverse_opcode_map,
                const_xor_key=const_xor_key,
                known_proto_ids=known_proto_ids,
                pool_count=pool_count,
                const_stride=const_stride,
                inst_pmix_lo=inst_pmix_lo,
                inst_pmix_hi=inst_pmix_hi,
                inst_imix_lo=inst_imix_lo,
                inst_imix_hi=inst_imix_hi,
                str_iv_lo=str_iv_lo,
                str_iv_hi=str_iv_hi,
            )

        if offset != len(blob):
            raise VMABytecodeValidationError(
                f"WB1A trailing unparsed bytes detected ({len(blob) - offset} bytes remain)"
            )
        return proto_count

    def _validate_single_prototype(
        self,
        blob: bytes,
        offset: int,
        layout_id: int,
        key_seed_salt: int,
        master_seed: bytes,
        header_order_a: int,
        inverse_opcode_map: dict[int, str],
        const_xor_key: int,
        known_proto_ids: set[int] | None,
        pool_count: int,
        const_stride: int = 13,
        inst_pmix_lo: int = 0x9E3779B9,
        inst_pmix_hi: int = 0xC2B2AE35,
        inst_imix_lo: int = 0x85EBCA6B,
        inst_imix_hi: int = 0x27D4EB2F,
        str_iv_lo: int = 7,
        str_iv_hi: int = 13,
    ) -> int:
        proto_start = offset
        if offset + 6 > len(blob):
            raise VMABytecodeValidationError("WB1A prototype header truncated")

        if header_order_a == 0:
            proto_id, num_params, is_vararg, max_regs = struct.unpack_from("<HBBH", blob, offset)
            offset += 6
        elif header_order_a == 1:
            max_regs, proto_id, is_vararg, num_params = struct.unpack_from("<HHBB", blob, offset)
            offset += 6
        elif header_order_a == 2:
            num_params, max_regs, proto_id, is_vararg = struct.unpack_from("<BHHB", blob, offset)
            offset += 6
        else:
            is_vararg, num_params, max_regs, proto_id = struct.unpack_from("<BBHH", blob, offset)
            offset += 6

        if is_vararg not in (0, 1):
            raise VMABytecodeValidationError(f"Invalid is_vararg flag {is_vararg} in WB1A prototype {proto_id}")

        if max_regs < 1 or max_regs > self.MAX_REGS_LIMIT:
            raise VMABytecodeValidationError(f"Invalid max_regs {max_regs} in WB1A prototype {proto_id}")

        if num_params > max_regs:
            raise VMABytecodeValidationError(f"num_params ({num_params}) exceeds max_regs ({max_regs})")

        if offset + 10 > len(blob):
            raise VMABytecodeValidationError("WB1A prototype counts+key truncated")
        num_upvals, num_captured, num_consts = struct.unpack_from("<HHH", blob, offset)
        offset += 6
        (proto_key,) = struct.unpack_from("<I", blob, offset)
        offset += 4

        if num_consts > self.MAX_CONSTS_LIMIT:
            raise VMABytecodeValidationError(f"Constant count {num_consts} exceeds limit")

        for _ in range(num_upvals):
            if offset + 3 > len(blob):
                raise VMABytecodeValidationError("WB1A upvalue descriptor truncated")
            in_stack, _ = struct.unpack_from("<BH", blob, offset)
            offset += 3
            if in_stack not in (0, 1):
                raise VMABytecodeValidationError(f"Invalid upvalue in_stack flag {in_stack}")

        for _ in range(num_captured):
            if offset + 2 > len(blob):
                raise VMABytecodeValidationError("WB1A captured local list truncated")
            (cap_reg,) = struct.unpack_from("<H", blob, offset)
            offset += 2
            if cap_reg >= max_regs:
                raise VMABytecodeValidationError(f"Captured local register {cap_reg} out of bounds ({max_regs})")

        const_tags: list[int] = []
        for k_idx in range(num_consts):
            if offset + 1 > len(blob):
                raise VMABytecodeValidationError("WB1A constant pool truncated")
            (tag,) = struct.unpack_from("<B", blob, offset)
            offset += 1
            const_tags.append(tag)
            if tag in (VMA_TAG_NIL, VMA_TAG_FALSE, VMA_TAG_TRUE):
                pass
            elif tag == VMA_TAG_F64:
                if offset + 8 > len(blob):
                    raise VMABytecodeValidationError("WB1A float64 constant truncated")
                offset += 8
            elif tag == VMA_TAG_STR_IDX:
                if offset + 2 > len(blob):
                    raise VMABytecodeValidationError("WB1A pool ref truncated")
                (pi,) = struct.unpack_from("<H", blob, offset)
                offset += 2
                if pi >= pool_count:
                    raise VMABytecodeValidationError(f"Pool index {pi} out of range ({pool_count})")
            elif tag == VMA_TAG_STR:
                if offset + 4 > len(blob):
                    raise VMABytecodeValidationError("WB1A legacy string constant length truncated")
                (slen,) = struct.unpack_from("<I", blob, offset)
                offset += 4
                if offset + slen > len(blob):
                    raise VMABytecodeValidationError("WB1A string constant payload truncated")
                offset += slen
            else:
                raise VMABytecodeValidationError(f"Invalid WB1A constant tag {tag:#x}")

        if offset + 2 > len(blob):
            raise VMABytecodeValidationError("WB1A call descriptor count truncated")
        (num_call_descs,) = struct.unpack_from("<H", blob, offset)
        offset += 2

        call_descs: list[tuple[int, int, tuple[int, ...]]] = []
        for _ in range(num_call_descs):
            if offset + 5 > len(blob):
                raise VMABytecodeValidationError("WB1A call descriptor truncated")
            flags, res_enc, num_args = struct.unpack_from("<BHH", blob, offset)
            offset += 5
            if offset + (2 * num_args) > len(blob):
                raise VMABytecodeValidationError("WB1A call descriptor args truncated")
            arg_regs = struct.unpack_from(f"<{num_args}H", blob, offset)
            offset += 2 * num_args
            for r in arg_regs:
                if r >= max_regs:
                    raise VMABytecodeValidationError(
                        f"Call descriptor argument register {r} out of bounds ({max_regs})"
                    )
            call_descs.append((flags, res_enc, arg_regs))

        if offset + 4 > len(blob):
            raise VMABytecodeValidationError("WB1A instruction count truncated")
        (num_insts,) = struct.unpack_from("<I", blob, offset)
        offset += 4

        if num_insts < 1 or num_insts > self.MAX_INSTS_LIMIT:
            raise VMABytecodeValidationError(f"Invalid instruction count {num_insts} in WB1A prototype {proto_id}")

        if offset + (8 * num_insts) > len(blob):
            raise VMABytecodeValidationError("WB1A instruction stream truncated")

        inst_bytes_start = offset
        offset += 8 * num_insts

        if offset + 4 > len(blob):
            raise VMABytecodeValidationError("WB1A prototype CRC32 trailer truncated")
        (stored_crc,) = struct.unpack_from("<I", blob, offset)
        computed_crc = zlib.crc32(blob[proto_start:offset]) & 0xFFFFFFFF
        if stored_crc != computed_crc:
            raise VMABytecodeValidationError(
                f"WB1A prototype {proto_id} CRC32 integrity mismatch ({stored_crc:#x} != {computed_crc:#x})"
            )
        offset += 4

        effective_key = _derive_proto_key_a(master_seed, proto_id) if master_seed else (key_seed_salt | 0x01010101)

        for idx in range(num_insts):
            word = blob[inst_bytes_start + idx * 8 : inst_bytes_start + (idx + 1) * 8]
            m_lo, m_hi = vma_word_mask(effective_key, proto_id, idx, inst_pmix_lo, inst_pmix_hi, inst_imix_lo, inst_imix_hi)
            try:
                op_num, a, b, c, _ = unpack_vma_instruction_word(word, layout_id, m_lo, m_hi)
            except ValueError as exc:
                raise VMABytecodeValidationError(str(exc)) from exc

            if op_num not in inverse_opcode_map:
                raise VMABytecodeValidationError(f"Unknown WB1A opcode number {op_num} at instruction {idx}")

            mnem = VMAOp(inverse_opcode_map[op_num])
            self._validate_decoded_instruction(
                mnem=mnem,
                a=a,
                b=b,
                c=c,
                max_regs=max_regs,
                num_consts=num_consts,
                const_tags=const_tags,
                num_upvals=num_upvals,
                num_insts=num_insts,
                call_descs=call_descs,
                known_proto_ids=known_proto_ids,
            )

        return offset

    def _validate_decoded_instruction(
        self,
        mnem: VMAOp,
        a: int,
        b: int,
        c: int,
        max_regs: int,
        num_consts: int,
        const_tags: list[int],
        num_upvals: int,
        num_insts: int,
        call_descs: list[tuple[int, int, tuple[int, ...]]],
        known_proto_ids: set[int] | None,
    ) -> None:
        def check_reg(r: int) -> None:
            if not (0 <= r < max_regs):
                raise VMABytecodeValidationError(f"Register {r} out of bounds (max {max_regs}) in {mnem.value}")

        if mnem == VMAOp.A_LOADK:
            check_reg(a)
            if not (0 <= b < num_consts):
                raise VMABytecodeValidationError(f"Constant index {b} out of bounds in A_LOADK")
        elif mnem == VMAOp.A_MOVE:
            check_reg(a)
            check_reg(b)
        elif mnem == VMAOp.A_BOXCELL:
            check_reg(a)
        elif mnem in (VMAOp.A_GETCELL, VMAOp.A_SETCELL):
            check_reg(a)
            check_reg(b)
        elif mnem == VMAOp.A_GETUPVAL:
            check_reg(a)
            if not (0 <= b < num_upvals):
                raise VMABytecodeValidationError(f"Upvalue index {b} out of bounds in A_GETUPVAL")
        elif mnem == VMAOp.A_SETUPVAL:
            if not (0 <= a < num_upvals):
                raise VMABytecodeValidationError(f"Upvalue index {a} out of bounds in A_SETUPVAL")
            check_reg(b)
        elif mnem in (VMAOp.A_GETENV, VMAOp.A_SETENV):
            check_reg(a)
            if not (0 <= b < num_consts) or const_tags[b] not in (VMA_TAG_STR, VMA_TAG_STR_IDX):
                raise VMABytecodeValidationError(f"{mnem.value} requires valid STRING constant index (got {b})")
        elif mnem == VMAOp.A_NEWTBL:
            check_reg(a)
        elif mnem in (
            VMAOp.A_GETTBL,
            VMAOp.A_SETTBL,
            VMAOp.A_ADD,
            VMAOp.A_SUB,
            VMAOp.A_MUL,
            VMAOp.A_DIV,
            VMAOp.A_IDIV,
            VMAOp.A_MOD,
            VMAOp.A_POW,
            VMAOp.A_CONCAT,
            VMAOp.A_EQ,
            VMAOp.A_NE,
            VMAOp.A_LT,
            VMAOp.A_LE,
            VMAOp.A_GT,
            VMAOp.A_GE,
            VMAOp.A_FMA,
            VMAOp.A_FMS,
        ):
            check_reg(a)
            check_reg(b)
            check_reg(c)
        elif mnem == VMAOp.A_GETTBLK:
            check_reg(a)
            check_reg(b)
            if not (0 <= c < num_consts):
                raise VMABytecodeValidationError(f"Constant index {c} out of bounds in A_GETTBLK")
        elif mnem == VMAOp.A_SETTBLK:
            check_reg(a)
            if not (0 <= b < num_consts):
                raise VMABytecodeValidationError(f"Constant index {b} out of bounds in A_SETTBLK")
            check_reg(c)
        elif mnem == VMAOp.A_APPARR:
            check_reg(a)
            check_reg(b)
        elif mnem in (VMAOp.A_NEG, VMAOp.A_NOT, VMAOp.A_LEN, VMAOp.A_NEZERO):
            check_reg(a)
            check_reg(b)
        elif mnem == VMAOp.A_JMP:
            if not (1 <= b <= num_insts):
                raise VMABytecodeValidationError(f"Jump target {b} out of bounds (1..{num_insts})")
        elif mnem in (VMAOp.A_JMPTRUE, VMAOp.A_JMPFALSE):
            check_reg(a)
            if not (1 <= b <= num_insts):
                raise VMABytecodeValidationError(f"Branch target {b} out of bounds (1..{num_insts})")
        elif mnem == VMAOp.A_CLOSURE:
            check_reg(a)
            if known_proto_ids is not None and b not in known_proto_ids:
                raise VMABytecodeValidationError(f"A_CLOSURE references unknown prototype {b}")
        elif mnem == VMAOp.A_CALL:
            check_reg(a)
            check_reg(b)
            if not (0 <= c < len(call_descs)):
                raise VMABytecodeValidationError(f"Call descriptor index {c} out of bounds")
        elif mnem == VMAOp.A_VARARG:
            check_reg(a)
        elif mnem == VMAOp.A_PREPITER:
            check_reg(a)
            check_reg(a + 1)
            check_reg(a + 2)
            if not (0 <= b < len(call_descs)):
                raise VMABytecodeValidationError(f"Call descriptor index {b} out of bounds in A_PREPITER")
        elif mnem == VMAOp.A_RET:
            if not (0 <= b < len(call_descs)):
                raise VMABytecodeValidationError(f"Call descriptor index {b} out of bounds in A_RET")
