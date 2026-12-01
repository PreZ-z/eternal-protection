import struct

from wraithbyte.diversification import WraithDRBG
from wraithbyte.virtualization.vm_b.bytecode import (
    VMBOp,
    VMB_OPERAND_ARITY,
    VMB_TAG_BOOL_F,
    VMB_TAG_BOOL_T,
    VMB_TAG_F64_BE,
    VMB_TAG_NIL,
    VMB_TAG_UTF8,
    VMB_TAG_UTF8_IDX,
    WB1BSerializer,
    decode_uleb128,
    fnv1a_32,
    unmask_vmb_instruction_stream,
)


class VMBBytecodeValidationError(Exception):
    pass


def _derive_proto_stream_iv(master_seed: bytes, proto_id: int) -> int:
    drbg = WraithDRBG(master_seed + struct.pack("<I", proto_id), "PROTO_KEY_B_V1")
    return drbg.rand_u32()


class VMBBytecodeValidator:
    MAX_LOCALS_LIMIT = 4096
    MAX_STACK_LIMIT = 8192
    MAX_INSTS_LIMIT = 524288
    MAX_CONSTS_LIMIT = 65535

    def validate_blob(
        self,
        blob: bytes,
        inverse_opcode_map: dict[int, str],
        const_add_key: int,
        master_seed: bytes = b"",
        header_order_b: int = 0,
        known_proto_ids: set[int] | None = None,
        const_stride: int = 17,
        stream_step: int = 19,
        stream_add: int = 0x5A,
        str_iv_lo: int = 11,
        str_iv_hi: int = 17,
    ) -> int:
        if len(blob) < 11:
            raise VMBBytecodeValidationError("WB1B payload truncated before header completion")

        magic = blob[:4]
        if magic != WB1BSerializer.MAGIC:
            raise VMBBytecodeValidationError(f"Invalid WB1B magic header: {magic!r}")

        version = blob[4]
        _hob = blob[5]
        (stream_iv,) = struct.unpack_from(">I", blob, 6)

        if version != WB1BSerializer.VERSION:
            raise VMBBytecodeValidationError(f"Unsupported WB1B schema version {version:#x}")

        offset = 10
        n_dispatch = blob[offset]
        offset += 1
        offset += n_dispatch * 2
        n_arity = blob[offset]
        offset += 1
        offset += n_arity * 2

        try:
            pool_count, offset = decode_uleb128(blob, offset)
        except ValueError as exc:
            raise VMBBytecodeValidationError(str(exc)) from exc

        for _ in range(pool_count):
            try:
                slen, offset = decode_uleb128(blob, offset)
            except ValueError as exc:
                raise VMBBytecodeValidationError(str(exc)) from exc
            if offset + slen > len(blob):
                raise VMBBytecodeValidationError("WB1B pool entry data truncated")
            offset += slen

        try:
            proto_count, offset = decode_uleb128(blob, offset)
        except ValueError as exc:
            raise VMBBytecodeValidationError(str(exc)) from exc

        for _ in range(proto_count):
            offset = self._validate_single_prototype(
                blob=blob,
                offset=offset,
                stream_iv=stream_iv,
                master_seed=master_seed,
                header_order_b=header_order_b,
                pool_count=pool_count,
                inverse_opcode_map=inverse_opcode_map,
                const_add_key=const_add_key,
                known_proto_ids=known_proto_ids,
                const_stride=const_stride,
                stream_step=stream_step,
                stream_add=stream_add,
                str_iv_lo=str_iv_lo,
                str_iv_hi=str_iv_hi,
            )

        if offset != len(blob):
            raise VMBBytecodeValidationError(
                f"WB1B trailing unparsed bytes detected ({len(blob) - offset} bytes remain)"
            )
        return proto_count

    def _validate_single_prototype(
        self,
        blob: bytes,
        offset: int,
        stream_iv: int,
        master_seed: bytes,
        header_order_b: int,
        pool_count: int,
        inverse_opcode_map: dict[int, str],
        const_add_key: int,
        known_proto_ids: set[int] | None,
        const_stride: int = 17,
        stream_step: int = 19,
        stream_add: int = 0x5A,
        str_iv_lo: int = 11,
        str_iv_hi: int = 17,
    ) -> int:
        proto_start = offset
        try:
            proto_id, offset = decode_uleb128(blob, offset)
            if offset + 4 > len(blob):
                raise ValueError("Truncated proto_stream_iv")
            (proto_stream_iv,) = struct.unpack_from(">I", blob, offset)
            offset += 4
            if offset >= len(blob):
                raise ValueError("Truncated flags byte")
            flags = blob[offset]
            offset += 1
            if header_order_b == 0:
                num_params, offset = decode_uleb128(blob, offset)
                num_locals, offset = decode_uleb128(blob, offset)
                max_stack, offset = decode_uleb128(blob, offset)
            elif header_order_b == 1:
                num_locals, offset = decode_uleb128(blob, offset)
                max_stack, offset = decode_uleb128(blob, offset)
                num_params, offset = decode_uleb128(blob, offset)
            elif header_order_b == 2:
                max_stack, offset = decode_uleb128(blob, offset)
                num_params, offset = decode_uleb128(blob, offset)
                num_locals, offset = decode_uleb128(blob, offset)
            else:
                num_locals, offset = decode_uleb128(blob, offset)
                num_params, offset = decode_uleb128(blob, offset)
                max_stack, offset = decode_uleb128(blob, offset)
            num_consts, offset = decode_uleb128(blob, offset)
        except ValueError as exc:
            raise VMBBytecodeValidationError(f"WB1B prototype header malformed: {exc}") from exc

        if (flags & ~0x01) != 0:
            raise VMBBytecodeValidationError(f"Invalid reserved flags {flags:#x} in WB1B prototype {proto_id}")

        if num_locals < 1 or num_locals > self.MAX_LOCALS_LIMIT:
            raise VMBBytecodeValidationError(f"Invalid num_locals {num_locals} in WB1B prototype {proto_id}")

        if num_params > num_locals:
            raise VMBBytecodeValidationError(f"num_params ({num_params}) exceeds num_locals ({num_locals})")

        if max_stack < 1 or max_stack > self.MAX_STACK_LIMIT:
            raise VMBBytecodeValidationError(f"Invalid max_stack_depth {max_stack}")

        if num_consts > self.MAX_CONSTS_LIMIT:
            raise VMBBytecodeValidationError(f"Constant count {num_consts} exceeds limit")

        const_tags: list[int] = []
        for _k_idx in range(num_consts):
            if offset >= len(blob):
                raise VMBBytecodeValidationError("WB1B constant entry truncated")
            tag = blob[offset]
            offset += 1
            const_tags.append(tag)
            if tag in (VMB_TAG_NIL, VMB_TAG_BOOL_F, VMB_TAG_BOOL_T):
                pass
            elif tag == VMB_TAG_F64_BE:
                if offset + 8 > len(blob):
                    raise VMBBytecodeValidationError("WB1B float64 constant truncated")
                offset += 8
            elif tag == VMB_TAG_UTF8_IDX:
                try:
                    pi, offset = decode_uleb128(blob, offset)
                except ValueError as exc:
                    raise VMBBytecodeValidationError(str(exc)) from exc
                if pi >= pool_count:
                    raise VMBBytecodeValidationError(f"Pool index {pi} out of range ({pool_count})")
            elif tag == VMB_TAG_UTF8:
                try:
                    slen, offset = decode_uleb128(blob, offset)
                except ValueError as exc:
                    raise VMBBytecodeValidationError(str(exc)) from exc
                if offset + slen > len(blob):
                    raise VMBBytecodeValidationError("WB1B string constant payload truncated")
                offset += slen
            else:
                raise VMBBytecodeValidationError(f"Invalid WB1B constant tag {tag:#x}")

        try:
            num_upvals, offset = decode_uleb128(blob, offset)
            for _ in range(num_upvals):
                if offset >= len(blob):
                    raise ValueError("Truncated upvalue capture mode")
                mode = blob[offset]
                offset += 1
                if mode not in (0x01, 0x02):
                    raise VMBBytecodeValidationError(f"Invalid WB1B upvalue mode {mode:#x}")
                _, offset = decode_uleb128(blob, offset)

            num_captured, offset = decode_uleb128(blob, offset)
            for _ in range(num_captured):
                cap_slot, offset = decode_uleb128(blob, offset)
                if cap_slot >= num_locals:
                    raise VMBBytecodeValidationError(f"Captured local slot {cap_slot} out of bounds ({num_locals})")

            num_insts, offset = decode_uleb128(blob, offset)
            stream_byte_len, offset = decode_uleb128(blob, offset)
        except ValueError as exc:
            raise VMBBytecodeValidationError(str(exc)) from exc

        if num_insts < 1 or num_insts > self.MAX_INSTS_LIMIT:
            raise VMBBytecodeValidationError(f"Invalid instruction count {num_insts} in WB1B prototype {proto_id}")

        if offset + stream_byte_len > len(blob):
            raise VMBBytecodeValidationError("WB1B encrypted instruction stream truncated")

        masked_stream = blob[offset : offset + stream_byte_len]
        offset += stream_byte_len

        if offset + 4 > len(blob):
            raise VMBBytecodeValidationError("WB1B FNV1a-32 trailer truncated")
        (stored_tag,) = struct.unpack_from(">I", blob, offset)
        computed_tag = fnv1a_32(blob[proto_start:offset], init=stream_iv & 0xFFFFFFFF)
        if stored_tag != computed_tag:
            raise VMBBytecodeValidationError(
                f"WB1B prototype {proto_id} FNV1a-32 integrity tag mismatch ({stored_tag:#x} != {computed_tag:#x})"
            )
        offset += 4

        effective_iv = _derive_proto_stream_iv(master_seed, proto_id) if master_seed else proto_stream_iv
        raw_stream = unmask_vmb_instruction_stream(masked_stream, effective_iv, proto_id, stream_step, stream_add)
        s_pos = 0
        decoded_count = 0

        while s_pos < len(raw_stream):
            op_num = raw_stream[s_pos]
            s_pos += 1
            if op_num not in inverse_opcode_map:
                raise VMBBytecodeValidationError(f"Unknown WB1B opcode {op_num} at instruction {decoded_count + 1}")
            mnem = VMBOp(inverse_opcode_map[op_num])
            arity = VMB_OPERAND_ARITY[mnem]
            operands: list[int] = []
            for _ in range(arity):
                try:
                    val, s_pos = decode_uleb128(raw_stream, s_pos)
                except ValueError as exc:
                    raise VMBBytecodeValidationError(
                        f"Malformed ULEB128 operand in {mnem.value} at instruction {decoded_count + 1}"
                    ) from exc
                operands.append(val)

            decoded_count += 1
            self._validate_decoded_instruction(
                mnem=mnem,
                operands=operands,
                num_locals=num_locals,
                num_consts=num_consts,
                const_tags=const_tags,
                num_upvals=num_upvals,
                num_insts=num_insts,
                known_proto_ids=known_proto_ids,
            )

        if decoded_count != num_insts:
            raise VMBBytecodeValidationError(
                f"WB1B decoded instruction count ({decoded_count}) does not match header ({num_insts})"
            )

        return offset

    def _validate_decoded_instruction(
        self,
        mnem: VMBOp,
        operands: list[int],
        num_locals: int,
        num_consts: int,
        const_tags: list[int],
        num_upvals: int,
        num_insts: int,
        known_proto_ids: set[int] | None,
    ) -> None:
        if mnem == VMBOp.B_PUSHK:
            if not (0 <= operands[0] < num_consts):
                raise VMBBytecodeValidationError(f"Constant index {operands[0]} out of bounds in B_PUSHK")
        elif mnem in (
            VMBOp.B_LOADL,
            VMBOp.B_STOREL,
            VMBOp.B_BOXCELL,
            VMBOp.B_LOADCELL,
            VMBOp.B_STORECELL,
            VMBOp.B_ADD_STOREL,
            VMBOp.B_SUB_STOREL,
            VMBOp.B_MUL_STOREL,
        ):
            if not (0 <= operands[0] < num_locals):
                raise VMBBytecodeValidationError(f"Local slot {operands[0]} out of bounds ({num_locals}) in {mnem.value}")
        elif mnem == VMBOp.B_LOAD2:
            if not (0 <= operands[0] < num_locals) or not (0 <= operands[1] < num_locals):
                raise VMBBytecodeValidationError("Local slot out of bounds in B_LOAD2")
        elif mnem == VMBOp.B_LOADK_STOREL:
            if not (0 <= operands[0] < num_consts):
                raise VMBBytecodeValidationError(f"Constant index {operands[0]} out of bounds in B_LOADK_STOREL")
            if not (0 <= operands[1] < num_locals):
                raise VMBBytecodeValidationError(f"Local slot {operands[1]} out of bounds in B_LOADK_STOREL")
        elif mnem in (VMBOp.B_LOADUP, VMBOp.B_STOREUP):
            if not (0 <= operands[0] < num_upvals):
                raise VMBBytecodeValidationError(f"Upvalue index {operands[0]} out of bounds ({num_upvals}) in {mnem.value}")
        elif mnem in (VMBOp.B_LOADENV, VMBOp.B_STOREENV):
            k = operands[0]
            if not (0 <= k < num_consts) or const_tags[k] not in (VMB_TAG_UTF8, VMB_TAG_UTF8_IDX):
                raise VMBBytecodeValidationError(f"{mnem.value} requires STRING constant index (got {k})")
        elif mnem in (VMBOp.B_JMP, VMBOp.B_JMPT, VMBOp.B_JMPF):
            if not (1 <= operands[0] <= num_insts):
                raise VMBBytecodeValidationError(f"Branch target {operands[0]} out of bounds in {mnem.value}")
        elif mnem == VMBOp.B_CLOSURE:
            if known_proto_ids is not None and operands[0] not in known_proto_ids:
                raise VMBBytecodeValidationError(f"B_CLOSURE references unknown prototype {operands[0]}")
