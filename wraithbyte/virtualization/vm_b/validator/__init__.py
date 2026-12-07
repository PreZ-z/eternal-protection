from collections import deque
import struct

from wraithbyte.compiler.constpool import decode_affine_split_payload, decode_zigzag32
from wraithbyte.security.crypto import (
    WraithCipherSpec,
    compute_decoder_integrity_digest,
    compute_poly_crc32,
    compute_poly_fnv32,
    decode_proto_capability,
    decrypt_const_bytes,
    derive_env_bound_keys,
    derive_runtime_proto_key,
    rotl32,
    unmask_upval_descriptor,
)
from wraithbyte.virtualization.vm_b.bytecode import (
    SECTION_PERMUTATIONS_B,
    VMBOp,
    VMB_OPERAND_ARITY,
    WB1BSerializer,
    _normalize_const_tags_b,
    decode_varint,
    vmb_autokey_dec_byte,
)


class VMBBytecodeValidationError(Exception):
    pass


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
        varint_radix_bits: int | None = None,
        section_order_id: int | None = None,
        const_tags: tuple[int, ...] = (0x10, 0x20, 0x21, 0x30, 0x40, 0x41, 0x50, 0x51),
        pool_secret_lo: int = 0x31415927,
        pool_secret_hi: int = 0x27182819,
        proto_secret_root: int = 0x85EBCA6B,
        decoder_guard_seed: int = 0x6C62272E,
        cipher_spec: WraithCipherSpec | None = None,
        autokey_rot: int = 5,
        autokey_add: int = 0x85EBCA6B,
        env_keys: tuple[int, int] | None = None,
    ) -> int:
        if len(blob) < 15:
            raise VMBBytecodeValidationError("WB1B payload truncated before header completion")

        spec = cipher_spec or WraithCipherSpec.from_seed(master_seed or b"WB1B_DEFAULT_SPEC")
        magic = blob[:4]
        if magic != spec.magic_b:
            raise VMBBytecodeValidationError(f"Invalid WB1B polymorphic magic header: {magic!r}")

        version, packed_flags, stream_iv, dec_digest = struct.unpack_from(">BBII", blob, 4)
        if version != WB1BSerializer.VERSION:
            raise VMBBytecodeValidationError(f"Unsupported WB1B schema version {version:#x}")

        parsed_hob = packed_flags & 0x3
        parsed_radix = 6 if ((packed_flags >> 2) & 0x1) == 1 else 7
        parsed_sec = (packed_flags >> 3) & 0x7

        eff_hob = parsed_hob if master_seed == b"" else header_order_b
        eff_radix = parsed_radix if varint_radix_bits is None else varint_radix_bits
        eff_sec = parsed_sec if section_order_id is None else section_order_id

        if parsed_hob != eff_hob or parsed_radix != eff_radix or parsed_sec != (eff_sec & 0x7):
            raise VMBBytecodeValidationError("WB1B randomized header flags mismatch")

        offset = 14
        n_dispatch = blob[offset]
        offset += 1
        if offset + n_dispatch * 3 > len(blob):
            raise VMBBytecodeValidationError("WB1B dispatch table truncated")
        dispatch_pairs: list[tuple[int, int]] = []
        for _ in range(n_dispatch):
            code, tok, lane_enc = struct.unpack_from(">BBB", blob, offset)
            offset += 3
            dispatch_pairs.append((code, ((tok << 8) | lane_enc) & 0xFFFF))

        exp_digest = compute_decoder_integrity_digest(
            dispatch_pairs,
            decoder_guard_seed,
            spec.const_mac_c1,
            spec.const_mac_c2,
        )
        if dec_digest != exp_digest:
            raise VMBBytecodeValidationError(
                f"WB1B decoder dispatch integrity digest mismatch ({dec_digest:#x} != {exp_digest:#x})"
            )

        try:
            frag_count, offset = decode_varint(blob, offset, eff_radix)
        except ValueError as exc:
            raise VMBBytecodeValidationError(str(exc)) from exc

        decrypted_fragments: list[bytes] = []
        for fi in range(frag_count):
            try:
                flen, offset = decode_varint(blob, offset, eff_radix)
            except ValueError as exc:
                raise VMBBytecodeValidationError(str(exc)) from exc
            if offset + 6 + flen > len(blob):
                raise VMBBytecodeValidationError("WB1B fragment payload truncated")
            fsalt, fmac = struct.unpack_from(">HI", blob, offset)
            offset += 6
            ct_frag = blob[offset : offset + flen]
            offset += flen
            pt_frag, ok_frag = decrypt_const_bytes(
                ciphertext=ct_frag,
                proto_id=fsalt,
                const_idx=fi,
                proto_key_lo=pool_secret_lo,
                proto_key_hi=pool_secret_hi,
                inv_sbox=spec.inv_sbox,
                c1=spec.const_mac_c1,
                c2=spec.const_mac_c2,
                expected_mac=fmac,
            )
            if not ok_frag:
                raise VMBBytecodeValidationError(f"WB1B fragment {fi} MAC integrity verification failed")
            decrypted_fragments.append(pt_frag)

        try:
            proto_count, offset = decode_varint(blob, offset, eff_radix)
        except ValueError as exc:
            raise VMBBytecodeValidationError(str(exc)) from exc

        norm_tags = _normalize_const_tags_b(const_tags)
        user_proto_count = 0
        seen_guardian = False
        witness_keys: tuple[int, int] | None = None
        for _ in range(proto_count):
            if env_keys is not None:
                eff_env = env_keys
            elif seen_guardian and master_seed:
                if witness_keys is None:
                    from wraithbyte.security.bytecode_antitamper import derive_build_env_witness
                    witness_keys = derive_build_env_witness(master_seed, spec)
                eff_env = witness_keys
            else:
                eff_env = (0, 0)
            offset, is_g = self._validate_single_prototype(
                blob=blob,
                offset=offset,
                stream_iv=stream_iv,
                header_order_b=eff_hob,
                radix_bits=eff_radix,
                section_order_id=eff_sec,
                inverse_opcode_map=inverse_opcode_map,
                known_proto_ids=known_proto_ids,
                decrypted_fragments=decrypted_fragments,
                const_tags=norm_tags,
                proto_secret_root=proto_secret_root,
                spec=spec,
                autokey_rot=autokey_rot,
                autokey_add=autokey_add,
                env_keys=eff_env,
            )
            if is_g:
                seen_guardian = True
            else:
                user_proto_count += 1

        if offset != len(blob):
            raise VMBBytecodeValidationError(
                f"WB1B trailing unparsed bytes detected ({len(blob) - offset} bytes remain)"
            )
        return user_proto_count

    def _validate_single_prototype(
        self,
        blob: bytes,
        offset: int,
        stream_iv: int,
        header_order_b: int,
        radix_bits: int,
        section_order_id: int,
        inverse_opcode_map: dict[int, str],
        known_proto_ids: set[int] | None,
        decrypted_fragments: list[bytes],
        const_tags: tuple[int, int, int, int, int, int, int, int],
        proto_secret_root: int,
        spec: WraithCipherSpec,
        autokey_rot: int,
        autokey_add: int,
        env_keys: tuple[int, int],
    ) -> tuple[int, bool]:
        t_nil, t_bf, t_bt, t_f64, _t_utf8_raw, t_utf8_recipe, t_i32_zz, t_split_num = const_tags
        if offset + 6 > len(blob):
            raise VMBBytecodeValidationError("WB1B prototype slice envelope truncated")
        masked_cap, masked_len = struct.unpack_from(">HI", blob, offset)
        offset += 6
        env_cap_id = (masked_cap ^ ((proto_secret_root >> 11) & 0xFFFF)) & 0xFFFF
        exp_rec_len = (masked_len ^ proto_secret_root ^ ((env_cap_id * 15217) & 0xFFFFFFFF)) & 0xFFFFFFFF

        proto_start = offset

        vals = [0, 0, 0, 0, 0]
        try:
            for i in range(5):
                vals[i], offset = decode_varint(blob, offset, radix_bits)
        except ValueError as exc:
            raise VMBBytecodeValidationError(str(exc)) from exc

        if header_order_b == 0:
            cap_id, num_params, va_tier, num_locals, max_stack = vals
        elif header_order_b == 1:
            num_locals, max_stack, cap_id, num_params, va_tier = vals
        elif header_order_b == 2:
            num_params, num_locals, cap_id, max_stack, va_tier = vals
        else:
            max_stack, va_tier, num_params, num_locals, cap_id = vals
        if cap_id != env_cap_id:
            raise VMBBytecodeValidationError("WB1B prototype slice capability mismatch")

        if offset + 8 > len(blob):
            raise VMBBytecodeValidationError("WB1B prototype salt/skey truncated")
        proto_salt, masked_entry_skey = struct.unpack_from(">II", blob, offset)
        offset += 8

        va_bits = va_tier ^ (proto_salt & 0x3)
        if va_bits not in (0, 1, 2, 3):
            raise VMBBytecodeValidationError("WB1B invalid vararg/tier bits")
        is_guardian = bool((va_bits >> 1) & 1)

        logical_pid = decode_proto_capability(cap_id, spec.cap_k0, spec.cap_k1)
        if known_proto_ids is not None and not is_guardian and logical_pid not in known_proto_ids:
            raise VMBBytecodeValidationError(f"WB1B unknown prototype ID {logical_pid}")

        if num_locals == 0 or num_locals > self.MAX_LOCALS_LIMIT:
            raise VMBBytecodeValidationError(f"WB1B invalid num_locals={num_locals}")
        if num_params > num_locals:
            raise VMBBytecodeValidationError("WB1B num_params exceeds num_locals")
        if max_stack == 0 or max_stack > self.MAX_STACK_LIMIT:
            raise VMBBytecodeValidationError(f"WB1B invalid max_stack_depth={max_stack}")

        pk_lo, pk_hi = derive_runtime_proto_key(
            proto_secret_root,
            cap_id,
            proto_salt,
            spec.proto_derive_c1,
            spec.proto_derive_c2,
            spec.proto_derive_rot1,
            spec.proto_derive_rot2,
        )
        entry_skey = (masked_entry_skey ^ pk_hi) & 0xFFFFFFFF
        eff_env_lo = 0 if is_guardian else env_keys[0]
        eff_env_hi = 0 if is_guardian else env_keys[1]
        eff_lo, eff_hi = derive_env_bound_keys(pk_lo, pk_hi, eff_env_lo, eff_env_hi, spec)

        sec_perm = SECTION_PERMUTATIONS_B[section_order_id % 6]
        num_consts = 0
        num_upvals = 0
        num_insts = 0
        jump_edges: list[tuple[int, int]] = []
        sbuf_enc = b""

        for s_id in sec_perm:
            if s_id == 0:
                try:
                    num_consts, offset = decode_varint(blob, offset, radix_bits)
                except ValueError as exc:
                    raise VMBBytecodeValidationError(str(exc)) from exc
                if num_consts > self.MAX_CONSTS_LIMIT:
                    raise VMBBytecodeValidationError("WB1B num_consts exceeds limit")
                for k_idx in range(num_consts):
                    if offset >= len(blob):
                        raise VMBBytecodeValidationError("WB1B constant tag truncated")
                    tag = blob[offset]
                    offset += 1
                    if tag in (t_nil, t_bf, t_bt):
                        continue
                    if tag == t_f64:
                        if offset + 12 > len(blob):
                            raise VMBBytecodeValidationError("WB1B f64 constant truncated")
                        (mac_f,) = struct.unpack_from(">I", blob, offset)
                        offset += 4
                        ct_f = blob[offset : offset + 8]
                        offset += 8
                        pt_f, ok_f = decrypt_const_bytes(
                            ct_f, cap_id, k_idx, eff_lo, eff_hi, spec.inv_sbox, spec.const_mac_c1, spec.const_mac_c2, mac_f
                        )
                        if not ok_f or len(pt_f) != 8:
                            raise VMBBytecodeValidationError("WB1B f64 constant MAC verification failed")
                    elif tag == t_i32_zz:
                        if offset + 8 > len(blob):
                            raise VMBBytecodeValidationError("WB1B i32_zz constant truncated")
                        (mac_z,) = struct.unpack_from(">I", blob, offset)
                        offset += 4
                        ct_z = blob[offset : offset + 4]
                        offset += 4
                        pt_z, ok_z = decrypt_const_bytes(
                            ct_z, cap_id, k_idx, eff_lo, eff_hi, spec.inv_sbox, spec.const_mac_c1, spec.const_mac_c2, mac_z
                        )
                        if not ok_z or len(pt_z) != 4:
                            raise VMBBytecodeValidationError("WB1B i32_zz constant MAC verification failed")
                        (zz_val,) = struct.unpack(">I", pt_z)
                        _ = decode_zigzag32(zz_val)
                    elif tag == t_split_num:
                        if offset + 14 > len(blob):
                            raise VMBBytecodeValidationError("WB1B split_num constant truncated")
                        (mac_sp,) = struct.unpack_from(">I", blob, offset)
                        offset += 4
                        ct_sp = blob[offset : offset + 10]
                        offset += 10
                        pt_sp, ok_sp = decrypt_const_bytes(
                            ct_sp, cap_id, k_idx, eff_lo, eff_hi, spec.inv_sbox, spec.const_mac_c1, spec.const_mac_c2, mac_sp
                        )
                        if not ok_sp or len(pt_sp) != 10:
                            raise VMBBytecodeValidationError("WB1B split_num constant MAC verification failed")
                        _ = decode_affine_split_payload(pt_sp, big_endian=True)
                    elif tag == t_utf8_recipe:
                        try:
                            rlen, offset = decode_varint(blob, offset, radix_bits)
                        except ValueError as exc:
                            raise VMBBytecodeValidationError(str(exc)) from exc
                        if offset + 8 + rlen > len(blob):
                            raise VMBBytecodeValidationError("WB1B string recipe truncated")
                        mac_r, crc_s = struct.unpack_from(">II", blob, offset)
                        offset += 8
                        ct_r = blob[offset : offset + rlen]
                        offset += rlen
                        pt_r, ok_r = decrypt_const_bytes(
                            ct_r, cap_id, k_idx, eff_lo, eff_hi, spec.inv_sbox, spec.const_mac_c1, spec.const_mac_c2, mac_r
                        )
                        if not ok_r or len(pt_r) < 2:
                            raise VMBBytecodeValidationError("WB1B string recipe MAC verification failed")
                        (scnt,) = struct.unpack_from(">H", pt_r, 0)
                        if len(pt_r) != 2 + scnt * 4:
                            raise VMBBytecodeValidationError("WB1B string recipe length mismatch")
                        assembled = bytearray()
                        for si in range(scnt):
                            m_idx, m_val = struct.unpack_from(">HH", pt_r, 2 + si * 4)
                            fi = m_idx ^ m_val
                            if fi >= len(decrypted_fragments):
                                raise VMBBytecodeValidationError("WB1B string recipe fragment index out of bounds")
                            assembled.extend(decrypted_fragments[fi])
                        if compute_poly_crc32(bytes(assembled), spec) != crc_s:
                            raise VMBBytecodeValidationError("WB1B assembled string CRC32 mismatch")
                    else:
                        raise VMBBytecodeValidationError(f"WB1B unknown constant tag {tag:#x}")
            elif s_id == 1:
                try:
                    num_upvals, offset = decode_varint(blob, offset, radix_bits)
                    for u_idx in range(num_upvals):
                        enc_u, offset = decode_varint(blob, offset, radix_bits)
                        if enc_u > 0xFFFFFF:
                            raise VMBBytecodeValidationError("WB1B invalid encrypted upvalue descriptor")
                        _in_s, _pslot = unmask_upval_descriptor(enc_u, u_idx, eff_lo, eff_hi)
                except ValueError as exc:
                    raise VMBBytecodeValidationError(str(exc)) from exc
            elif s_id == 2:
                try:
                    num_cap, offset = decode_varint(blob, offset, radix_bits)
                    for _ in range(num_cap):
                        c_slot, offset = decode_varint(blob, offset, radix_bits)
                        if c_slot >= num_locals:
                            raise VMBBytecodeValidationError("WB1B captured_local out of bounds")
                except ValueError as exc:
                    raise VMBBytecodeValidationError(str(exc)) from exc
            elif s_id == 3:
                try:
                    num_insts, offset = decode_varint(blob, offset, radix_bits)
                    num_edges, offset = decode_varint(blob, offset, radix_bits)
                    sbuf_len, offset = decode_varint(blob, offset, radix_bits)
                except ValueError as exc:
                    raise VMBBytecodeValidationError(str(exc)) from exc
                if num_insts == 0 or num_insts > self.MAX_INSTS_LIMIT or sbuf_len == 0:
                    raise VMBBytecodeValidationError("WB1B invalid instruction/stream length")
                if offset + num_edges * 8 + sbuf_len > len(blob):
                    raise VMBBytecodeValidationError("WB1B edge/stream buffer truncated")
                for edge_id in range(num_edges):
                    enc_bp, enc_delta = struct.unpack_from(">II", blob, offset)
                    offset += 8
                    j_m0 = (eff_lo ^ rotl32(eff_hi, (edge_id & 15) + 1)) & 0xFFFFFFFF
                    j_m1 = (eff_hi ^ rotl32(eff_lo, (edge_id & 15) + 3)) & 0xFFFFFFFF
                    jump_edges.append(((enc_bp ^ j_m0) & 0xFFFFFFFF, (enc_delta ^ j_m1) & 0xFFFFFFFF))
                sbuf_enc = blob[offset : offset + sbuf_len]
                offset += sbuf_len

        proto_end = offset
        if offset + 4 > len(blob):
            raise VMBBytecodeValidationError("WB1B prototype FNV-1a trailer truncated")
        (stored_tag,) = struct.unpack_from(">I", blob, offset)
        offset += 4
        calc_tag = (compute_poly_fnv32(blob[proto_start:proto_end], stream_iv, spec) ^ pk_lo) & 0xFFFFFFFF
        if calc_tag != stored_tag:
            raise VMBBytecodeValidationError("WB1B prototype FNV-1a integrity mismatch")
        if (offset - proto_start) != exp_rec_len:
            raise VMBBytecodeValidationError("WB1B prototype slice length mismatch")

        self._validate_cfg_stream(
            sbuf_enc=sbuf_enc,
            jump_edges=jump_edges,
            entry_skey=entry_skey,
            eff_lo=eff_lo,
            radix_bits=radix_bits,
            inverse_opcode_map=inverse_opcode_map,
            num_locals=num_locals,
            num_consts=num_consts,
            num_upvals=num_upvals,
            known_proto_ids=known_proto_ids,
            spec=spec,
            autokey_rot=autokey_rot,
            autokey_add=autokey_add,
        )
        return offset, is_guardian

    def _validate_cfg_stream(
        self,
        sbuf_enc: bytes,
        jump_edges: list[tuple[int, int]],
        entry_skey: int,
        eff_lo: int,
        radix_bits: int,
        inverse_opcode_map: dict[int, str],
        num_locals: int,
        num_consts: int,
        num_upvals: int,
        known_proto_ids: set[int] | None,
        spec: WraithCipherSpec,
        autokey_rot: int,
        autokey_add: int,
    ) -> None:
        visited_skey: dict[int, int] = {}
        q: deque[tuple[int, int]] = deque([(0, entry_skey & 0xFFFFFFFF)])
        slen = len(sbuf_enc)

        def read_dec_varint(bp: int, sk: int) -> tuple[int, int, int]:
            if radix_bits == 6:
                res = 0
                sh = 0
                while True:
                    if bp >= slen:
                        raise VMBBytecodeValidationError("WB1B truncated autokey varint")
                    pt, sk = vmb_autokey_dec_byte(sbuf_enc[bp], sk, eff_lo, autokey_rot, autokey_add)
                    bp += 1
                    chunk = pt & 0x3F
                    exp_p = ((chunk ^ (chunk >> 3)) & 1) << 7
                    if (pt & 0x80) != exp_p:
                        raise VMBBytecodeValidationError("WB1B autokey radix-64 parity mismatch")
                    res |= chunk << sh
                    if (pt & 0x40) == 0:
                        return res, bp, sk
                    sh += 6
                    if sh >= 36:
                        raise VMBBytecodeValidationError("WB1B autokey varint overflow")
            res = 0
            sh = 0
            while True:
                if bp >= slen:
                    raise VMBBytecodeValidationError("WB1B truncated autokey ULEB128")
                pt, sk = vmb_autokey_dec_byte(sbuf_enc[bp], sk, eff_lo, autokey_rot, autokey_add)
                bp += 1
                res |= (pt & 0x7F) << sh
                if (pt & 0x80) == 0:
                    return res, bp, sk
                sh += 7
                if sh >= 35:
                    raise VMBBytecodeValidationError("WB1B autokey ULEB128 overflow")

        while q:
            bp, cur_sk = q.popleft()
            while True:
                if bp < 0 or bp >= slen:
                    raise VMBBytecodeValidationError(f"WB1B control flow escaped stream bounds at bp={bp}")
                if bp in visited_skey:
                    if visited_skey[bp] != cur_sk:
                        raise VMBBytecodeValidationError(f"WB1B CFG autokey stream mismatch at bp={bp}")
                    break
                visited_skey[bp] = cur_sk

                op_num, cur_sk = vmb_autokey_dec_byte(sbuf_enc[bp], cur_sk, eff_lo, autokey_rot, autokey_add)
                bp += 1
                mnem_str = inverse_opcode_map.get(op_num)
                if mnem_str is None:
                    raise VMBBytecodeValidationError(f"WB1B unknown opcode byte {op_num:#x}")
                op = VMBOp(mnem_str)
                arity = VMB_OPERAND_ARITY[op]
                ops: list[int] = []
                for _ in range(arity):
                    u_val, bp, cur_sk = read_dec_varint(bp, cur_sk)
                    ops.append(u_val)

                self._check_operands(
                    op=op,
                    ops=ops,
                    num_locals=num_locals,
                    num_consts=num_consts,
                    num_upvals=num_upvals,
                    num_edges=len(jump_edges),
                    known_proto_ids=known_proto_ids,
                    spec=spec,
                )

                if op == VMBOp.B_ENVGUARD:
                    exp_g = ((ops[1] & 0xFFFF) * 0x45D9 + 0x3B71) & 0xFFFF
                    cur_sk = (cur_sk ^ rotl32((exp_g ^ ops[0]) & 0xFFFF, 9)) & 0xFFFFFFFF

                if op == VMBOp.B_JMP:
                    raw_bp, d_sk = jump_edges[ops[0]]
                    t_bp = (raw_bp ^ cur_sk) & 0xFFFFFFFF
                    q.append((t_bp, (cur_sk ^ d_sk) & 0xFFFFFFFF))
                    break
                if op in (
                    VMBOp.B_JMPT,
                    VMBOp.B_JMPF,
                    VMBOp.B_EQ_JMPT,
                    VMBOp.B_LT_JMPT,
                ):
                    raw_bp, d_sk = jump_edges[ops[0]]
                    t_bp = (raw_bp ^ cur_sk) & 0xFFFFFFFF
                    q.append((t_bp, (cur_sk ^ d_sk) & 0xFFFFFFFF))
                    continue
                if op == VMBOp.B_RET:
                    break

    @staticmethod
    def _check_operands(
        op: VMBOp,
        ops: list[int],
        num_locals: int,
        num_consts: int,
        num_upvals: int,
        num_edges: int,
        known_proto_ids: set[int] | None,
        spec: WraithCipherSpec,
    ) -> None:
        if op in (VMBOp.B_PUSHK, VMBOp.B_LOADENV, VMBOp.B_STOREENV):
            if ops[0] >= num_consts:
                raise VMBBytecodeValidationError(f"WB1B {op.value} constant out of bounds")
        elif op in (
            VMBOp.B_LOADL,
            VMBOp.B_STOREL,
            VMBOp.B_BOXCELL,
            VMBOp.B_LOADCELL,
            VMBOp.B_STORECELL,
            VMBOp.B_CLOSESCOPE,
            VMBOp.B_ADD_STOREL,
            VMBOp.B_SUB_STOREL,
            VMBOp.B_MUL_STOREL,
        ):
            if ops[0] >= num_locals:
                raise VMBBytecodeValidationError(f"WB1B {op.value} local slot out of bounds")
        elif op in (VMBOp.B_LOAD2, VMBOp.B_LOAD2_ADD, VMBOp.B_LOAD2_SUB):
            if ops[0] >= num_locals or ops[1] >= num_locals:
                raise VMBBytecodeValidationError(f"WB1B {op.value} local slot out of bounds")
        elif op == VMBOp.B_LOADK_STOREL:
            if ops[0] >= num_consts or ops[1] >= num_locals:
                raise VMBBytecodeValidationError("WB1B B_LOADK_STOREL operand out of bounds")
        elif op == VMBOp.B_INC_LOCAL_K:
            if ops[0] >= num_locals or ops[1] >= num_consts:
                raise VMBBytecodeValidationError("WB1B B_INC_LOCAL_K operand out of bounds")
        elif op in (VMBOp.B_LOADUP, VMBOp.B_STOREUP):
            if ops[0] >= num_upvals:
                raise VMBBytecodeValidationError(f"WB1B {op.value} upvalue index out of bounds")
        elif op in (
            VMBOp.B_JMP,
            VMBOp.B_JMPT,
            VMBOp.B_JMPF,
            VMBOp.B_EQ_JMPT,
            VMBOp.B_LT_JMPT,
        ):
            if ops[0] >= num_edges:
                raise VMBBytecodeValidationError(f"WB1B {op.value} edge_id out of bounds")
        elif op == VMBOp.B_CLOSURE:
            child_pid = decode_proto_capability(ops[0], spec.cap_k0, spec.cap_k1)
            if known_proto_ids is not None and child_pid < 0xF000 and child_pid not in known_proto_ids:
                raise VMBBytecodeValidationError(f"WB1B B_CLOSURE unknown child proto {child_pid}")
