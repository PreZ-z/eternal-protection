from collections import deque
import struct

from wraithbyte.compiler.constpool import decode_affine_split_payload, decode_zigzag32
from wraithbyte.security.crypto import (
    WraithCipherSpec,
    compute_decoder_integrity_digest,
    compute_poly_crc32,
    decode_proto_capability,
    decrypt_const_bytes,
    derive_env_bound_keys,
    derive_runtime_proto_key,
    rotl32,
    unmask_upval_descriptor,
)
from wraithbyte.virtualization.vm_a.bytecode import (
    LAYOUT_PERMUTATIONS,
    SECTION_PERMUTATIONS_A,
    VMAOp,
    WB1ASerializer,
    _normalize_const_tags_a,
    derive_cd_mask_a,
    unpack_vma_instruction_word,
    vma_cfg_pad,
    vma_ratchet_ek,
)


class VMABytecodeValidationError(Exception):
    pass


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
        inst_pmix_lo: int = 0x39B9,
        inst_pmix_hi: int = 0x2E35,
        inst_imix_lo: int = 0x4A6B,
        inst_imix_hi: int = 0x6B2F,
        str_iv_lo: int = 7,
        str_iv_hi: int = 13,
        word_slice_id: int | None = None,
        section_order_id: int | None = None,
        const_tags: tuple[int, ...] = (0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7),
        pool_secret_lo: int = 0x13579BDF,
        pool_secret_hi: int = 0x2468ACE1,
        proto_secret_root: int = 0x9E3779B9,
        decoder_guard_seed: int = 0x517CC1B7,
        cipher_spec: WraithCipherSpec | None = None,
        cfg_ratchet_rot: int = 7,
        cfg_ratchet_add: int = 0x9E3779B9,
        pad_rot_hi: int = 13,
        env_keys: tuple[int, int] | None = None,
    ) -> int:
        if len(blob) < 16:
            raise VMABytecodeValidationError("WB1A payload truncated before header completion")

        spec = cipher_spec or WraithCipherSpec.from_seed(master_seed or b"WB1A_DEFAULT_SPEC")
        magic = blob[:4]
        if magic != spec.magic_a:
            raise VMABytecodeValidationError(f"Invalid WB1A polymorphic magic header: {magic!r}")

        version, packed_flags, layout_id, _key_seed_salt, dec_digest, dispatch_count = struct.unpack_from(
            "<BBBIIB", blob, 4
        )
        if version != WB1ASerializer.VERSION:
            raise VMABytecodeValidationError(f"Unsupported WB1A format version {version:#x}")
        if layout_id not in LAYOUT_PERMUTATIONS:
            raise VMABytecodeValidationError(f"Invalid WB1A layout permutation ID {layout_id}")

        parsed_hoa = packed_flags & 0x3
        parsed_ws = (packed_flags >> 2) & 0x3
        parsed_sec = (packed_flags >> 4) & 0x7

        eff_hoa = parsed_hoa if master_seed == b"" else header_order_a
        eff_ws = parsed_ws if word_slice_id is None else word_slice_id
        eff_sec = parsed_sec if section_order_id is None else section_order_id

        if parsed_hoa != eff_hoa or parsed_ws != (eff_ws & 0x3) or parsed_sec != (eff_sec & 0x7):
            raise VMABytecodeValidationError("WB1A randomized header flags mismatch")

        offset = 16
        if offset + dispatch_count * 3 > len(blob):
            raise VMABytecodeValidationError("WB1A dispatch table truncated")
        dispatch_pairs: list[tuple[int, int]] = []
        for _ in range(dispatch_count):
            code, hidx, lane_enc = struct.unpack_from("<BBB", blob, offset)
            offset += 3
            dispatch_pairs.append((code, ((hidx << 8) | lane_enc) & 0xFFFF))

        exp_digest = compute_decoder_integrity_digest(
            dispatch_pairs,
            decoder_guard_seed,
            spec.const_mac_c1,
            spec.const_mac_c2,
        )
        if dec_digest != exp_digest:
            raise VMABytecodeValidationError(
                f"WB1A decoder dispatch integrity digest mismatch ({dec_digest:#x} != {exp_digest:#x})"
            )

        if offset + 2 > len(blob):
            raise VMABytecodeValidationError("WB1A fragment pool count truncated")
        (frag_count,) = struct.unpack_from("<H", blob, offset)
        offset += 2

        decrypted_fragments: list[bytes] = []
        for fi in range(frag_count):
            if offset + 8 > len(blob):
                raise VMABytecodeValidationError("WB1A fragment header truncated")
            flen, fsalt, fmac = struct.unpack_from("<HHI", blob, offset)
            offset += 8
            if offset + flen > len(blob):
                raise VMABytecodeValidationError("WB1A fragment ciphertext truncated")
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
                raise VMABytecodeValidationError(f"WB1A fragment {fi} MAC integrity verification failed")
            decrypted_fragments.append(pt_frag)

        if offset + 2 > len(blob):
            raise VMABytecodeValidationError("WB1A proto count truncated after fragment pool")
        (proto_count,) = struct.unpack_from("<H", blob, offset)
        offset += 2

        norm_tags = _normalize_const_tags_a(const_tags)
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
                layout_id=layout_id,
                header_order_a=eff_hoa,
                word_slice_id=eff_ws,
                section_order_id=eff_sec,
                inverse_opcode_map=inverse_opcode_map,
                known_proto_ids=known_proto_ids,
                decrypted_fragments=decrypted_fragments,
                const_tags=norm_tags,
                proto_secret_root=proto_secret_root,
                spec=spec,
                inst_imix_lo=inst_imix_lo,
                inst_imix_hi=inst_imix_hi,
                cfg_ratchet_rot=cfg_ratchet_rot,
                cfg_ratchet_add=cfg_ratchet_add,
                pad_rot_hi=pad_rot_hi,
                env_keys=eff_env,
            )
            if is_g:
                seen_guardian = True
            else:
                user_proto_count += 1

        if offset != len(blob):
            raise VMABytecodeValidationError(
                f"WB1A trailing unparsed bytes detected ({len(blob) - offset} bytes remain)"
            )
        return user_proto_count

    def _validate_single_prototype(
        self,
        blob: bytes,
        offset: int,
        layout_id: int,
        header_order_a: int,
        word_slice_id: int,
        section_order_id: int,
        inverse_opcode_map: dict[int, str],
        known_proto_ids: set[int] | None,
        decrypted_fragments: list[bytes],
        const_tags: tuple[int, int, int, int, int, int, int, int],
        proto_secret_root: int,
        spec: WraithCipherSpec,
        inst_imix_lo: int,
        inst_imix_hi: int,
        cfg_ratchet_rot: int,
        cfg_ratchet_add: int,
        pad_rot_hi: int,
        env_keys: tuple[int, int],
    ) -> tuple[int, bool]:
        t_nil, t_false, t_true, t_f64, _t_str_raw, t_str_recipe, t_i32_zz, t_split_num = const_tags
        if offset + 6 > len(blob):
            raise VMABytecodeValidationError("WB1A prototype slice envelope truncated")
        masked_cap, masked_len = struct.unpack_from("<HI", blob, offset)
        offset += 6
        env_cap_id = (masked_cap ^ ((proto_secret_root >> 8) & 0xFFFF)) & 0xFFFF
        exp_rec_len = (masked_len ^ proto_secret_root ^ ((env_cap_id * 17881) & 0xFFFFFFFF)) & 0xFFFFFFFF

        proto_start = offset
        if offset + 6 > len(blob):
            raise VMABytecodeValidationError("WB1A prototype header truncated")

        if header_order_a == 0:
            cap_id, num_params, va_tier, max_regs = struct.unpack_from("<HBBH", blob, offset)
        elif header_order_a == 1:
            max_regs, cap_id, va_tier, num_params = struct.unpack_from("<HHBB", blob, offset)
        elif header_order_a == 2:
            num_params, max_regs, cap_id, va_tier = struct.unpack_from("<BHHB", blob, offset)
        else:
            va_tier, num_params, max_regs, cap_id = struct.unpack_from("<BBHH", blob, offset)
        if cap_id != env_cap_id:
            raise VMABytecodeValidationError("WB1A prototype slice capability mismatch")
        offset += 6

        if offset + 14 > len(blob):
            raise VMABytecodeValidationError("WB1A prototype counts/salt/ek header truncated")
        num_upvals, num_captured, num_consts, proto_salt, masked_entry_ek = struct.unpack_from("<HHHII", blob, offset)
        offset += 14

        va_bits = va_tier ^ (proto_salt & 0x3)
        if va_bits not in (0, 1, 2, 3):
            raise VMABytecodeValidationError("WB1A invalid vararg/tier bits")
        is_guardian = bool((va_bits >> 1) & 1)

        logical_pid = decode_proto_capability(cap_id, spec.cap_k0, spec.cap_k1)
        if known_proto_ids is not None and not is_guardian and logical_pid not in known_proto_ids:
            raise VMABytecodeValidationError(f"WB1A unknown prototype ID {logical_pid}")

        if max_regs == 0 or max_regs > self.MAX_REGS_LIMIT:
            raise VMABytecodeValidationError(f"WB1A invalid max_regs={max_regs}")
        if num_params > max_regs:
            raise VMABytecodeValidationError("WB1A num_params exceeds max_regs")
        if num_consts > self.MAX_CONSTS_LIMIT:
            raise VMABytecodeValidationError("WB1A num_consts exceeds limit")

        pk_lo, pk_hi = derive_runtime_proto_key(
            proto_secret_root,
            cap_id,
            proto_salt,
            spec.proto_derive_c1,
            spec.proto_derive_c2,
            spec.proto_derive_rot1,
            spec.proto_derive_rot2,
        )
        entry_ek = (masked_entry_ek ^ pk_hi) & 0xFFFFFFFF
        eff_env_lo = 0 if is_guardian else env_keys[0]
        eff_env_hi = 0 if is_guardian else env_keys[1]
        eff_lo, eff_hi = derive_env_bound_keys(pk_lo, pk_hi, eff_env_lo, eff_env_hi, spec)

        for u_idx in range(num_upvals):
            if offset + 4 > len(blob):
                raise VMABytecodeValidationError("WB1A upvalue descriptor truncated")
            (enc_u,) = struct.unpack_from("<I", blob, offset)
            offset += 4
            if enc_u > 0xFFFFFF:
                raise VMABytecodeValidationError("WB1A invalid encrypted upvalue descriptor")
            _in_stack, _parent_slot = unmask_upval_descriptor(enc_u, u_idx, eff_lo, eff_hi)

        for _ in range(num_captured):
            if offset + 2 > len(blob):
                raise VMABytecodeValidationError("WB1A captured_local truncated")
            (cap_reg,) = struct.unpack_from("<H", blob, offset)
            offset += 2
            if cap_reg >= max_regs:
                raise VMABytecodeValidationError("WB1A captured_local out of max_regs bounds")

        sec_perm = SECTION_PERMUTATIONS_A[section_order_id % 6]
        call_descs: list[tuple[int, int, tuple[int, ...]]] = []
        raw_inst_bytes = b""
        num_insts = 0
        jump_edges: list[tuple[int, int]] = []

        for s_id in sec_perm:
            if s_id == 0:
                for k_idx in range(num_consts):
                    if offset >= len(blob):
                        raise VMABytecodeValidationError("WB1A constant tag truncated")
                    tag = blob[offset]
                    offset += 1
                    if tag in (t_nil, t_false, t_true):
                        continue
                    if tag == t_f64:
                        if offset + 12 > len(blob):
                            raise VMABytecodeValidationError("WB1A f64 constant truncated")
                        (mac_f,) = struct.unpack_from("<I", blob, offset)
                        offset += 4
                        ct_f = blob[offset : offset + 8]
                        offset += 8
                        pt_f, ok_f = decrypt_const_bytes(
                            ct_f, cap_id, k_idx, eff_lo, eff_hi, spec.inv_sbox, spec.const_mac_c1, spec.const_mac_c2, mac_f
                        )
                        if not ok_f or len(pt_f) != 8:
                            raise VMABytecodeValidationError("WB1A f64 constant MAC verification failed")
                    elif tag == t_i32_zz:
                        if offset + 8 > len(blob):
                            raise VMABytecodeValidationError("WB1A i32_zz constant truncated")
                        (mac_z,) = struct.unpack_from("<I", blob, offset)
                        offset += 4
                        ct_z = blob[offset : offset + 4]
                        offset += 4
                        pt_z, ok_z = decrypt_const_bytes(
                            ct_z, cap_id, k_idx, eff_lo, eff_hi, spec.inv_sbox, spec.const_mac_c1, spec.const_mac_c2, mac_z
                        )
                        if not ok_z or len(pt_z) != 4:
                            raise VMABytecodeValidationError("WB1A i32_zz constant MAC verification failed")
                        (zz_val,) = struct.unpack("<I", pt_z)
                        _ = decode_zigzag32(zz_val)
                    elif tag == t_split_num:
                        if offset + 14 > len(blob):
                            raise VMABytecodeValidationError("WB1A split_num constant truncated")
                        (mac_sp,) = struct.unpack_from("<I", blob, offset)
                        offset += 4
                        ct_sp = blob[offset : offset + 10]
                        offset += 10
                        pt_sp, ok_sp = decrypt_const_bytes(
                            ct_sp, cap_id, k_idx, eff_lo, eff_hi, spec.inv_sbox, spec.const_mac_c1, spec.const_mac_c2, mac_sp
                        )
                        if not ok_sp or len(pt_sp) != 10:
                            raise VMABytecodeValidationError("WB1A split_num constant MAC verification failed")
                        _ = decode_affine_split_payload(pt_sp, big_endian=False)
                    elif tag == t_str_recipe:
                        if offset + 10 > len(blob):
                            raise VMABytecodeValidationError("WB1A string recipe header truncated")
                        rlen, mac_r, crc_s = struct.unpack_from("<HII", blob, offset)
                        offset += 10
                        if offset + rlen > len(blob):
                            raise VMABytecodeValidationError("WB1A string recipe payload truncated")
                        ct_r = blob[offset : offset + rlen]
                        offset += rlen
                        pt_r, ok_r = decrypt_const_bytes(
                            ct_r, cap_id, k_idx, eff_lo, eff_hi, spec.inv_sbox, spec.const_mac_c1, spec.const_mac_c2, mac_r
                        )
                        if not ok_r or len(pt_r) < 2:
                            raise VMABytecodeValidationError("WB1A string recipe MAC verification failed")
                        (scnt,) = struct.unpack_from("<H", pt_r, 0)
                        if len(pt_r) != 2 + scnt * 4:
                            raise VMABytecodeValidationError("WB1A string recipe length mismatch")
                        assembled = bytearray()
                        for si in range(scnt):
                            m_idx, m_val = struct.unpack_from("<HH", pt_r, 2 + si * 4)
                            fi = m_idx ^ m_val
                            if fi >= len(decrypted_fragments):
                                raise VMABytecodeValidationError("WB1A string recipe fragment index out of bounds")
                            assembled.extend(decrypted_fragments[fi])
                        if compute_poly_crc32(bytes(assembled), spec) != crc_s:
                            raise VMABytecodeValidationError("WB1A assembled string CRC32 mismatch")
                    else:
                        raise VMABytecodeValidationError(f"WB1A unknown constant tag {tag:#x}")
            elif s_id == 1:
                if offset + 2 > len(blob):
                    raise VMABytecodeValidationError("WB1A call_descriptors count truncated")
                (num_cd,) = struct.unpack_from("<H", blob, offset)
                offset += 2
                for ci in range(num_cd):
                    if offset + 5 > len(blob):
                        raise VMABytecodeValidationError("WB1A call_descriptor header truncated")
                    e_flags, e_res, e_nargs = struct.unpack_from("<BHH", blob, offset)
                    offset += 5
                    cd_mask = derive_cd_mask_a(eff_lo, eff_hi, ci)
                    flags = (e_flags ^ (cd_mask & 0xFF)) & 0xFF
                    res_enc = (e_res ^ cd_mask) & 0xFFFF
                    nargs = (e_nargs ^ ((cd_mask * 3 + 17) & 0xFFFF)) & 0xFFFF
                    if flags not in (0, 1):
                        raise VMABytecodeValidationError("WB1A invalid call_descriptor flags")
                    if offset + nargs * 2 > len(blob):
                        raise VMABytecodeValidationError("WB1A call_descriptor args truncated")
                    enc_aregs = struct.unpack_from(f"<{nargs}H", blob, offset) if nargs > 0 else ()
                    offset += nargs * 2
                    aregs = tuple(
                        (er ^ ((cd_mask + (ai0 + 1) * 31) & 0xFFFF)) & 0xFFFF
                        for ai0, er in enumerate(enc_aregs)
                    )
                    for ar in aregs:
                        if ar >= max_regs:
                            raise VMABytecodeValidationError("WB1A call_descriptor arg_reg out of bounds")
                    num_res = -1 if res_enc == 0xFFFF else res_enc
                    call_descs.append((flags, num_res, aregs))
            elif s_id == 2:
                if offset + 6 > len(blob):
                    raise VMABytecodeValidationError("WB1A instruction header truncated")
                num_insts, num_edges = struct.unpack_from("<IH", blob, offset)
                offset += 6
                if num_insts == 0 or num_insts > self.MAX_INSTS_LIMIT:
                    raise VMABytecodeValidationError(f"WB1A invalid instruction count {num_insts}")
                if offset + num_edges * 8 + num_insts * 8 > len(blob):
                    raise VMABytecodeValidationError("WB1A instruction/edge buffer truncated")
                for j_idx in range(num_edges):
                    enc_tpc, enc_delta = struct.unpack_from("<II", blob, offset)
                    offset += 8
                    j_m0 = (eff_lo ^ rotl32(eff_hi, (j_idx & 15) + 1)) & 0xFFFFFFFF
                    j_m1 = (eff_hi ^ rotl32(eff_lo, (j_idx & 15) + 5)) & 0xFFFFFFFF
                    jump_edges.append(((enc_tpc ^ j_m0) & 0xFFFFFFFF, (enc_delta ^ j_m1) & 0xFFFFFFFF))
                raw_inst_bytes = blob[offset : offset + num_insts * 8]
                offset += num_insts * 8

        proto_end = offset
        if offset + 4 > len(blob):
            raise VMABytecodeValidationError("WB1A prototype CRC32 trailer truncated")
        (stored_crc,) = struct.unpack_from("<I", blob, offset)
        offset += 4
        calc_crc = (compute_poly_crc32(blob[proto_start:proto_end], spec) ^ pk_lo) & 0xFFFFFFFF
        if calc_crc != stored_crc:
            raise VMABytecodeValidationError("WB1A prototype CRC32 integrity mismatch")
        if (offset - proto_start) != exp_rec_len:
            raise VMABytecodeValidationError("WB1A prototype slice length mismatch")

        self._validate_cfg_instructions(
            raw_inst_bytes=raw_inst_bytes,
            num_insts=num_insts,
            jump_edges=jump_edges,
            entry_ek=entry_ek,
            eff_lo=eff_lo,
            eff_hi=eff_hi,
            layout_id=layout_id,
            word_slice_id=word_slice_id,
            inverse_opcode_map=inverse_opcode_map,
            max_regs=max_regs,
            num_consts=num_consts,
            num_upvals=num_upvals,
            call_descs=call_descs,
            known_proto_ids=known_proto_ids,
            spec=spec,
            inst_imix_lo=inst_imix_lo,
            inst_imix_hi=inst_imix_hi,
            cfg_ratchet_rot=cfg_ratchet_rot,
            cfg_ratchet_add=cfg_ratchet_add,
            pad_rot_hi=pad_rot_hi,
        )
        return offset, is_guardian

    def _validate_cfg_instructions(
        self,
        raw_inst_bytes: bytes,
        num_insts: int,
        jump_edges: list[tuple[int, int]],
        entry_ek: int,
        eff_lo: int,
        eff_hi: int,
        layout_id: int,
        word_slice_id: int,
        inverse_opcode_map: dict[int, str],
        max_regs: int,
        num_consts: int,
        num_upvals: int,
        call_descs: list[tuple[int, int, tuple[int, ...]]],
        known_proto_ids: set[int] | None,
        spec: WraithCipherSpec,
        inst_imix_lo: int,
        inst_imix_hi: int,
        cfg_ratchet_rot: int,
        cfg_ratchet_add: int,
        pad_rot_hi: int,
    ) -> None:
        visited_ek: dict[int, int] = {}
        q: deque[tuple[int, int]] = deque([(0, entry_ek & 0xFFFFFFFF)])

        while q:
            pc, cur_ek = q.popleft()
            while True:
                if pc < 0 or pc >= num_insts:
                    raise VMABytecodeValidationError(f"WB1A control flow escaped instruction bounds at pc={pc}")
                if pc in visited_ek:
                    if visited_ek[pc] != cur_ek:
                        raise VMABytecodeValidationError(f"WB1A CFG rolling execution key mismatch at pc={pc}")
                    break
                visited_ek[pc] = cur_ek

                m_lo, m_hi = vma_cfg_pad(
                    ek=cur_ek,
                    eff_pk_lo=eff_lo,
                    eff_pk_hi=eff_hi,
                    inst_idx=pc,
                    pad_rot_hi=pad_rot_hi,
                    imix_lo=inst_imix_lo,
                    imix_hi=inst_imix_hi,
                )
                word_slice = raw_inst_bytes[pc * 8 : (pc + 1) * 8]
                try:
                    op_num, a, b, c, _chk, _, _ = unpack_vma_instruction_word(
                        raw_8bytes=word_slice,
                        layout_id=layout_id,
                        mask_lo=m_lo,
                        mask_hi=m_hi,
                        word_slice_id=word_slice_id,
                    )
                except ValueError as exc:
                    raise VMABytecodeValidationError(str(exc)) from exc

                mnem_str = inverse_opcode_map.get(op_num)
                if mnem_str is None:
                    raise VMABytecodeValidationError(f"WB1A unknown opcode byte {op_num:#x} at pc={pc}")
                op = VMAOp(mnem_str)

                next_ek = vma_ratchet_ek(cur_ek, cfg_ratchet_rot, cfg_ratchet_add)
                if op == VMAOp.A_ENVGUARD:
                    exp_g = ((c & 0xFFFF) * 0x45D9 + 0x3B71) & 0xFFFF
                    next_ek = (next_ek ^ rotl32((exp_g ^ b) & 0xFFFF, 11)) & 0xFFFFFFFF

                eff_b = b
                if op in (
                    VMAOp.A_JMP,
                    VMAOp.A_JMPTRUE,
                    VMAOp.A_JMPFALSE,
                    VMAOp.A_EQJMP,
                    VMAOp.A_LTJMP,
                ):
                    if c >= len(jump_edges):
                        raise VMABytecodeValidationError("WB1A jump edge index out of bounds")
                    t_pc = (jump_edges[c][0] ^ next_ek) & 0xFFFFFFFF
                    unblind_b = (b ^ ((next_ek >> 11) & 0xFFFF) ^ (eff_hi & 0xFFFF)) & 0xFFFF
                    if (t_pc & 0xFFFF) != unblind_b:
                        raise VMABytecodeValidationError("WB1A blinded jump target mismatch")
                    eff_b = t_pc

                self._check_inst_operands(
                    op=op,
                    a=a,
                    b=eff_b,
                    c=c,
                    max_regs=max_regs,
                    num_consts=num_consts,
                    num_upvals=num_upvals,
                    num_insts=num_insts,
                    num_edges=len(jump_edges),
                    call_descs=call_descs,
                    known_proto_ids=known_proto_ids,
                    spec=spec,
                )

                if op == VMAOp.A_JMP:
                    target_ek = (next_ek ^ jump_edges[c][1]) & 0xFFFFFFFF
                    q.append((eff_b, target_ek))
                    break
                if op in (
                    VMAOp.A_JMPTRUE,
                    VMAOp.A_JMPFALSE,
                    VMAOp.A_EQJMP,
                    VMAOp.A_LTJMP,
                ):
                    target_ek = (next_ek ^ jump_edges[c][1]) & 0xFFFFFFFF
                    q.append((eff_b, target_ek))
                    pc += 1
                    cur_ek = next_ek
                    continue
                if op == VMAOp.A_RET:
                    break
                pc += 1
                cur_ek = next_ek

    @staticmethod
    def _check_inst_operands(
        op: VMAOp,
        a: int,
        b: int,
        c: int,
        max_regs: int,
        num_consts: int,
        num_upvals: int,
        num_insts: int,
        num_edges: int,
        call_descs: list[tuple[int, int, tuple[int, ...]]],
        known_proto_ids: set[int] | None,
        spec: WraithCipherSpec,
    ) -> None:
        if op == VMAOp.A_LOADK:
            if a >= max_regs or b >= num_consts:
                raise VMABytecodeValidationError("WB1A A_LOADK operand out of bounds")
        elif op in (VMAOp.A_MOVE, VMAOp.A_GETCELL, VMAOp.A_SETCELL, VMAOp.A_NEG, VMAOp.A_NOT, VMAOp.A_LEN, VMAOp.A_NEZERO):
            if a >= max_regs or b >= max_regs:
                raise VMABytecodeValidationError(f"WB1A {op.value} register out of bounds")
        elif op in (VMAOp.A_BOXCELL, VMAOp.A_CLOSESCOPE, VMAOp.A_NEWTBL):
            if a >= max_regs:
                raise VMABytecodeValidationError(f"WB1A {op.value} register out of bounds")
        elif op == VMAOp.A_GETUPVAL:
            if a >= max_regs or b >= num_upvals:
                raise VMABytecodeValidationError("WB1A A_GETUPVAL operand out of bounds")
        elif op == VMAOp.A_SETUPVAL:
            if a >= num_upvals or b >= max_regs:
                raise VMABytecodeValidationError("WB1A A_SETUPVAL operand out of bounds")
        elif op in (VMAOp.A_GETENV, VMAOp.A_SETENV):
            if a >= max_regs or b >= num_consts:
                raise VMABytecodeValidationError(f"WB1A {op.value} operand out of bounds")
        elif op in (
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
            VMAOp.A_ADD_NUM,
            VMAOp.A_SUB_NUM,
            VMAOp.A_MUL_NUM,
            VMAOp.A_DIV_NUM,
            VMAOp.A_LT_NUM,
            VMAOp.A_LE_NUM,
            VMAOp.A_EQ_PRIM,
            VMAOp.A_CONCAT_STR,
        ):
            if a >= max_regs or b >= max_regs or c >= max_regs:
                raise VMABytecodeValidationError(f"WB1A {op.value} register out of bounds")
        elif op in (VMAOp.A_GETTBLK, VMAOp.A_ADDK, VMAOp.A_SUBK, VMAOp.A_MULK):
            if a >= max_regs or b >= max_regs or c >= num_consts:
                raise VMABytecodeValidationError(f"WB1A {op.value} operand out of bounds")
        elif op == VMAOp.A_SETTBLK:
            if a >= max_regs or b >= num_consts or c >= max_regs:
                raise VMABytecodeValidationError("WB1A A_SETTBLK operand out of bounds")
        elif op == VMAOp.A_APPARR:
            if a >= max_regs or b >= max_regs:
                raise VMABytecodeValidationError("WB1A A_APPARR operand out of bounds")
        elif op == VMAOp.A_JMP:
            if b >= num_insts or c >= num_edges:
                raise VMABytecodeValidationError("WB1A A_JMP target/edge out of bounds")
        elif op in (VMAOp.A_JMPTRUE, VMAOp.A_JMPFALSE):
            if a >= max_regs or b >= num_insts or c >= num_edges:
                raise VMABytecodeValidationError(f"WB1A {op.value} operand out of bounds")
        elif op in (VMAOp.A_EQJMP, VMAOp.A_LTJMP):
            rl = a & 0xFF
            rr = (a >> 8) & 0xFF
            if rl >= max_regs or rr >= max_regs or b >= num_insts or c >= num_edges:
                raise VMABytecodeValidationError(f"WB1A {op.value} operand out of bounds")
        elif op == VMAOp.A_CLOSURE:
            if a >= max_regs:
                raise VMABytecodeValidationError("WB1A A_CLOSURE dst out of bounds")
            child_pid = decode_proto_capability(b, spec.cap_k0, spec.cap_k1)
            if known_proto_ids is not None and child_pid < 0xF000 and child_pid not in known_proto_ids:
                raise VMABytecodeValidationError(f"WB1A A_CLOSURE unknown child proto {child_pid}")
        elif op == VMAOp.A_CALL:
            if b >= max_regs or c >= len(call_descs):
                raise VMABytecodeValidationError("WB1A A_CALL operand out of bounds")
            _, num_res, _ = call_descs[c]
            if num_res == -1 and a >= max_regs:
                raise VMABytecodeValidationError("WB1A A_CALL multret dst out of bounds")
            if num_res > 0 and (a + num_res) > max_regs:
                raise VMABytecodeValidationError("WB1A A_CALL multi-result dst range out of bounds")
        elif op == VMAOp.A_VARARG:
            if b == 0xFFFF:
                if a >= max_regs:
                    raise VMABytecodeValidationError("WB1A A_VARARG multret dst out of bounds")
            elif (a + b) > max_regs:
                raise VMABytecodeValidationError("WB1A A_VARARG multi-result dst out of bounds")
        elif op == VMAOp.A_PREPITER:
            if (a + 3) > max_regs or b >= len(call_descs):
                raise VMABytecodeValidationError("WB1A A_PREPITER operand out of bounds")
        elif op == VMAOp.A_RET:
            if b >= len(call_descs) or c not in (0, 1):
                raise VMABytecodeValidationError("WB1A A_RET operand out of bounds")
        elif op == VMAOp.A_ENVGUARD:
            pass
