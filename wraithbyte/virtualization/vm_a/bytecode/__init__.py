from dataclasses import dataclass
from enum import Enum
import struct
from typing import Any

from wraithbyte.compiler.constpool import (
    encode_affine_split_payload,
    encode_zigzag32,
    is_exact_signed_i30,
)
from wraithbyte.diversification import WraithDRBG
from wraithbyte.security.crypto import (
    FragmentedStringPool,
    WraithCipherSpec,
    compute_decoder_integrity_digest,
    compute_poly_crc32,
    derive_env_bound_keys,
    derive_runtime_proto_key,
    encode_proto_capability,
    encrypt_const_bytes,
    mask_upval_descriptor,
    rotl32,
    rotr32,
)


class VMAOp(str, Enum):
    A_LOADK = "A_LOADK"
    A_MOVE = "A_MOVE"
    A_BOXCELL = "A_BOXCELL"
    A_GETCELL = "A_GETCELL"
    A_SETCELL = "A_SETCELL"
    A_CLOSESCOPE = "A_CLOSESCOPE"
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
    A_ADD_NUM = "A_ADD_NUM"
    A_SUB_NUM = "A_SUB_NUM"
    A_MUL_NUM = "A_MUL_NUM"
    A_DIV_NUM = "A_DIV_NUM"
    A_LT_NUM = "A_LT_NUM"
    A_LE_NUM = "A_LE_NUM"
    A_EQ_PRIM = "A_EQ_PRIM"
    A_CONCAT_STR = "A_CONCAT_STR"
    A_ADDK = "A_ADDK"
    A_SUBK = "A_SUBK"
    A_MULK = "A_MULK"
    A_EQJMP = "A_EQJMP"
    A_LTJMP = "A_LTJMP"
    A_LEJMP = "A_LEJMP"
    A_NEJMP = "A_NEJMP"
    A_DIVK = "A_DIVK"
    A_ENVGUARD = "A_ENVGUARD"


VMA_ALL_MNEMONICS: tuple[str, ...] = tuple(op.value for op in VMAOp)

VMA_MERGED_GROUPS: tuple[tuple[VMAOp, VMAOp, VMAOp, VMAOp], ...] = (
    (VMAOp.A_ADD, VMAOp.A_SUB, VMAOp.A_MUL, VMAOp.A_DIV),
    (VMAOp.A_IDIV, VMAOp.A_MOD, VMAOp.A_POW, VMAOp.A_CONCAT),
    (VMAOp.A_EQ, VMAOp.A_NE, VMAOp.A_LT, VMAOp.A_LE),
    (VMAOp.A_GT, VMAOp.A_GE, VMAOp.A_NEG, VMAOp.A_NOT),
    (VMAOp.A_ADD_NUM, VMAOp.A_SUB_NUM, VMAOp.A_MUL_NUM, VMAOp.A_DIV_NUM),
    (VMAOp.A_LT_NUM, VMAOp.A_LE_NUM, VMAOp.A_EQ_PRIM, VMAOp.A_CONCAT_STR),
    (VMAOp.A_MOVE, VMAOp.A_LOADK, VMAOp.A_GETTBL, VMAOp.A_SETTBL),
    (VMAOp.A_FMA, VMAOp.A_FMS, VMAOp.A_ADDK, VMAOp.A_SUBK),
    (VMAOp.A_MULK, VMAOp.A_DIVK, VMAOp.A_LEJMP, VMAOp.A_NEJMP),
)


def derive_vma_dispatch_topology(
    handler_shuffle: tuple[str, ...] | None,
    proto_secret_root: int,
    decoder_guard_seed: int,
) -> tuple[list[tuple[int, tuple[VMAOp, ...] | None, int]], dict[str, tuple[int, int]]]:
    drbg = WraithDRBG(
        struct.pack("<II", proto_secret_root & 0xFFFFFFFF, decoder_guard_seed & 0xFFFFFFFF),
        "VMA_MERGED_TOPOLOGY_V4",
    )
    op_to_grp: dict[VMAOp, int] = {}
    shuf_groups: list[tuple[VMAOp, ...]] = []
    for g_idx, grp in enumerate(VMA_MERGED_GROUPS):
        for op in grp:
            op_to_grp[op] = g_idx
        shuf_groups.append(tuple(drbg.shuffle(list(grp))))

    ordered_names = handler_shuffle if handler_shuffle else VMA_ALL_MNEMONICS
    raw_slots: list[tuple[VMAOp, ...] | None] = []
    seen_groups: set[int] = set()
    seen_ops: set[VMAOp] = set()

    for m_str in ordered_names:
        try:
            op = VMAOp(m_str)
        except ValueError:
            continue
        if op in seen_ops:
            continue
        g_idx = op_to_grp.get(op)
        if g_idx is not None:
            if g_idx not in seen_groups:
                seen_groups.add(g_idx)
                raw_slots.append(shuf_groups[g_idx])
                for gop in shuf_groups[g_idx]:
                    seen_ops.add(gop)
        else:
            seen_ops.add(op)
            raw_slots.append((op,))

    for op in VMAOp:
        if op not in seen_ops:
            g_idx = op_to_grp.get(op)
            if g_idx is not None and g_idx not in seen_groups:
                seen_groups.add(g_idx)
                raw_slots.append(shuf_groups[g_idx])
                for gop in shuf_groups[g_idx]:
                    seen_ops.add(gop)
            elif g_idx is None:
                seen_ops.add(op)
                raw_slots.append((op,))

    for _ in range(16):
        raw_slots.append(None)

    mixed_slots = drbg.shuffle(raw_slots)
    bst_items: list[tuple[int, tuple[VMAOp, ...] | None, int]] = []
    mnem_to_slot: dict[str, tuple[int, int]] = {}

    for pos0, ops_tup in enumerate(mixed_slots):
        h_idx = pos0 + 1
        h_tag = drbg.rand_range(1009, 65000)
        bst_items.append((h_idx, ops_tup, h_tag))
        if ops_tup is not None:
            for lane_i, op in enumerate(ops_tup):
                mnem_to_slot[op.value] = (h_idx, lane_i)

    return bst_items, mnem_to_slot


LAYOUT_PERMUTATIONS: dict[int, tuple[int, int, int]] = {
    0: (0, 1, 2),
    1: (0, 2, 1),
    2: (1, 0, 2),
    3: (1, 2, 0),
    4: (2, 0, 1),
    5: (2, 1, 0),
}

SECTION_PERMUTATIONS_A: dict[int, tuple[int, int, int]] = {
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
    entry_ek: int = 0x9E3779B9
    inst_ek_schedule: tuple[int, ...] = ()
    jump_key_deltas: tuple[int, ...] = ()
    is_guardian: bool = False


def vma_cfg_pad(
    ek: int,
    eff_pk_lo: int,
    eff_pk_hi: int,
    inst_idx: int,
    pad_rot_hi: int = 13,
    imix_lo: int = 0x4A6B,
    imix_hi: int = 0x6B2F,
) -> tuple[int, int]:
    im1 = ((inst_idx + 1) * (imix_lo & 0xFFFF)) & 0xFFFFFFFF
    im2 = ((inst_idx + 3) * (imix_hi & 0xFFFF)) & 0xFFFFFFFF
    pad_lo = (ek ^ eff_pk_lo ^ im1) & 0xFFFFFFFF
    pad_hi = (rotl32(ek, pad_rot_hi) ^ eff_pk_hi ^ im2) & 0xFFFFFFFF
    return pad_lo, pad_hi


def vma_ratchet_ek(ek: int, cfg_rot: int = 7, cfg_add: int = 0x9E3779B9) -> int:
    return (rotl32(ek & 0xFFFFFFFF, cfg_rot) + (cfg_add & 0xFFFFFFFF)) & 0xFFFFFFFF


def derive_cd_mask_a(eff_lo: int, eff_hi: int, cd_idx: int) -> int:
    return ((((eff_lo >> 3) ^ (eff_hi & 0xFFFF) ^ ((cd_idx + 1) * 40503)) & 0xFFFF) | 1)


def pack_vma_instruction_word(
    opcode_num: int,
    a: int,
    b: int,
    c: int,
    layout_id: int,
    mask_lo: int,
    mask_hi: int,
    word_slice_id: int = 0,
) -> tuple[bytes, int, int]:
    fields = [a & 0xFFFF, b & 0xFFFF, c & 0xFFFF]
    p0, p1, p2 = LAYOUT_PERMUTATIONS[layout_id]
    f0, f1, f2 = fields[p0], fields[p1], fields[p2]
    chk = ((opcode_num * 31) + f0 + (f1 * 7) + (f2 * 13) + (word_slice_id * 19)) & 0xFF
    op_w = (((opcode_num + ((mask_lo >> 17) & 0xFF)) & 0xFF) ^ ((mask_hi >> 9) & 0xFF)) & 0xFF

    ws = word_slice_id & 3
    if ws == 0:
        word_lo = ((op_w & 0xFF) | ((f0 & 0xFFFF) << 8) | ((f1 & 0xFF) << 24)) & 0xFFFFFFFF
        word_hi = (((f1 >> 8) & 0xFF) | ((f2 & 0xFFFF) << 8) | ((chk & 0xFF) << 24)) & 0xFFFFFFFF
    elif ws == 1:
        word_lo = ((chk & 0xFF) | ((op_w & 0xFF) << 8) | ((f0 & 0xFFFF) << 16)) & 0xFFFFFFFF
        word_hi = ((f1 & 0xFFFF) | ((f2 & 0xFFFF) << 16)) & 0xFFFFFFFF
    elif ws == 2:
        word_lo = ((f0 & 0xFFFF) | ((f1 & 0xFFFF) << 16)) & 0xFFFFFFFF
        word_hi = ((f2 & 0xFFFF) | ((op_w & 0xFF) << 16) | ((chk & 0xFF) << 24)) & 0xFFFFFFFF
    else:
        word_lo = ((f2 & 0xFFFF) | ((op_w & 0xFF) << 16) | ((f0 & 0xFF) << 24)) & 0xFFFFFFFF
        word_hi = (((f0 >> 8) & 0xFF) | ((f1 & 0xFFFF) << 8) | ((chk & 0xFF) << 24)) & 0xFFFFFFFF

    rot_lo = ((ws * 3) + 5) & 31
    rot_hi = ((ws * 5) + 9) & 31
    enc_lo = (rotl32(word_lo, rot_lo) ^ mask_lo) & 0xFFFFFFFF
    enc_hi = (rotl32(word_hi, rot_hi) ^ mask_hi) & 0xFFFFFFFF
    return struct.pack("<II", enc_lo, enc_hi), enc_lo, enc_hi


def unpack_vma_instruction_word(
    raw_8bytes: bytes,
    layout_id: int,
    mask_lo: int,
    mask_hi: int,
    word_slice_id: int = 0,
) -> tuple[int, int, int, int, int, int, int]:
    enc_lo, enc_hi = struct.unpack("<II", raw_8bytes)
    ws = word_slice_id & 3
    rot_lo = ((ws * 3) + 5) & 31
    rot_hi = ((ws * 5) + 9) & 31
    word_lo = rotr32((enc_lo ^ mask_lo) & 0xFFFFFFFF, rot_lo)
    word_hi = rotr32((enc_hi ^ mask_hi) & 0xFFFFFFFF, rot_hi)

    if ws == 0:
        op_w = word_lo & 0xFF
        f0 = (word_lo >> 8) & 0xFFFF
        f1 = ((word_lo >> 24) & 0xFF) | ((word_hi & 0xFF) << 8)
        f2 = (word_hi >> 8) & 0xFFFF
        chk = (word_hi >> 24) & 0xFF
    elif ws == 1:
        chk = word_lo & 0xFF
        op_w = (word_lo >> 8) & 0xFF
        f0 = (word_lo >> 16) & 0xFFFF
        f1 = word_hi & 0xFFFF
        f2 = (word_hi >> 16) & 0xFFFF
    elif ws == 2:
        f0 = word_lo & 0xFFFF
        f1 = (word_lo >> 16) & 0xFFFF
        f2 = word_hi & 0xFFFF
        op_w = (word_hi >> 16) & 0xFF
        chk = (word_hi >> 24) & 0xFF
    else:
        f2 = word_lo & 0xFFFF
        op_w = (word_lo >> 16) & 0xFF
        f0 = ((word_lo >> 24) & 0xFF) | ((word_hi & 0xFF) << 8)
        f1 = (word_hi >> 8) & 0xFFFF
        chk = (word_hi >> 24) & 0xFF

    opcode_num = (((op_w ^ ((mask_hi >> 9) & 0xFF)) - ((mask_lo >> 17) & 0xFF)) & 0xFF)
    expected_chk = ((opcode_num * 31) + f0 + (f1 * 7) + (f2 * 13) + (word_slice_id * 19)) & 0xFF
    if chk != expected_chk:
        raise ValueError(f"WB1A instruction word checksum mismatch ({chk} != {expected_chk})")
    p0, p1, p2 = LAYOUT_PERMUTATIONS[layout_id]
    out = [0, 0, 0]
    out[p0] = f0
    out[p1] = f1
    out[p2] = f2
    return opcode_num, out[0], out[1], out[2], chk, enc_lo, enc_hi


def _derive_proto_salt_a(master_seed: bytes, proto_id: int, fallback: int) -> int:
    if not master_seed:
        return (fallback ^ ((proto_id + 1) * 0x45D9F3B)) & 0xFFFFFFFF
    drbg = WraithDRBG(master_seed + struct.pack("<I", proto_id), "PROTO_SALT_A_V3")
    return drbg.rand_u32() | 0x01010101


def _normalize_const_tags_a(const_tags: tuple[int, ...]) -> tuple[int, int, int, int, int, int, int, int]:
    if len(const_tags) >= 8:
        return (
            const_tags[0],
            const_tags[1],
            const_tags[2],
            const_tags[3],
            const_tags[4],
            const_tags[5],
            const_tags[6],
            const_tags[7],
        )
    used = set(const_tags)
    extras: list[int] = []
    cand = 0xB1
    while len(extras) < (8 - len(const_tags)):
        if cand not in used:
            extras.append(cand)
            used.add(cand)
        cand = (cand + 13) & 0xFF or 1
    full = list(const_tags) + extras
    return full[0], full[1], full[2], full[3], full[4], full[5], full[6], full[7]


class WB1ASerializer:
    MAGIC = b"WB1A"
    VERSION = 0x07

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
        inst_pmix_lo: int = 0x39B9,
        inst_pmix_hi: int = 0x2E35,
        inst_imix_lo: int = 0x4A6B,
        inst_imix_hi: int = 0x6B2F,
        str_iv_lo: int = 7,
        str_iv_hi: int = 13,
        word_slice_id: int = 0,
        section_order_id: int = 0,
        const_tags: tuple[int, ...] = (0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7),
        pool_secret_lo: int = 0x13579BDF,
        pool_secret_hi: int = 0x2468ACE1,
        proto_secret_root: int = 0x9E3779B9,
        decoder_guard_seed: int = 0x517CC1B7,
        cipher_spec: WraithCipherSpec | None = None,
        cfg_ratchet_rot: int = 7,
        cfg_ratchet_add: int = 0x9E3779B9,
        pad_rot_hi: int = 13,
        env_keys: tuple[int, int] = (0, 0),
    ) -> bytes:
        spec = cipher_spec or WraithCipherSpec.from_seed(master_seed or b"WB1A_DEFAULT_SPEC")
        t_nil, t_false, t_true, t_f64, _t_str_raw, t_str_recipe, t_i32_zz, t_split_num = _normalize_const_tags_a(const_tags)

        _bst_slots, mnem_to_slot = derive_vma_dispatch_topology(
            handler_shuffle, proto_secret_root, decoder_guard_seed
        )
        inv_map: dict[int, str] = {v: k for k, v in opcode_map.items()}
        dispatch_triples: list[tuple[int, int, int]] = []
        seen_codes: set[int] = set()

        def _add_disp(code_b: int, mnem_s: str) -> None:
            slot_info = mnem_to_slot.get(mnem_s)
            if slot_info is None:
                return
            h_idx, lane_i = slot_info
            cb = code_b & 0xFF
            raw_lb = (((cb * 37 + h_idx * 13) & 0x3F) << 2) | (lane_i & 0x3)
            lane_enc = (raw_lb ^ ((cb * spec.lane_mult_a + spec.lane_salt_a) & 0xFF)) & 0xFF
            dispatch_triples.append((cb, h_idx & 0xFF, lane_enc))
            seen_codes.add(cb)

        for code, mnem in sorted(inv_map.items()):
            _add_disp(code, mnem)
        if opcode_aliases:
            for mnem, alias_codes in opcode_aliases.items():
                for ac in alias_codes:
                    if (ac & 0xFF) not in seen_codes:
                        _add_disp(ac, mnem)

        digest_pairs = [(c, ((h << 8) | le) & 0xFFFF) for c, h, le in dispatch_triples]
        dec_digest = compute_decoder_integrity_digest(
            digest_pairs,
            decoder_guard_seed,
            spec.const_mac_c1,
            spec.const_mac_c2,
        )

        all_strings: list[str] = []
        for proto in prototypes:
            for c in proto.constants:
                if c.tag == VMA_TAG_STR:
                    all_strings.append(str(c.value))

        frag_pool = FragmentedStringPool.build(
            strings=all_strings,
            spec=spec,
            seed=master_seed or b"WB1A_FRAG_SEED",
            domain="WB1A_FRAG_POOL_V3",
            pool_secret_lo=pool_secret_lo,
            pool_secret_hi=pool_secret_hi,
        )

        packed_flags = ((header_order_a & 0x3) | ((word_slice_id & 0x3) << 2) | ((section_order_id & 0x7) << 4)) & 0xFF
        chunks: list[bytes] = [
            spec.magic_a,
            struct.pack(
                "<BBBIIB",
                cls.VERSION,
                packed_flags,
                layout_id & 0xFF,
                key_seed_salt & 0xFFFFFFFF,
                dec_digest & 0xFFFFFFFF,
                len(dispatch_triples),
            ),
        ]
        for code, hidx, lane_enc in dispatch_triples:
            chunks.append(struct.pack("<BBB", code, hidx, lane_enc))

        pool_chunks: list[bytes] = [struct.pack("<H", len(frag_pool.fragments))]
        for ct, frag_salt, frag_mac in frag_pool.fragments:
            pool_chunks.append(struct.pack("<HHI", len(ct), frag_salt & 0xFFFF, frag_mac & 0xFFFFFFFF))
            pool_chunks.append(ct)
        chunks.append(b"".join(pool_chunks))

        chunks.append(struct.pack("<H", len(prototypes)))
        sec_perm = SECTION_PERMUTATIONS_A[section_order_id % 6]

        for proto in prototypes:
            proto_salt = _derive_proto_salt_a(master_seed, proto.proto_id, key_seed_salt)
            cap_id = encode_proto_capability(proto.proto_id, spec.cap_k0, spec.cap_k1)
            pk_lo, pk_hi = derive_runtime_proto_key(
                proto_secret_root,
                cap_id,
                proto_salt,
                spec.proto_derive_c1,
                spec.proto_derive_c2,
                spec.proto_derive_rot1,
                spec.proto_derive_rot2,
            )
            eff_env_lo = 0 if proto.is_guardian else env_keys[0]
            eff_env_hi = 0 if proto.is_guardian else env_keys[1]
            eff_lo, eff_hi = derive_env_bound_keys(pk_lo, pk_hi, eff_env_lo, eff_env_hi, spec)

            p_buf: list[bytes] = []
            va_tier = ((1 if proto.is_vararg else 0) | ((1 if proto.is_guardian else 0) << 1)) ^ (proto_salt & 0x3)
            np_ = proto.num_params & 0xFF
            mr = proto.max_regs & 0xFFFF

            if header_order_a == 0:
                p_buf.append(struct.pack("<HBBH", cap_id, np_, va_tier, mr))
            elif header_order_a == 1:
                p_buf.append(struct.pack("<HHBB", mr, cap_id, va_tier, np_))
            elif header_order_a == 2:
                p_buf.append(struct.pack("<BHHB", np_, mr, cap_id, va_tier))
            else:
                p_buf.append(struct.pack("<BBHH", va_tier, np_, mr, cap_id))

            p_buf.append(struct.pack("<HHH", len(proto.upvalues), len(proto.captured_locals), len(proto.constants)))
            p_buf.append(struct.pack("<I", proto_salt & 0xFFFFFFFF))
            masked_entry_ek = (proto.entry_ek ^ pk_hi) & 0xFFFFFFFF
            p_buf.append(struct.pack("<I", masked_entry_ek))

            for u_idx, (in_stack, parent_slot) in enumerate(proto.upvalues):
                p_buf.append(
                    struct.pack("<I", mask_upval_descriptor(bool(in_stack), parent_slot, u_idx, eff_lo, eff_hi))
                )
            for cap_reg in proto.captured_locals:
                p_buf.append(struct.pack("<H", cap_reg))

            num_drbg = WraithDRBG((master_seed or b"WB1A_NUM") + struct.pack("<I", cap_id), "WB1A_CONST_REPR_V3")
            const_sec: list[bytes] = []
            for k_idx, c in enumerate(proto.constants):
                if c.tag == VMA_TAG_NIL:
                    const_sec.append(struct.pack("<B", t_nil))
                elif c.tag == VMA_TAG_FALSE:
                    const_sec.append(struct.pack("<B", t_false))
                elif c.tag == VMA_TAG_TRUE:
                    const_sec.append(struct.pack("<B", t_true))
                elif c.tag == VMA_TAG_F64:
                    ok_i30, ival = is_exact_signed_i30(c.value)
                    mode = num_drbg.rand_range(0, 3) if ok_i30 else 0
                    if ok_i30 and mode == 1:
                        const_sec.append(struct.pack("<B", t_i32_zz))
                        raw_zz = struct.pack("<I", encode_zigzag32(ival))
                        ct_zz, mac_zz = encrypt_const_bytes(
                            plaintext=raw_zz,
                            proto_id=cap_id,
                            const_idx=k_idx,
                            proto_key_lo=eff_lo,
                            proto_key_hi=eff_hi,
                            sbox=spec.sbox,
                            c1=spec.const_mac_c1,
                            c2=spec.const_mac_c2,
                        )
                        const_sec.append(struct.pack("<I", mac_zz & 0xFFFFFFFF))
                        const_sec.append(ct_zz)
                    elif ok_i30 and mode == 2 and -100000000 <= ival <= 100000000:
                        const_sec.append(struct.pack("<B", t_split_num))
                        raw_sp = encode_affine_split_payload(ival, num_drbg, big_endian=False)
                        ct_sp, mac_sp = encrypt_const_bytes(
                            plaintext=raw_sp,
                            proto_id=cap_id,
                            const_idx=k_idx,
                            proto_key_lo=eff_lo,
                            proto_key_hi=eff_hi,
                            sbox=spec.sbox,
                            c1=spec.const_mac_c1,
                            c2=spec.const_mac_c2,
                        )
                        const_sec.append(struct.pack("<I", mac_sp & 0xFFFFFFFF))
                        const_sec.append(ct_sp)
                    else:
                        const_sec.append(struct.pack("<B", t_f64))
                        raw_f64 = struct.pack("<d", float(c.value))
                        ct_f64, mac_f64 = encrypt_const_bytes(
                            plaintext=raw_f64,
                            proto_id=cap_id,
                            const_idx=k_idx,
                            proto_key_lo=eff_lo,
                            proto_key_hi=eff_hi,
                            sbox=spec.sbox,
                            c1=spec.const_mac_c1,
                            c2=spec.const_mac_c2,
                        )
                        const_sec.append(struct.pack("<I", mac_f64 & 0xFFFFFFFF))
                        const_sec.append(ct_f64)
                elif c.tag == VMA_TAG_STR:
                    const_sec.append(struct.pack("<B", t_str_recipe))
                    s_val = str(c.value)
                    s_bytes = s_val.encode("utf-8")
                    steps = frag_pool.recipes[s_val]
                    recipe_raw = bytearray()
                    recipe_raw.extend(struct.pack("<H", len(steps)))
                    for masked_idx, mask_val in steps:
                        recipe_raw.extend(struct.pack("<HH", masked_idx & 0xFFFF, mask_val & 0xFFFF))
                    ct_rec, mac_rec = encrypt_const_bytes(
                        plaintext=bytes(recipe_raw),
                        proto_id=cap_id,
                        const_idx=k_idx,
                        proto_key_lo=eff_lo,
                        proto_key_hi=eff_hi,
                        sbox=spec.sbox,
                        c1=spec.const_mac_c1,
                        c2=spec.const_mac_c2,
                    )
                    str_mac = compute_poly_crc32(s_bytes, spec)
                    const_sec.append(struct.pack("<HII", len(ct_rec), mac_rec & 0xFFFFFFFF, str_mac))
                    const_sec.append(ct_rec)
                else:
                    raise ValueError(f"Unknown WB1A constant tag {c.tag:#x}")

            cd_sec: list[bytes] = [struct.pack("<H", len(proto.call_descriptors))]
            for ci, cd in enumerate(proto.call_descriptors):
                cd_mask = derive_cd_mask_a(eff_lo, eff_hi, ci)
                flags = 1 if cd.last_is_multret else 0
                res_enc = 0xFFFF if cd.num_results == -1 else (cd.num_results & 0x7FFF)
                nargs = len(cd.arg_regs) & 0xFFFF
                e_flags = (flags ^ (cd_mask & 0xFF)) & 0xFF
                e_res = (res_enc ^ cd_mask) & 0xFFFF
                e_nargs = (nargs ^ ((cd_mask * 3 + 17) & 0xFFFF)) & 0xFFFF
                cd_sec.append(struct.pack("<BHH", e_flags, e_res, e_nargs))
                for ai1, r in enumerate(cd.arg_regs, start=1):
                    e_arg = (r ^ ((cd_mask + ai1 * 31) & 0xFFFF)) & 0xFFFF
                    cd_sec.append(struct.pack("<H", e_arg))

            schedule = proto.inst_ek_schedule
            use_linear_fallback = len(schedule) != len(proto.instructions)
            cur_ek = proto.entry_ek & 0xFFFFFFFF
            num_edges = len(proto.jump_key_deltas)
            edge_targets = [0] * num_edges
            edge_next_eks = [0] * num_edges
            encoded_inst_words: list[bytes] = []

            for idx, inst in enumerate(proto.instructions):
                aliases = opcode_aliases.get(inst.op.value) if opcode_aliases else None
                if aliases and len(aliases) > 1:
                    op_num = aliases[(cap_id + idx) % len(aliases)]
                else:
                    op_num = opcode_map[inst.op.value]

                ek_here = cur_ek if use_linear_fallback else schedule[idx]
                next_ek_here = vma_ratchet_ek(ek_here, cfg_ratchet_rot, cfg_ratchet_add)
                if inst.op == VMAOp.A_ENVGUARD:
                    exp_g = ((inst.c & 0xFFFF) * 0x45D9 + 0x3B71) & 0xFFFF
                    next_ek_here = (next_ek_here ^ rotl32((exp_g ^ inst.b) & 0xFFFF, 11)) & 0xFFFFFFFF

                op_b = inst.b
                if inst.op == VMAOp.A_CLOSURE:
                    op_b = encode_proto_capability(inst.b, spec.cap_k0, spec.cap_k1)
                elif inst.op in (
                    VMAOp.A_JMP,
                    VMAOp.A_JMPTRUE,
                    VMAOp.A_JMPFALSE,
                    VMAOp.A_EQJMP,
                    VMAOp.A_LTJMP,
                    VMAOp.A_LEJMP,
                    VMAOp.A_NEJMP,
                ):
                    edge_targets[inst.c] = inst.b
                    edge_next_eks[inst.c] = next_ek_here
                    op_b = ((inst.b & 0xFFFF) ^ ((next_ek_here >> 11) & 0xFFFF) ^ (eff_hi & 0xFFFF)) & 0xFFFF

                m_lo, m_hi = vma_cfg_pad(
                    ek=ek_here,
                    eff_pk_lo=eff_lo,
                    eff_pk_hi=eff_hi,
                    inst_idx=idx,
                    pad_rot_hi=pad_rot_hi,
                    imix_lo=inst_imix_lo,
                    imix_hi=inst_imix_hi,
                )
                word_bytes, _, _ = pack_vma_instruction_word(
                    opcode_num=op_num,
                    a=inst.a,
                    b=op_b,
                    c=inst.c,
                    layout_id=layout_id,
                    mask_lo=m_lo,
                    mask_hi=m_hi,
                    word_slice_id=word_slice_id,
                )
                encoded_inst_words.append(word_bytes)
                if use_linear_fallback:
                    cur_ek = next_ek_here

            inst_sec: list[bytes] = [struct.pack("<IH", len(proto.instructions), num_edges)]
            for j_idx, j_delta in enumerate(proto.jump_key_deltas):
                j_m0 = (eff_lo ^ rotl32(eff_hi, (j_idx & 15) + 1)) & 0xFFFFFFFF
                j_m1 = (eff_hi ^ rotl32(eff_lo, (j_idx & 15) + 5)) & 0xFFFFFFFF
                enc_tpc = (edge_targets[j_idx] ^ edge_next_eks[j_idx] ^ j_m0) & 0xFFFFFFFF
                enc_dek = (j_delta ^ j_m1) & 0xFFFFFFFF
                inst_sec.append(struct.pack("<II", enc_tpc, enc_dek))
            inst_sec.extend(encoded_inst_words)

            sections = [b"".join(const_sec), b"".join(cd_sec), b"".join(inst_sec)]
            for s_id in sec_perm:
                p_buf.append(sections[s_id])

            proto_payload = b"".join(p_buf)
            crc = (compute_poly_crc32(proto_payload, spec) ^ pk_lo) & 0xFFFFFFFF
            rec_len = len(proto_payload) + 4
            masked_cap = (cap_id ^ ((proto_secret_root >> 8) & 0xFFFF)) & 0xFFFF
            masked_len = (rec_len ^ proto_secret_root ^ ((cap_id * 17881) & 0xFFFFFFFF)) & 0xFFFFFFFF
            chunks.append(struct.pack("<HI", masked_cap, masked_len))
            chunks.append(proto_payload)
            chunks.append(struct.pack("<I", crc))

        return b"".join(chunks)
