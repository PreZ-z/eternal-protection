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
    compute_poly_fnv32,
    derive_env_bound_keys,
    derive_runtime_proto_key,
    encode_proto_capability,
    encrypt_const_bytes,
    mask_upval_descriptor,
    rotl32,
)


class VMBOp(str, Enum):
    B_PUSHK = "B_PUSHK"
    B_PUSHNIL = "B_PUSHNIL"
    B_PUSHTRUE = "B_PUSHTRUE"
    B_PUSHFALSE = "B_PUSHFALSE"
    B_POP = "B_POP"
    B_DUP = "B_DUP"
    B_SWAP = "B_SWAP"
    B_LOADL = "B_LOADL"
    B_STOREL = "B_STOREL"
    B_BOXCELL = "B_BOXCELL"
    B_LOADCELL = "B_LOADCELL"
    B_STORECELL = "B_STORECELL"
    B_CLOSESCOPE = "B_CLOSESCOPE"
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
    B_ADD_NUM = "B_ADD_NUM"
    B_SUB_NUM = "B_SUB_NUM"
    B_MUL_NUM = "B_MUL_NUM"
    B_LT_NUM = "B_LT_NUM"
    B_LE_NUM = "B_LE_NUM"
    B_EQ_PRIM = "B_EQ_PRIM"
    B_CONCAT_STR = "B_CONCAT_STR"
    B_INC_LOCAL_K = "B_INC_LOCAL_K"
    B_LOAD2_ADD = "B_LOAD2_ADD"
    B_LOAD2_SUB = "B_LOAD2_SUB"
    B_EQ_JMPT = "B_EQ_JMPT"
    B_LT_JMPT = "B_LT_JMPT"
    B_NE_JMPT = "B_NE_JMPT"
    B_LE_JMPT = "B_LE_JMPT"
    B_DIV_STOREL = "B_DIV_STOREL"
    B_LOAD2_MUL = "B_LOAD2_MUL"
    B_ENVGUARD = "B_ENVGUARD"


VMB_ALL_MNEMONICS: tuple[str, ...] = tuple(op.value for op in VMBOp)

VMB_MERGED_GROUPS: tuple[tuple[VMBOp, VMBOp, VMBOp, VMBOp], ...] = (
    (VMBOp.B_ADD, VMBOp.B_SUB, VMBOp.B_MUL, VMBOp.B_DIV),
    (VMBOp.B_IDIV, VMBOp.B_MOD, VMBOp.B_POW, VMBOp.B_CONCAT),
    (VMBOp.B_EQ, VMBOp.B_NE, VMBOp.B_LT, VMBOp.B_LE),
    (VMBOp.B_GT, VMBOp.B_GE, VMBOp.B_NEG, VMBOp.B_NOT),
    (VMBOp.B_ADD_NUM, VMBOp.B_SUB_NUM, VMBOp.B_MUL_NUM, VMBOp.B_CONCAT_STR),
    (VMBOp.B_LT_NUM, VMBOp.B_LE_NUM, VMBOp.B_EQ_PRIM, VMBOp.B_LEN),
    (VMBOp.B_PUSHNIL, VMBOp.B_PUSHTRUE, VMBOp.B_PUSHFALSE, VMBOp.B_DUP),
    (VMBOp.B_PUSHK, VMBOp.B_LOADL, VMBOp.B_STOREL, VMBOp.B_SWAP),
    (VMBOp.B_NE_JMPT, VMBOp.B_LE_JMPT, VMBOp.B_DIV_STOREL, VMBOp.B_LOAD2_MUL),
)


def derive_vmb_dispatch_topology(
    handler_shuffle: tuple[str, ...] | None,
    proto_secret_root: int,
    decoder_guard_seed: int,
    dispatch_xor_mask: int,
) -> tuple[list[tuple[int, tuple[VMBOp, ...] | None, int]], dict[str, tuple[int, int]]]:
    drbg = WraithDRBG(
        struct.pack(">II", proto_secret_root & 0xFFFFFFFF, decoder_guard_seed & 0xFFFFFFFF),
        "VMB_MERGED_TOPOLOGY_V4",
    )
    op_to_grp: dict[VMBOp, int] = {}
    shuf_groups: list[tuple[VMBOp, ...]] = []
    for g_idx, grp in enumerate(VMB_MERGED_GROUPS):
        for op in grp:
            op_to_grp[op] = g_idx
        shuf_groups.append(tuple(drbg.shuffle(list(grp))))

    ordered_names = handler_shuffle if handler_shuffle else VMB_ALL_MNEMONICS
    real_slots: list[tuple[VMBOp, ...]] = []
    seen_groups: set[int] = set()
    seen_ops: set[VMBOp] = set()

    for m_str in ordered_names:
        try:
            op = VMBOp(m_str)
        except ValueError:
            continue
        if op in seen_ops:
            continue
        g_idx = op_to_grp.get(op)
        if g_idx is not None:
            if g_idx not in seen_groups:
                seen_groups.add(g_idx)
                real_slots.append(shuf_groups[g_idx])
                for gop in shuf_groups[g_idx]:
                    seen_ops.add(gop)
        else:
            seen_ops.add(op)
            real_slots.append((op,))

    for op in VMBOp:
        if op not in seen_ops:
            g_idx = op_to_grp.get(op)
            if g_idx is not None and g_idx not in seen_groups:
                seen_groups.add(g_idx)
                real_slots.append(shuf_groups[g_idx])
                for gop in shuf_groups[g_idx]:
                    seen_ops.add(gop)
            elif g_idx is None:
                seen_ops.add(op)
                real_slots.append((op,))

    mask = dispatch_xor_mask & 0xFF
    used_tokens: set[int] = set()
    entries: list[tuple[int, tuple[VMBOp, ...] | None, int]] = []
    mnem_to_slot: dict[str, tuple[int, int]] = {}

    for idx0, ops_tup in enumerate(real_slots):
        tok = ((idx0 + 1) ^ mask) & 0xFF
        used_tokens.add(tok)
        htag = drbg.rand_range(1001, 65000)
        entries.append((tok, ops_tup, htag))
        for lane_i, op in enumerate(ops_tup):
            mnem_to_slot[op.value] = (tok, lane_i)

    free_tokens = [t for t in range(256) if t not in used_tokens]
    free_tokens = drbg.shuffle(free_tokens)
    for d_tok in free_tokens[:49]:
        htag = drbg.rand_range(1001, 65000)
        entries.append((d_tok, None, htag))

    entries = drbg.shuffle(entries)
    return entries, mnem_to_slot


VMB_OPERAND_ARITY: dict[VMBOp, int] = {
    VMBOp.B_PUSHK: 1,
    VMBOp.B_PUSHNIL: 0,
    VMBOp.B_PUSHTRUE: 0,
    VMBOp.B_PUSHFALSE: 0,
    VMBOp.B_POP: 0,
    VMBOp.B_DUP: 0,
    VMBOp.B_SWAP: 0,
    VMBOp.B_LOADL: 1,
    VMBOp.B_STOREL: 1,
    VMBOp.B_BOXCELL: 1,
    VMBOp.B_LOADCELL: 1,
    VMBOp.B_STORECELL: 1,
    VMBOp.B_CLOSESCOPE: 1,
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
    VMBOp.B_ADD_NUM: 0,
    VMBOp.B_SUB_NUM: 0,
    VMBOp.B_MUL_NUM: 0,
    VMBOp.B_LT_NUM: 0,
    VMBOp.B_LE_NUM: 0,
    VMBOp.B_EQ_PRIM: 0,
    VMBOp.B_CONCAT_STR: 0,
    VMBOp.B_INC_LOCAL_K: 2,
    VMBOp.B_LOAD2_ADD: 2,
    VMBOp.B_LOAD2_SUB: 2,
    VMBOp.B_EQ_JMPT: 1,
    VMBOp.B_LT_JMPT: 1,
    VMBOp.B_NE_JMPT: 1,
    VMBOp.B_LE_JMPT: 1,
    VMBOp.B_DIV_STOREL: 1,
    VMBOp.B_LOAD2_MUL: 2,
    VMBOp.B_ENVGUARD: 2,
}

SECTION_PERMUTATIONS_B: dict[int, tuple[int, int, int, int]] = {
    0: (0, 1, 2, 3),
    1: (1, 2, 0, 3),
    2: (2, 0, 1, 3),
    3: (0, 2, 3, 1),
    4: (1, 0, 3, 2),
    5: (2, 1, 3, 0),
}


VMB_TAG_NIL = 0x10
VMB_TAG_BOOL_F = 0x20
VMB_TAG_BOOL_T = 0x21
VMB_TAG_F64_BE = 0x30
VMB_TAG_UTF8 = 0x40
VMB_TAG_UTF8_IDX = 0x41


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
    entry_skey: int = 0x85EBCA6B
    block_inst_ranges: tuple[tuple[int, int, int], ...] = ()
    jump_edge_targets: tuple[int, ...] = ()
    is_guardian: bool = False


def encode_varint(value: int, radix_bits: int = 7) -> bytes:
    if value < 0:
        raise ValueError(f"Varint requires non-negative integer (got {value})")
    if radix_bits == 6:
        out = bytearray()
        while True:
            chunk = value & 0x3F
            value >>= 6
            flag = 0x40 if value != 0 else 0x00
            parity = ((chunk ^ (chunk >> 3)) & 1) << 7
            out.append(chunk | flag | parity)
            if value == 0:
                break
        return bytes(out)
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


def decode_varint(buf: bytes, offset: int, radix_bits: int = 7) -> tuple[int, int]:
    if radix_bits == 6:
        result = 0
        shift = 0
        pos = offset
        while True:
            if pos >= len(buf):
                raise ValueError("Truncated radix-64 varint in WB1B stream")
            b = buf[pos]
            pos += 1
            chunk = b & 0x3F
            exp_p = ((chunk ^ (chunk >> 3)) & 1) << 7
            if (b & 0x80) != exp_p:
                raise ValueError("Radix-64 varint parity check failed in WB1B stream")
            result |= chunk << shift
            if (b & 0x40) == 0:
                return result, pos
            shift += 6
            if shift >= 36:
                raise ValueError("Radix-64 varint overflow (>32 bits) in WB1B stream")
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


def encode_uleb128(value: int) -> bytes:
    return encode_varint(value, 7)


def decode_uleb128(buf: bytes, offset: int) -> tuple[int, int]:
    return decode_varint(buf, offset, 7)


def vmb_autokey_enc_byte(
    pt_b: int,
    skey: int,
    eff_lo: int,
    autokey_rot: int = 5,
    autokey_add: int = 0x85EBCA6B,
) -> tuple[int, int]:
    pt = pt_b & 0xFF
    add_m = ((skey >> 3) ^ (eff_lo >> 9)) & 0xFF
    xor_m = ((skey ^ eff_lo) ^ ((skey >> 11) & 0xFF)) & 0xFF
    ct = (((pt + add_m) & 0xFF) ^ xor_m) & 0xFF
    next_skey = (rotl32(skey & 0xFFFFFFFF, autokey_rot) + (autokey_add & 0xFFFFFFFF) + pt) & 0xFFFFFFFF
    return ct, next_skey


def vmb_autokey_dec_byte(
    ct_b: int,
    skey: int,
    eff_lo: int,
    autokey_rot: int = 5,
    autokey_add: int = 0x85EBCA6B,
) -> tuple[int, int]:
    ct = ct_b & 0xFF
    add_m = ((skey >> 3) ^ (eff_lo >> 9)) & 0xFF
    xor_m = ((skey ^ eff_lo) ^ ((skey >> 11) & 0xFF)) & 0xFF
    pt = ((ct ^ xor_m) - add_m) & 0xFF
    next_skey = (rotl32(skey & 0xFFFFFFFF, autokey_rot) + (autokey_add & 0xFFFFFFFF) + pt) & 0xFFFFFFFF
    return pt, next_skey


def _derive_proto_salt_b(master_seed: bytes, proto_id: int, fallback: int) -> int:
    if not master_seed:
        return (fallback ^ ((proto_id + 7) * 0x27D4EB2F)) & 0xFFFFFFFF
    drbg = WraithDRBG(master_seed + struct.pack(">I", proto_id), "PROTO_SALT_B_V3")
    return drbg.rand_u32() | 0x02020201


def _normalize_const_tags_b(const_tags: tuple[int, ...]) -> tuple[int, int, int, int, int, int, int, int]:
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
    cand = 0x53
    while len(extras) < (8 - len(const_tags)):
        if cand not in used:
            extras.append(cand)
            used.add(cand)
        cand = (cand + 17) & 0xFF or 1
    full = list(const_tags) + extras
    return full[0], full[1], full[2], full[3], full[4], full[5], full[6], full[7]


class WB1BSerializer:
    MAGIC = b"WB1B"
    VERSION = 0x08

    @classmethod
    def serialize(
        cls,
        prototypes: list[VMBPrototype],
        opcode_map: dict[str, int],
        stream_iv: int,
        const_add_key: int,
        master_seed: bytes = b"",
        header_order_b: int = 0,
        opcode_aliases: dict[str, tuple[int, ...]] | None = None,
        handler_shuffle: tuple[str, ...] | None = None,
        const_stride: int = 17,
        stream_step: int = 19,
        stream_add: int = 0x5A,
        str_iv_lo: int = 11,
        str_iv_hi: int = 17,
        varint_radix_bits: int = 7,
        section_order_id: int = 0,
        const_tags: tuple[int, ...] = (0x10, 0x20, 0x21, 0x30, 0x40, 0x41, 0x50, 0x51),
        pool_secret_lo: int = 0x31415927,
        pool_secret_hi: int = 0x27182819,
        proto_secret_root: int = 0x85EBCA6B,
        decoder_guard_seed: int = 0x6C62272E,
        cipher_spec: WraithCipherSpec | None = None,
        autokey_rot: int = 5,
        autokey_add: int = 0x85EBCA6B,
        dispatch_xor_mask: int = 0x5A,
        env_keys: tuple[int, int] = (0, 0),
    ) -> bytes:
        spec = cipher_spec or WraithCipherSpec.from_seed(master_seed or b"WB1B_DEFAULT_SPEC")
        t_nil, t_bf, t_bt, t_f64, _t_utf8_raw, t_utf8_recipe, t_i32_zz, t_split_num = _normalize_const_tags_b(
            const_tags
        )

        _closure_entries, mnem_to_slot = derive_vmb_dispatch_topology(
            handler_shuffle,
            proto_secret_root,
            decoder_guard_seed,
            dispatch_xor_mask,
        )

        inv_map: dict[int, str] = {v: k for k, v in opcode_map.items()}
        dispatch_triples: list[tuple[int, int, int]] = []
        seen_codes: set[int] = set()

        def _add_disp(code_b: int, mnem_s: str) -> None:
            slot_info = mnem_to_slot.get(mnem_s)
            if slot_info is None:
                return
            tok, lane_i = slot_info
            cb = code_b & 0xFF
            raw_lb = (((cb * 43 + tok * 17) & 0x3F) << 2) | (lane_i & 0x3)
            lane_enc = (raw_lb ^ ((cb * spec.lane_mult_b + spec.lane_salt_b) & 0xFF)) & 0xFF
            dispatch_triples.append((cb, tok & 0xFF, lane_enc))
            seen_codes.add(cb)

        for code, mnem in sorted(inv_map.items()):
            _add_disp(code, mnem)
        if opcode_aliases:
            for mnem, alias_codes in opcode_aliases.items():
                for ac in alias_codes:
                    if (ac & 0xFF) not in seen_codes:
                        _add_disp(ac, mnem)

        digest_pairs = [(c, ((tk << 8) | le) & 0xFFFF) for c, tk, le in dispatch_triples]
        dec_digest = compute_decoder_integrity_digest(
            digest_pairs,
            decoder_guard_seed,
            spec.const_mac_c1,
            spec.const_mac_c2,
        )

        all_strings: list[str] = []
        for proto in prototypes:
            for c in proto.constants:
                if c.tag == VMB_TAG_UTF8:
                    all_strings.append(str(c.value))

        frag_pool = FragmentedStringPool.build(
            strings=all_strings,
            spec=spec,
            seed=master_seed or b"WB1B_FRAG_SEED",
            domain="WB1B_FRAG_POOL_V3",
            pool_secret_lo=pool_secret_lo,
            pool_secret_hi=pool_secret_hi,
        )

        r6_bit = 1 if varint_radix_bits == 6 else 0
        packed_flags = ((header_order_b & 0x3) | (r6_bit << 2) | ((section_order_id & 0x7) << 3)) & 0xFF

        chunks: list[bytes] = [
            spec.magic_b,
            struct.pack(">BBII", cls.VERSION, packed_flags, stream_iv & 0xFFFFFFFF, dec_digest & 0xFFFFFFFF),
            struct.pack(">B", len(dispatch_triples)),
        ]
        for code, tok, lane_enc in dispatch_triples:
            chunks.append(struct.pack(">BBB", code, tok, lane_enc))

        chunks.append(encode_varint(len(frag_pool.fragments), varint_radix_bits))
        for ct, frag_salt, frag_mac in frag_pool.fragments:
            chunks.append(encode_varint(len(ct), varint_radix_bits))
            chunks.append(struct.pack(">HI", frag_salt & 0xFFFF, frag_mac & 0xFFFFFFFF))
            chunks.append(ct)

        chunks.append(encode_varint(len(prototypes), varint_radix_bits))
        sec_perm = SECTION_PERMUTATIONS_B[section_order_id % 6]

        for proto in prototypes:
            proto_salt = _derive_proto_salt_b(master_seed, proto.proto_id, stream_iv)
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
            hdr_fields = [
                cap_id,
                proto.num_params,
                va_tier,
                proto.num_locals,
                proto.max_stack_depth,
            ]
            if header_order_b == 0:
                order = (0, 1, 2, 3, 4)
            elif header_order_b == 1:
                order = (3, 4, 0, 1, 2)
            elif header_order_b == 2:
                order = (1, 3, 0, 4, 2)
            else:
                order = (4, 2, 1, 3, 0)
            for f_i in order:
                p_buf.append(encode_varint(hdr_fields[f_i], varint_radix_bits))

            p_buf.append(struct.pack(">II", proto_salt & 0xFFFFFFFF, (proto.entry_skey ^ pk_hi) & 0xFFFFFFFF))

            num_drbg = WraithDRBG((master_seed or b"WB1B_NUM") + struct.pack(">I", cap_id), "WB1B_CONST_REPR_V3")
            const_sec: list[bytes] = [encode_varint(len(proto.constants), varint_radix_bits)]
            for k_idx, c in enumerate(proto.constants):
                if c.tag == VMB_TAG_NIL:
                    const_sec.append(struct.pack(">B", t_nil))
                elif c.tag == VMB_TAG_BOOL_F:
                    const_sec.append(struct.pack(">B", t_bf))
                elif c.tag == VMB_TAG_BOOL_T:
                    const_sec.append(struct.pack(">B", t_bt))
                elif c.tag == VMB_TAG_F64_BE:
                    ok_i30, ival = is_exact_signed_i30(c.value)
                    mode = num_drbg.rand_range(0, 3) if ok_i30 else 0
                    if ok_i30 and mode == 1:
                        const_sec.append(struct.pack(">B", t_i32_zz))
                        raw_zz = struct.pack(">I", encode_zigzag32(ival))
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
                        const_sec.append(struct.pack(">I", mac_zz & 0xFFFFFFFF))
                        const_sec.append(ct_zz)
                    elif ok_i30 and mode == 2 and -100000000 <= ival <= 100000000:
                        const_sec.append(struct.pack(">B", t_split_num))
                        raw_sp = encode_affine_split_payload(ival, num_drbg, big_endian=True)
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
                        const_sec.append(struct.pack(">I", mac_sp & 0xFFFFFFFF))
                        const_sec.append(ct_sp)
                    else:
                        const_sec.append(struct.pack(">B", t_f64))
                        raw_f64 = struct.pack(">d", float(c.value))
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
                        const_sec.append(struct.pack(">I", mac_f64 & 0xFFFFFFFF))
                        const_sec.append(ct_f64)
                elif c.tag == VMB_TAG_UTF8:
                    const_sec.append(struct.pack(">B", t_utf8_recipe))
                    s_val = str(c.value)
                    s_bytes = s_val.encode("utf-8")
                    steps = frag_pool.recipes[s_val]
                    recipe_raw = bytearray()
                    recipe_raw.extend(struct.pack(">H", len(steps)))
                    for masked_idx, mask_val in steps:
                        recipe_raw.extend(struct.pack(">HH", masked_idx & 0xFFFF, mask_val & 0xFFFF))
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
                    str_crc = compute_poly_crc32(s_bytes, spec)
                    const_sec.append(encode_varint(len(ct_rec), varint_radix_bits))
                    const_sec.append(struct.pack(">II", mac_rec & 0xFFFFFFFF, str_crc))
                    const_sec.append(ct_rec)
                else:
                    raise ValueError(f"Unknown WB1B constant tag {c.tag:#x}")

            upv_sec: list[bytes] = [encode_varint(len(proto.upvalues), varint_radix_bits)]
            for u_idx, (mode_b, p_slot) in enumerate(proto.upvalues):
                enc_u = mask_upval_descriptor(mode_b == 0x01, p_slot, u_idx, eff_lo, eff_hi)
                upv_sec.append(encode_varint(enc_u, varint_radix_bits))

            cap_sec: list[bytes] = [encode_varint(len(proto.captured_locals), varint_radix_bits)]
            for c_slot in proto.captured_locals:
                cap_sec.append(encode_varint(c_slot, varint_radix_bits))

            ranges = proto.block_inst_ranges
            if not ranges:
                ranges = ((0, len(proto.instructions), proto.entry_skey),)

            sbuf_enc = bytearray()
            block_start_bp: list[int] = []
            edge_outgoing_skey: dict[int, int] = {}
            chaff_drbg = WraithDRBG((master_seed or b"WB1B_CH") + struct.pack(">I", cap_id), "WB1B_SBUF_CHAFF")

            for r_idx, (start_i, end_i, b_skey) in enumerate(ranges):
                block_start_bp.append(len(sbuf_enc))
                cur_skey = b_skey & 0xFFFFFFFF
                for inst_idx in range(start_i, end_i):
                    inst = proto.instructions[inst_idx]
                    aliases = opcode_aliases.get(inst.op.value) if opcode_aliases else None
                    if aliases and len(aliases) > 1:
                        op_num = aliases[(cap_id + inst_idx) % len(aliases)]
                    else:
                        op_num = opcode_map[inst.op.value]

                    if inst.op == VMBOp.B_CLOSURE:
                        ops = (encode_proto_capability(inst.operands[0], spec.cap_k0, spec.cap_k1),)
                    else:
                        ops = inst.operands

                    raw_bytes = bytearray([op_num & 0xFF])
                    for op_val in ops:
                        raw_bytes.extend(encode_varint(op_val, varint_radix_bits))

                    for pt_b in raw_bytes:
                        ct_b, cur_skey = vmb_autokey_enc_byte(
                            pt_b=pt_b,
                            skey=cur_skey,
                            eff_lo=eff_lo,
                            autokey_rot=autokey_rot,
                            autokey_add=autokey_add,
                        )
                        sbuf_enc.append(ct_b)

                    if inst.op == VMBOp.B_ENVGUARD:
                        exp_g = ((ops[1] & 0xFFFF) * 0x45D9 + 0x3B71) & 0xFFFF
                        cur_skey = (cur_skey ^ rotl32((exp_g ^ ops[0]) & 0xFFFF, 9)) & 0xFFFFFFFF

                    if inst.op in (
                        VMBOp.B_JMP,
                        VMBOp.B_JMPT,
                        VMBOp.B_JMPF,
                        VMBOp.B_EQ_JMPT,
                        VMBOp.B_LT_JMPT,
                        VMBOp.B_NE_JMPT,
                        VMBOp.B_LE_JMPT,
                    ):
                        edge_outgoing_skey[ops[0]] = cur_skey

                if r_idx + 1 < len(ranges):
                    sbuf_enc.extend(chaff_drbg.randbytes(chaff_drbg.rand_range(6, 15)))

            inst_sec: list[bytes] = [
                encode_varint(len(proto.instructions), varint_radix_bits),
                encode_varint(len(proto.jump_edge_targets), varint_radix_bits),
                encode_varint(len(sbuf_enc), varint_radix_bits),
            ]
            for edge_id, target_b_idx in enumerate(proto.jump_edge_targets):
                target_bp = block_start_bp[target_b_idx]
                target_skey = ranges[target_b_idx][2] & 0xFFFFFFFF
                out_skey = edge_outgoing_skey[edge_id]
                delta_skey = (out_skey ^ target_skey) & 0xFFFFFFFF
                j_m0 = (eff_lo ^ rotl32(eff_hi, (edge_id & 15) + 1)) & 0xFFFFFFFF
                j_m1 = (eff_hi ^ rotl32(eff_lo, (edge_id & 15) + 3)) & 0xFFFFFFFF
                inst_sec.append(
                    struct.pack(">II", (target_bp ^ out_skey ^ j_m0) & 0xFFFFFFFF, (delta_skey ^ j_m1) & 0xFFFFFFFF)
                )
            inst_sec.append(bytes(sbuf_enc))

            sections = [b"".join(const_sec), b"".join(upv_sec), b"".join(cap_sec), b"".join(inst_sec)]
            for s_id in sec_perm:
                p_buf.append(sections[s_id])

            proto_payload = b"".join(p_buf)
            tag32 = (compute_poly_fnv32(proto_payload, stream_iv, spec) ^ pk_lo) & 0xFFFFFFFF
            rec_len = len(proto_payload) + 4
            masked_cap = (cap_id ^ ((proto_secret_root >> 11) & 0xFFFF)) & 0xFFFF
            masked_len = (rec_len ^ proto_secret_root ^ ((cap_id * 15217) & 0xFFFFFFFF)) & 0xFFFFFFFF
            chunks.append(struct.pack(">HI", masked_cap, masked_len))
            chunks.append(proto_payload)
            chunks.append(struct.pack(">I", tag32))

        return b"".join(chunks)
