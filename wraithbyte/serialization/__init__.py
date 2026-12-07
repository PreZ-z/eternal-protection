from dataclasses import dataclass

from wraithbyte.diversification import WraithDRBG
from wraithbyte.security.crypto import (
    WraithCipherSpec,
    encode_polymorphic_radix85,
    encode_whitened_radix85,
    wraith_duplex_encrypt,
)


_B85_ALPHABET = tuple(chr(c) for c in range(33, 118))


def encode_encrypted_base85_blob(
    raw_blob: bytes,
    initial_key: int,
    mult_key: int,
    add_key: int,
    fallback_key: int,
    feistel_k1: int = 5,
    feistel_k2: int = 11,
    cipher_spec: WraithCipherSpec | None = None,
    nonce: int = 0,
    domain_tag: int = 0,
    whiten_init: int | None = None,
    whiten_mult: int | None = None,
) -> tuple[str, int]:
    if cipher_spec is not None:
        ct, aead_tag = wraith_duplex_encrypt(raw_blob, cipher_spec, nonce, domain_tag)
        cur_init = initial_key & 0xFF
        if cur_init == 0:
            cur_init = fallback_key & 0xFF
        for _attempt in range(255):
            state = cur_init
            framed = bytearray(len(ct) + 1)
            framed[0] = state
            for idx, b in enumerate(ct):
                if state == 0:
                    state = fallback_key & 0xFF
                L = (b >> 4) & 0x0F
                R = b & 0x0F
                r1 = ((R * feistel_k1) + (state & 0x0F) + (idx & 0x0F)) & 0x0F
                L, R = R, (L + r1) & 0x0F
                r2 = ((R * feistel_k2) + ((state >> 4) & 0x0F) + ((idx >> 4) & 0x0F)) & 0x0F
                L, R = R, (L + r2) & 0x0F
                feistel_b = ((L << 4) | R) & 0xFF
                enc_b = (feistel_b + state) & 0xFF
                framed[idx + 1] = enc_b
                state = (state * mult_key + add_key + enc_b) & 0xFF
            if whiten_init is not None and whiten_mult is not None:
                b85_str = encode_whitened_radix85(
                    bytes(framed),
                    cipher_spec.alphabet,
                    whiten_init,
                    whiten_mult,
                )
            else:
                b85_str = encode_polymorphic_radix85(bytes(framed), cipher_spec.alphabet)
            if "]==]" not in b85_str and "]=======]" not in b85_str:
                return b85_str, aead_tag
            cur_init = ((cur_init + 17) & 0xFF) or (fallback_key & 0xFF)
        return b85_str, aead_tag

    state = initial_key & 0xFF
    if state == 0:
        state = fallback_key & 0xFF
    encrypted = bytearray(len(raw_blob) + 1)
    encrypted[0] = state

    for idx, b in enumerate(raw_blob):
        if state == 0:
            state = fallback_key & 0xFF
        L = (b >> 4) & 0x0F
        R = b & 0x0F
        r1 = ((R * feistel_k1) + (state & 0x0F) + (idx & 0x0F)) & 0x0F
        L, R = R, (L + r1) & 0x0F
        r2 = ((R * feistel_k2) + ((state >> 4) & 0x0F) + ((idx >> 4) & 0x0F)) & 0x0F
        L, R = R, (L + r2) & 0x0F
        feistel_b = ((L << 4) | R) & 0xFF
        enc_b = (feistel_b + state) & 0xFF
        encrypted[idx + 1] = enc_b
        state = (state * mult_key + add_key + enc_b) & 0xFF

    out_chars: list[str] = []
    n = len(encrypted)
    pos = 0
    while pos + 4 <= n:
        val = (
            (encrypted[pos] << 24)
            | (encrypted[pos + 1] << 16)
            | (encrypted[pos + 2] << 8)
            | encrypted[pos + 3]
        )
        c4 = val % 85
        val //= 85
        c3 = val % 85
        val //= 85
        c2 = val % 85
        val //= 85
        c1 = val % 85
        c0 = val // 85
        out_chars.extend(
            (
                _B85_ALPHABET[c0],
                _B85_ALPHABET[c1],
                _B85_ALPHABET[c2],
                _B85_ALPHABET[c3],
                _B85_ALPHABET[c4],
            )
        )
        pos += 4

    rem = n - pos
    if rem > 0:
        padded = [0, 0, 0, 0]
        for i in range(rem):
            padded[i] = encrypted[pos + i]
        val = (padded[0] << 24) | (padded[1] << 16) | (padded[2] << 8) | padded[3]
        c4 = val % 85
        val //= 85
        c3 = val % 85
        val //= 85
        c2 = val % 85
        val //= 85
        c1 = val % 85
        c0 = val // 85
        chunk = [_B85_ALPHABET[c0], _B85_ALPHABET[c1], _B85_ALPHABET[c2], _B85_ALPHABET[c3], _B85_ALPHABET[c4]]
        out_chars.extend(chunk[: rem + 1])

    return "".join(out_chars), 0


def apply_outer_xor(blob: bytes, iv: int, mult: int, add: int) -> bytes:
    state = iv & 0xFF
    out = bytearray(len(blob))
    for i, b in enumerate(blob):
        out[i] = b ^ state
        state = (state * mult + add) & 0xFF
    return bytes(out)


def compute_blob_hash(blob: bytes, init_val: int = 0x5A39B7C1, rot_amt: int = 5) -> int:
    h = init_val & 0xFFFFFFFF
    r = max(1, min(31, rot_amt))
    inv_r = 32 - r
    for b in blob:
        h_lo = (h << r) & 0xFFFFFFFF
        h_hi = (h >> inv_r) & 0xFFFFFFFF
        h = ((h_lo | h_hi) ^ b) & 0xFFFFFFFF
    return h


@dataclass(frozen=True)
class OpaqueRuntimeLayout:
    b85_init_a: int
    b85_mult_a: int
    b85_add_a: int
    b85_fall_a: int
    b85_init_b: int
    b85_mult_b: int
    b85_add_b: int
    b85_fall_b: int
    tuple_tag_key: int
    tuple_len_key: int
    upval_val_key: int
    upval_mode_key: int
    upval_slot_key: int
    vma_inst_perm: tuple[int, int, int, int]
    vmb_inst_perm: tuple[int, int, int]
    cd_flag_key: int
    cd_res_key: int
    cd_args_key: int
    cd_nargs_key: int
    proto_a_keys: tuple[int, ...]
    proto_b_keys: tuple[int, ...]
    feistel_k1_a: int = 5
    feistel_k2_a: int = 11
    feistel_k1_b: int = 7
    feistel_k2_b: int = 13
    probe_m1: int = 104729
    probe_m2: int = 130003
    entry_style: int = 0
    outer_xor_iv_a: int = 0x37
    outer_xor_mult_a: int = 0xB3
    outer_xor_add_a: int = 0x1F
    outer_xor_iv_b: int = 0x5D
    outer_xor_mult_b: int = 0xC7
    outer_xor_add_b: int = 0x2B
    header_order_a: int = 0
    header_order_b: int = 0
    duplex_nonce_a: int = 0xA1B2C3D4
    duplex_domain_a: int = 0x57423141
    duplex_nonce_b: int = 0xD4C3B2A1
    duplex_domain_b: int = 0x57423142
    cipher_spec: WraithCipherSpec | None = None

    @classmethod
    def from_seed(cls, master_seed: bytes) -> "OpaqueRuntimeLayout":
        drbg = WraithDRBG(master_seed, "OPAQUE_RUNTIME_LAYOUT_V2")

        def odd_byte() -> int:
            return (drbg.rand_range(15, 120) * 2 + 1) & 0xFF

        vma_p = tuple(drbg.shuffle([1, 2, 3, 4]))
        vmb_p = tuple(drbg.shuffle([1, 2, 3]))
        pa_k = tuple(drbg.shuffle(list(range(1, 18))))
        pb_k = tuple(drbg.shuffle(list(range(1, 18))))
        cd_k = drbg.shuffle([1, 2, 3, 4])
        up_k = drbg.shuffle([1, 2, 3])

        t_tag = -(drbg.rand_range(1000, 90000))
        t_len = -(drbg.rand_range(90001, 180000))

        cipher_spec = WraithCipherSpec.from_seed(master_seed)

        return cls(
            b85_init_a=drbg.rand_range(19, 250),
            b85_mult_a=odd_byte(),
            b85_add_a=drbg.rand_range(7, 240),
            b85_fall_a=drbg.rand_range(31, 251),
            b85_init_b=drbg.rand_range(23, 250),
            b85_mult_b=odd_byte(),
            b85_add_b=drbg.rand_range(11, 240),
            b85_fall_b=drbg.rand_range(37, 251),
            tuple_tag_key=t_tag,
            tuple_len_key=t_len,
            upval_val_key=up_k[0],
            upval_mode_key=up_k[1],
            upval_slot_key=up_k[2],
            vma_inst_perm=vma_p,
            vmb_inst_perm=vmb_p,
            cd_flag_key=cd_k[0],
            cd_res_key=cd_k[1],
            cd_args_key=cd_k[2],
            cd_nargs_key=cd_k[3],
            proto_a_keys=pa_k,
            proto_b_keys=pb_k,
            feistel_k1_a=[3, 5, 7, 9, 11, 13][drbg.rand_range(0, 6)],
            feistel_k2_a=[3, 5, 7, 9, 11, 13][drbg.rand_range(0, 6)],
            feistel_k1_b=[3, 5, 7, 9, 11, 13][drbg.rand_range(0, 6)],
            feistel_k2_b=[3, 5, 7, 9, 11, 13][drbg.rand_range(0, 6)],
            probe_m1=drbg.rand_range(50000, 300000),
            probe_m2=drbg.rand_range(50000, 300000),
            entry_style=drbg.rand_range(0, 4),
            outer_xor_iv_a=drbg.rand_range(1, 255),
            outer_xor_mult_a=(drbg.rand_range(15, 120) * 2 + 1) & 0xFF,
            outer_xor_add_a=drbg.rand_range(1, 253),
            outer_xor_iv_b=drbg.rand_range(1, 255),
            outer_xor_mult_b=(drbg.rand_range(15, 120) * 2 + 1) & 0xFF,
            outer_xor_add_b=drbg.rand_range(1, 253),
            header_order_a=drbg.rand_range(0, 4),
            header_order_b=drbg.rand_range(0, 4),
            duplex_nonce_a=drbg.rand_u32() | 0x01010101,
            duplex_domain_a=drbg.rand_u32() | 0x10000001,
            duplex_nonce_b=drbg.rand_u32() | 0x02020202,
            duplex_domain_b=drbg.rand_u32() | 0x20000001,
            cipher_spec=cipher_spec,
        )
