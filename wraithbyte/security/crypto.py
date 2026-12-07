from dataclasses import dataclass
import struct

from wraithbyte.diversification import WraithDRBG


def rotl32(x: int, r: int) -> int:
    r &= 31
    if r == 0:
        return x & 0xFFFFFFFF
    return (((x << r) | ((x & 0xFFFFFFFF) >> (32 - r))) & 0xFFFFFFFF)


def rotr32(x: int, r: int) -> int:
    r &= 31
    if r == 0:
        return x & 0xFFFFFFFF
    return ((((x & 0xFFFFFFFF) >> r) | (x << (32 - r))) & 0xFFFFFFFF)


def rotl8(x: int, r: int) -> int:
    r &= 7
    x &= 0xFF
    if r == 0:
        return x
    return (((x << r) | (x >> (8 - r))) & 0xFF)


def rotr8(x: int, r: int) -> int:
    r &= 7
    x &= 0xFF
    if r == 0:
        return x
    return (((x >> r) | (x << (8 - r))) & 0xFF)


def mul32(a: int, b: int) -> int:
    a &= 0xFFFFFFFF
    b &= 0xFFFFFFFF
    a_lo = a & 0xFFFF
    a_hi = (a >> 16) & 0xFFFF
    b_lo = b & 0xFFFF
    b_hi = (b >> 16) & 0xFFFF
    lo = a_lo * b_lo
    mid = ((a_hi * b_lo + a_lo * b_hi) & 0xFFFF) << 16
    return (lo + mid) & 0xFFFFFFFF


@dataclass(frozen=True)
class WraithCipherSpec:
    k0: int
    k1: int
    k2: int
    k3: int
    round_c0: int
    round_c1: int
    round_c2: int
    round_c3: int
    sbox: tuple[int, ...]
    inv_sbox: tuple[int, ...]
    alphabet: str
    inv_alphabet: tuple[int, ...]
    meta_magic: bytes
    meta_perm: tuple[int, int, int, int]
    meta_mac_seed: int
    frag_min_len: int
    frag_max_len: int
    frag_decoy_count: int
    proto_derive_c1: int
    proto_derive_c2: int
    proto_derive_rot1: int
    proto_derive_rot2: int
    const_mac_c1: int
    const_mac_c2: int
    lazy_tag_a: int
    lazy_tag_b: int
    magic_a: bytes = b"WB1A"
    magic_b: bytes = b"WB1B"
    cap_k0: int = 0x5A39
    cap_k1: int = 0xC71D
    cell_mask_c0: int = 0x9E3779B9
    cell_mask_c1: int = 0x85EBCA6B
    b85_whiten_init_a: int = 23
    b85_whiten_mult_a: int = 37
    b85_whiten_init_b: int = 51
    b85_whiten_mult_b: int = 61
    boot_table_iv: int = 0x5D
    boot_table_mult: int = 0xA7
    boot_table_add: int = 0x3B
    lane_mult_a: int = 73
    lane_salt_a: int = 197
    lane_mult_b: int = 89
    lane_salt_b: int = 149
    crc_poly: int = 0x82F63B78
    crc_init: int = 0x7F4A7C15
    crc_xorout: int = 0x5B2E9D31
    fnv_mult_lo: int = 733
    fnv_shift_mix: int = 512
    blob_hash_init: int = 0x6A09E667
    blob_hash_rot: int = 7
    duplex_len_mult: int = 0x6C62272F
    init_poison_lo: int = 0x73A9C1D5
    init_poison_hi: int = 0x4E8B2F19
    magic_tag_seed_a: int = 0x3C6EF372
    magic_tag_seed_b: int = 0xA54FF53A

    @classmethod
    def from_seed(cls, master_seed: bytes, domain: str = "WRAITH_CUSTOM_CIPHER_V2") -> "WraithCipherSpec":
        drbg = WraithDRBG(master_seed, domain)
        k0 = drbg.rand_u32() | 0x01010101
        k1 = drbg.rand_u32() | 0x10204081
        k2 = drbg.rand_u32() | 0x08040201
        k3 = drbg.rand_u32() | 0x80402011

        rc0 = (drbg.rand_u32() | 1) & 0xFFFFFFFF
        rc1 = (drbg.rand_u32() | 1) & 0xFFFFFFFF
        rc2 = (drbg.rand_u32() | 1) & 0xFFFFFFFF
        rc3 = (drbg.rand_u32() | 1) & 0xFFFFFFFF

        raw_sbox = drbg.shuffle(list(range(256)))
        inv_sbox = [0] * 256
        for idx, val in enumerate(raw_sbox):
            inv_sbox[val] = idx

        base_chars = [chr(c) for c in range(33, 118)]
        for _ in range(16):
            shuffled_chars = drbg.shuffle(base_chars)
            candidate = "".join(shuffled_chars)
            if "]==]" not in candidate and "]=======]" not in candidate:
                break
        alphabet = candidate
        inv_alpha = [-1] * 256
        for idx, ch in enumerate(shuffled_chars):
            inv_alpha[ord(ch)] = idx

        meta_magic = bytes([drbg.rand_range(17, 249) for _ in range(4)])
        meta_perm = tuple(drbg.shuffle([0, 1, 2, 3]))
        meta_mac_seed = drbg.rand_u32() | 0x05050505

        frag_min = drbg.rand_range(2, 5)
        frag_max = drbg.rand_range(frag_min + 2, frag_min + 7)
        frag_decoys = drbg.rand_range(4, 10)

        p_c1 = (drbg.rand_range(0x1001, 0x7FFF) * 2 + 1) & 0xFFFF
        p_c2 = (drbg.rand_range(0x1001, 0x7FFF) * 2 + 1) & 0xFFFF
        p_r1 = drbg.rand_range(3, 15)
        p_r2 = drbg.rand_range(5, 21)

        cm_c1 = (drbg.rand_range(0x101, 0x7FF) * 2 + 1) & 0xFFFF
        cm_c2 = (drbg.rand_range(0x101, 0x7FF) * 2 + 1) & 0xFFFF

        lazy_a = -(drbg.rand_range(210000, 390000))
        lazy_b = -(drbg.rand_range(390001, 580000))

        magic_a = bytes([drbg.rand_range(1, 254) for _ in range(4)])
        while magic_a == b"WB1A":
            magic_a = bytes([drbg.rand_range(1, 254) for _ in range(4)])
        magic_b = bytes([drbg.rand_range(1, 254) for _ in range(4)])
        while magic_b == b"WB1B" or magic_b == magic_a:
            magic_b = bytes([drbg.rand_range(1, 254) for _ in range(4)])

        cap_k0 = drbg.rand_range(0x1001, 0xFFFE) | 1
        cap_k1 = drbg.rand_range(0x1001, 0xFFFE) | 1
        cell_c0 = (drbg.rand_u32() | 1) & 0xFFFFFFFF
        cell_c1 = (drbg.rand_u32() | 1) & 0xFFFFFFFF

        w_init_a = drbg.rand_range(1, 84)
        w_mult_a = drbg.rand_range(3, 82)
        w_init_b = drbg.rand_range(1, 84)
        w_mult_b = drbg.rand_range(3, 82)
        bt_iv = drbg.rand_range(17, 249)
        bt_mult = (drbg.rand_range(19, 121) * 2 + 1) & 0xFF
        bt_add = drbg.rand_range(13, 241)
        lm_a = (drbg.rand_range(17, 121) * 2 + 1) & 0xFF
        ls_a = drbg.rand_range(11, 247)
        lm_b = (drbg.rand_range(19, 123) * 2 + 1) & 0xFF
        ls_b = drbg.rand_range(13, 249)

        poly_candidates = (
            0x82F63B78,
            0xEB31D82E,
            0xD5828281,
            0xA833982B,
            0x992C1A4C,
            0xC96C5795,
            0xBA0DC66B,
        )
        crc_poly = poly_candidates[drbg.rand_range(0, len(poly_candidates))]
        crc_init = (drbg.rand_u32() | 0x01010101) & 0xFFFFFFFF
        crc_xorout = (drbg.rand_u32() | 0x10101011) & 0xFFFFFFFF
        fnv_mult_lo = (drbg.rand_range(137, 2041) * 2 + 1) & 0xFFFF
        if fnv_mult_lo == 403:
            fnv_mult_lo = 409
        fnv_shift_mix = (1 << drbg.rand_range(6, 12)) & 0xFFFF
        blob_hash_init = (drbg.rand_u32() | 0x05050505) & 0xFFFFFFFF
        blob_hash_rot = drbg.rand_range(3, 14)
        duplex_len_mult = (drbg.rand_u32() | 1) & 0xFFFFFFFF
        init_poison_lo = (drbg.rand_u32() | 0x11001101) & 0xFFFFFFFF
        init_poison_hi = (drbg.rand_u32() | 0x22002201) & 0xFFFFFFFF
        magic_tag_seed_a = (drbg.rand_u32() | 0x03030303) & 0xFFFFFFFF
        magic_tag_seed_b = (drbg.rand_u32() | 0x07070707) & 0xFFFFFFFF

        return cls(
            k0=k0,
            k1=k1,
            k2=k2,
            k3=k3,
            round_c0=rc0,
            round_c1=rc1,
            round_c2=rc2,
            round_c3=rc3,
            sbox=tuple(raw_sbox),
            inv_sbox=tuple(inv_sbox),
            alphabet=alphabet,
            inv_alphabet=tuple(inv_alpha),
            meta_magic=meta_magic,
            meta_perm=meta_perm,
            meta_mac_seed=meta_mac_seed,
            frag_min_len=frag_min,
            frag_max_len=frag_max,
            frag_decoy_count=frag_decoys,
            proto_derive_c1=p_c1,
            proto_derive_c2=p_c2,
            proto_derive_rot1=p_r1,
            proto_derive_rot2=p_r2,
            const_mac_c1=cm_c1,
            const_mac_c2=cm_c2,
            lazy_tag_a=lazy_a,
            lazy_tag_b=lazy_b,
            magic_a=magic_a,
            magic_b=magic_b,
            cap_k0=cap_k0,
            cap_k1=cap_k1,
            cell_mask_c0=cell_c0,
            cell_mask_c1=cell_c1,
            b85_whiten_init_a=w_init_a,
            b85_whiten_mult_a=w_mult_a,
            b85_whiten_init_b=w_init_b,
            b85_whiten_mult_b=w_mult_b,
            boot_table_iv=bt_iv,
            boot_table_mult=bt_mult,
            boot_table_add=bt_add,
            lane_mult_a=lm_a,
            lane_salt_a=ls_a,
            lane_mult_b=lm_b,
            lane_salt_b=ls_b,
            crc_poly=crc_poly,
            crc_init=crc_init,
            crc_xorout=crc_xorout,
            fnv_mult_lo=fnv_mult_lo,
            fnv_shift_mix=fnv_shift_mix,
            blob_hash_init=blob_hash_init,
            blob_hash_rot=blob_hash_rot,
            duplex_len_mult=duplex_len_mult,
            init_poison_lo=init_poison_lo,
            init_poison_hi=init_poison_hi,
            magic_tag_seed_a=magic_tag_seed_a,
            magic_tag_seed_b=magic_tag_seed_b,
        )


def compute_poly_crc32(data: bytes, spec: WraithCipherSpec) -> int:
    poly = spec.crc_poly & 0xFFFFFFFF
    c = spec.crc_init & 0xFFFFFFFF
    for b in data:
        x = (c ^ (b & 0xFF)) & 0xFF
        for _ in range(8):
            if x & 1:
                x = ((x >> 1) ^ poly) & 0xFFFFFFFF
            else:
                x = (x >> 1) & 0xFFFFFFFF
        c = ((c >> 8) ^ x) & 0xFFFFFFFF
    return (c ^ (spec.crc_xorout & 0xFFFFFFFF)) & 0xFFFFFFFF


def compute_poly_fnv32(data: bytes, init: int, spec: WraithCipherSpec) -> int:
    h = init & 0xFFFFFFFF
    mlo = spec.fnv_mult_lo & 0xFFFF
    sh_mix = spec.fnv_shift_mix & 0xFFFF
    for b in data:
        x = (h ^ (b & 0xFF)) & 0xFFFFFFFF
        lo = x & 0xFFFF
        hi = (x >> 16) & 0xFFFF
        p_lo = lo * mlo
        p_hi = (hi * mlo + lo * sh_mix) & 0xFFFF
        h = (p_lo + (p_hi << 16)) & 0xFFFFFFFF
    return h


def compute_magic_header_tag(magic4: bytes, seed: int) -> int:
    acc = seed & 0xFFFFFFFF
    add_c = ((seed ^ 0x0517CC1B) | 1) & 0xFFFFFFFF
    for idx, b in enumerate(magic4[:4]):
        term = ((b + 13) * (25117 + idx * 4099)) & 0xFFFFFFFF
        acc = (rotl32(acc, 7) ^ term) & 0xFFFFFFFF
        acc = (rotl32(acc, 11) + add_c) & 0xFFFFFFFF
    return acc & 0xFFFFFFFF


def sponge_permute(
    s0: int,
    s1: int,
    s2: int,
    s3: int,
    rc0: int,
    rc1: int,
    rc2: int,
    rc3: int,
) -> tuple[int, int, int, int]:
    s0 = (s0 + rc0) & 0xFFFFFFFF
    s1 = (s1 ^ rotl32(s0, 7)) & 0xFFFFFFFF
    s2 = (s2 + s1) & 0xFFFFFFFF
    s3 = (s3 ^ rotl32(s2, 13)) & 0xFFFFFFFF

    s0 = (s0 + s3) & 0xFFFFFFFF
    s1 = (s1 ^ rotl32(s0, 11)) & 0xFFFFFFFF
    s2 = (s2 + (s1 ^ rc1)) & 0xFFFFFFFF
    s3 = (s3 ^ rotl32(s2, 19)) & 0xFFFFFFFF

    s0 = (s0 + (s3 ^ rc2)) & 0xFFFFFFFF
    s1 = (s1 ^ rotl32(s0, 5)) & 0xFFFFFFFF
    s2 = (s2 + s1) & 0xFFFFFFFF
    s3 = (s3 ^ rotl32(s2, 17) ^ rc3) & 0xFFFFFFFF
    return s0, s1, s2, s3


def wraith_duplex_encrypt(
    plaintext: bytes,
    spec: WraithCipherSpec,
    nonce: int,
    domain_tag: int,
) -> tuple[bytes, int]:
    s0 = (spec.k0 ^ (nonce & 0xFFFFFFFF)) & 0xFFFFFFFF
    s1 = (spec.k1 ^ (domain_tag & 0xFFFFFFFF)) & 0xFFFFFFFF
    s2 = (spec.k2 ^ mul32(len(plaintext), spec.duplex_len_mult)) & 0xFFFFFFFF
    s3 = (spec.k3 ^ rotl32(nonce ^ domain_tag, 15)) & 0xFFFFFFFF
    s0, s1, s2, s3 = sponge_permute(s0, s1, s2, s3, spec.round_c0, spec.round_c1, spec.round_c2, spec.round_c3)

    sbox = spec.sbox
    out = bytearray(len(plaintext))
    for i, pt in enumerate(plaintext):
        lane = i & 3
        if lane == 0:
            s0, s1, s2, s3 = sponge_permute(s0, s1, s2, s3, spec.round_c0, spec.round_c1, spec.round_c2, spec.round_c3)
        ks_word = (s0 ^ s2) if (lane < 2) else (s1 ^ s3)
        shift = (lane & 1) * 16 + ((i >> 2) & 1) * 8
        ks_byte = (ks_word >> shift) & 0xFF
        rot_amt = ((s3 >> ((lane * 5) & 24)) + i) & 7
        sub = sbox[pt]
        mixed = rotl8((sub + ks_byte) & 0xFF, rot_amt) ^ ((s1 >> (lane * 8)) & 0xFF)
        ct = mixed & 0xFF
        out[i] = ct
        absorb = ((ct << ((lane * 8) & 24)) | ((pt ^ ks_byte) << (((lane + 1) * 8) & 24))) & 0xFFFFFFFF
        s0 = (s0 ^ absorb) & 0xFFFFFFFF
        s2 = (s2 + ct + i + 1) & 0xFFFFFFFF

    s0 = (s0 ^ 0x80000001) & 0xFFFFFFFF
    s0, s1, s2, s3 = sponge_permute(s0, s1, s2, s3, spec.round_c0, spec.round_c1, spec.round_c2, spec.round_c3)
    s0, s1, s2, s3 = sponge_permute(s0, s1, s2, s3, spec.round_c2, spec.round_c3, spec.round_c0, spec.round_c1)
    tag = (s0 ^ s1 ^ s2 ^ s3) & 0xFFFFFFFF
    return bytes(out), tag


def wraith_duplex_decrypt(
    ciphertext: bytes,
    spec: WraithCipherSpec,
    nonce: int,
    domain_tag: int,
    expected_tag: int | None = None,
) -> tuple[bytes, int, bool]:
    s0 = (spec.k0 ^ (nonce & 0xFFFFFFFF)) & 0xFFFFFFFF
    s1 = (spec.k1 ^ (domain_tag & 0xFFFFFFFF)) & 0xFFFFFFFF
    s2 = (spec.k2 ^ mul32(len(ciphertext), spec.duplex_len_mult)) & 0xFFFFFFFF
    s3 = (spec.k3 ^ rotl32(nonce ^ domain_tag, 15)) & 0xFFFFFFFF
    s0, s1, s2, s3 = sponge_permute(s0, s1, s2, s3, spec.round_c0, spec.round_c1, spec.round_c2, spec.round_c3)

    inv_sbox = spec.inv_sbox
    out = bytearray(len(ciphertext))
    for i, ct in enumerate(ciphertext):
        lane = i & 3
        if lane == 0:
            s0, s1, s2, s3 = sponge_permute(s0, s1, s2, s3, spec.round_c0, spec.round_c1, spec.round_c2, spec.round_c3)
        ks_word = (s0 ^ s2) if (lane < 2) else (s1 ^ s3)
        shift = (lane & 1) * 16 + ((i >> 2) & 1) * 8
        ks_byte = (ks_word >> shift) & 0xFF
        rot_amt = ((s3 >> ((lane * 5) & 24)) + i) & 7
        unx = ct ^ ((s1 >> (lane * 8)) & 0xFF)
        unrot = rotr8(unx, rot_amt)
        sub = (unrot - ks_byte) & 0xFF
        pt = inv_sbox[sub]
        out[i] = pt
        absorb = ((ct << ((lane * 8) & 24)) | ((pt ^ ks_byte) << (((lane + 1) * 8) & 24))) & 0xFFFFFFFF
        s0 = (s0 ^ absorb) & 0xFFFFFFFF
        s2 = (s2 + ct + i + 1) & 0xFFFFFFFF

    s0 = (s0 ^ 0x80000001) & 0xFFFFFFFF
    s0, s1, s2, s3 = sponge_permute(s0, s1, s2, s3, spec.round_c0, spec.round_c1, spec.round_c2, spec.round_c3)
    s0, s1, s2, s3 = sponge_permute(s0, s1, s2, s3, spec.round_c2, spec.round_c3, spec.round_c0, spec.round_c1)
    tag = (s0 ^ s1 ^ s2 ^ s3) & 0xFFFFFFFF
    ok = True if expected_tag is None else (tag == (expected_tag & 0xFFFFFFFF))
    return bytes(out), tag, ok


def encode_polymorphic_radix85(data: bytes, alphabet: str) -> str:
    out: list[str] = []
    n = len(data)
    pos = 0
    while pos + 4 <= n:
        val = (
            (data[pos] << 24)
            | (data[pos + 1] << 16)
            | (data[pos + 2] << 8)
            | data[pos + 3]
        )
        c4 = val % 85
        val //= 85
        c3 = val % 85
        val //= 85
        c2 = val % 85
        val //= 85
        c1 = val % 85
        c0 = val // 85
        out.extend((alphabet[c0], alphabet[c1], alphabet[c2], alphabet[c3], alphabet[c4]))
        pos += 4

    rem = n - pos
    if rem > 0:
        padded = [0, 0, 0, 0]
        for i in range(rem):
            padded[i] = data[pos + i]
        val = (padded[0] << 24) | (padded[1] << 16) | (padded[2] << 8) | padded[3]
        c4 = val % 85
        val //= 85
        c3 = val % 85
        val //= 85
        c2 = val % 85
        val //= 85
        c1 = val % 85
        c0 = val // 85
        chunk = [alphabet[c0], alphabet[c1], alphabet[c2], alphabet[c3], alphabet[c4]]
        out.extend(chunk[: rem + 1])
    return "".join(out)


def decode_polymorphic_radix85(encoded: str, inv_alphabet: tuple[int, ...]) -> bytes:
    out = bytearray()
    cnt = 0
    acc = 0
    for ch in encoded:
        code = ord(ch)
        if code < 256:
            digit = inv_alphabet[code]
            if digit >= 0:
                acc = acc * 85 + digit
                cnt += 1
                if cnt == 5:
                    out.append((acc >> 24) & 0xFF)
                    out.append((acc >> 16) & 0xFF)
                    out.append((acc >> 8) & 0xFF)
                    out.append(acc & 0xFF)
                    cnt = 0
                    acc = 0
    if cnt >= 2:
        for _ in range(cnt, 5):
            acc = acc * 85 + 84
        if cnt >= 2:
            out.append((acc >> 24) & 0xFF)
        if cnt >= 3:
            out.append((acc >> 16) & 0xFF)
        if cnt >= 4:
            out.append((acc >> 8) & 0xFF)
    return bytes(out)


def derive_runtime_proto_key(
    build_secret: int,
    proto_id: int,
    proto_salt: int,
    c1: int,
    c2: int,
    rot1: int,
    rot2: int,
) -> tuple[int, int]:
    s = (build_secret ^ proto_salt ^ ((proto_id + 1) * c1)) & 0xFFFFFFFF
    x = rotl32(s, rot1)
    lo = ((x + (proto_salt & 0xFFFF) * c2 + (proto_id + 5) * c1) ^ s) & 0xFFFFFFFF
    y = rotl32((lo ^ proto_salt) & 0xFFFFFFFF, rot2)
    hi = ((y + ((proto_salt >> 16) & 0xFFFF) * c1 + (proto_id + 11) * c2) ^ x) & 0xFFFFFFFF
    return lo | 1, hi | 1


def compute_const_envelope_mac(
    plaintext: bytes,
    proto_id: int,
    const_idx: int,
    proto_key_lo: int,
    c1: int,
    c2: int,
) -> int:
    acc = ((proto_key_lo & 0xFFFF) ^ ((proto_id + 1) * c1) ^ ((const_idx + 1) * c2) ^ (len(plaintext) * 257)) & 0xFFFFFFFF
    for idx, b in enumerate(plaintext):
        step = ((b + 1) * c1 + (idx + 1) * c2) & 0xFFFFFFFF
        acc = (rotl32(acc, 5) ^ step) & 0xFFFFFFFF
    return acc & 0xFFFFFFFF


def encrypt_const_bytes(
    plaintext: bytes,
    proto_id: int,
    const_idx: int,
    proto_key_lo: int,
    proto_key_hi: int,
    sbox: tuple[int, ...],
    c1: int,
    c2: int,
) -> tuple[bytes, int]:
    mac = compute_const_envelope_mac(plaintext, proto_id, const_idx, proto_key_lo, c1, c2)
    st = (proto_key_lo ^ ((proto_id + 3) * c1) ^ ((const_idx + 7) * c2)) & 0xFFFFFFFF
    fb = (proto_key_hi >> 3) & 0xFF
    out = bytearray(len(plaintext))
    for i, b in enumerate(plaintext):
        st = (rotl32(st, 7) + ((i + 1) * c2) + fb) & 0xFFFFFFFF
        ks = ((st >> ((i & 3) * 8)) ^ (st >> 11)) & 0xFF
        rot = ((st >> 19) + i) & 7
        sb = sbox[b]
        ct = rotl8((sb ^ ks) & 0xFF, rot)
        ct = (ct + fb) & 0xFF
        out[i] = ct
        fb = (fb ^ ct ^ ((i * 13 + 5) & 0xFF)) & 0xFF
    return bytes(out), mac


def decrypt_const_bytes(
    ciphertext: bytes,
    proto_id: int,
    const_idx: int,
    proto_key_lo: int,
    proto_key_hi: int,
    inv_sbox: tuple[int, ...],
    c1: int,
    c2: int,
    expected_mac: int | None = None,
) -> tuple[bytes, bool]:
    st = (proto_key_lo ^ ((proto_id + 3) * c1) ^ ((const_idx + 7) * c2)) & 0xFFFFFFFF
    fb = (proto_key_hi >> 3) & 0xFF
    out = bytearray(len(ciphertext))
    for i, ct in enumerate(ciphertext):
        st = (rotl32(st, 7) + ((i + 1) * c2) + fb) & 0xFFFFFFFF
        ks = ((st >> ((i & 3) * 8)) ^ (st >> 11)) & 0xFF
        rot = ((st >> 19) + i) & 7
        unfb = (ct - fb) & 0xFF
        unrot = rotr8(unfb, rot)
        sb = (unrot ^ ks) & 0xFF
        pt = inv_sbox[sb]
        out[i] = pt
        fb = (fb ^ ct ^ ((i * 13 + 5) & 0xFF)) & 0xFF
    mac = compute_const_envelope_mac(bytes(out), proto_id, const_idx, proto_key_lo, c1, c2)
    ok = True if expected_mac is None else (mac == (expected_mac & 0xFFFFFFFF))
    return bytes(out), ok


@dataclass(frozen=True)
class FragmentedStringPool:
    fragments: tuple[tuple[bytes, int, int], ...]
    recipes: dict[str, tuple[tuple[int, int], ...]]

    @classmethod
    def build(
        cls,
        strings: list[str],
        spec: WraithCipherSpec,
        seed: bytes,
        domain: str,
        pool_secret_lo: int,
        pool_secret_hi: int,
    ) -> "FragmentedStringPool":
        drbg = WraithDRBG(seed, domain)
        unique_strings: list[str] = []
        seen: set[str] = set()
        for s in strings:
            if s not in seen:
                seen.add(s)
                unique_strings.append(s)

        raw_frags: list[tuple[bytes, bool]] = []
        frag_dedup: dict[bytes, int] = {}
        str_piece_indices: dict[str, list[int]] = {}
        dedup_hits = 0

        for s in unique_strings:
            b = s.encode("utf-8")
            if len(b) == 0:
                str_piece_indices[s] = []
                continue
            pieces: list[int] = []
            pos = 0
            while pos < len(b):
                rem = len(b) - pos
                if rem <= spec.frag_min_len:
                    chunk_len = rem
                else:
                    hi = min(rem, spec.frag_max_len)
                    chunk_len = drbg.rand_range(spec.frag_min_len, hi + 1)
                chunk = b[pos : pos + chunk_len]
                existing_idx = frag_dedup.get(chunk)
                if existing_idx is not None:
                    idx = existing_idx
                    dedup_hits += 1
                else:
                    idx = len(raw_frags)
                    raw_frags.append((chunk, False))
                    frag_dedup[chunk] = idx
                pieces.append(idx)
                pos += chunk_len
            str_piece_indices[s] = pieces

        for _ in range(spec.frag_decoy_count + dedup_hits):
            dlen = drbg.rand_range(spec.frag_min_len, spec.frag_max_len + 1)
            raw_frags.append((drbg.randbytes(dlen), True))

        perm = drbg.shuffle(list(range(len(raw_frags))))
        old_to_new: dict[int, int] = {}
        encrypted_frags: list[tuple[bytes, int, int]] = []

        for new_idx, old_idx in enumerate(perm):
            old_to_new[old_idx] = new_idx
            frag_bytes, _is_decoy = raw_frags[old_idx]
            frag_salt = drbg.rand_range(1, 0xFFFE)
            ct, mac = encrypt_const_bytes(
                plaintext=frag_bytes,
                proto_id=frag_salt,
                const_idx=new_idx,
                proto_key_lo=pool_secret_lo,
                proto_key_hi=pool_secret_hi,
                sbox=spec.sbox,
                c1=spec.const_mac_c1,
                c2=spec.const_mac_c2,
            )
            encrypted_frags.append((ct, frag_salt, mac))

        recipes: dict[str, tuple[tuple[int, int], ...]] = {}
        for s, old_list in str_piece_indices.items():
            steps: list[tuple[int, int]] = []
            for ord_idx, old_i in enumerate(old_list):
                new_i = old_to_new[old_i]
                mask = ((ord_idx + 1) * 131 + len(old_list) * 17) & 0xFFFF
                steps.append((new_i ^ mask, mask))
            recipes[s] = tuple(steps)

        return cls(fragments=tuple(encrypted_frags), recipes=recipes)


@dataclass(frozen=True)
class BuildMetadataBlock:
    raw_bytes: bytes
    epoch_token: int
    feature_mask: int
    topology_digest: int
    uuid_fold: int
    header_mac: int

    @classmethod
    def create(
        cls,
        spec: WraithCipherSpec,
        build_uuid_bytes: bytes,
        epoch_token: int,
        feature_mask: int,
        vma_count: int,
        vmb_count: int,
        layout_id_a: int,
        header_order_b: int,
    ) -> "BuildMetadataBlock":
        u0, u1, u2, u3 = struct.unpack("<IIII", build_uuid_bytes)
        uuid_fold = (u0 ^ rotl32(u1, 7) ^ rotl32(u2, 15) ^ rotl32(u3, 23)) & 0xFFFFFFFF
        topology_digest = (
            ((vma_count & 0xFFFF) << 16)
            | (vmb_count & 0xFFFF)
            ^ ((layout_id_a & 0xFF) << 8)
            ^ (header_order_b & 0xFF)
            ^ 0x5A3C96E7
        ) & 0xFFFFFFFF

        words = [
            epoch_token & 0xFFFFFFFF,
            feature_mask & 0xFFFFFFFF,
            topology_digest & 0xFFFFFFFF,
            uuid_fold & 0xFFFFFFFF,
        ]
        permuted = [words[spec.meta_perm[i]] for i in range(4)]

        acc = spec.meta_mac_seed & 0xFFFFFFFF
        for m_b in spec.meta_magic:
            acc = (rotl32(acc, 5) ^ (m_b * 0x45D9 + 0x1B)) & 0xFFFFFFFF
        for w in permuted:
            lo = w & 0xFFFF
            hi = (w >> 16) & 0xFFFF
            acc = (rotl32(acc, 7) + lo * spec.const_mac_c1 + hi * spec.const_mac_c2) & 0xFFFFFFFF
        header_mac = acc & 0xFFFFFFFF

        payload = (
            spec.meta_magic
            + struct.pack("<IIII", permuted[0], permuted[1], permuted[2], permuted[3])
            + struct.pack("<I", header_mac)
        )
        return cls(
            raw_bytes=payload,
            epoch_token=epoch_token & 0xFFFFFFFF,
            feature_mask=feature_mask & 0xFFFFFFFF,
            topology_digest=topology_digest,
            uuid_fold=uuid_fold,
            header_mac=header_mac,
        )

    @classmethod
    def parse_and_verify(
        cls,
        raw_bytes: bytes,
        spec: WraithCipherSpec,
        expected_epoch: int | None = None,
        expected_features: int | None = None,
    ) -> "BuildMetadataBlock":
        if len(raw_bytes) < 24:
            raise ValueError("Truncated build metadata block")
        if raw_bytes[:4] != spec.meta_magic:
            raise ValueError("Invalid build metadata magic")
        p0, p1, p2, p3, stored_mac = struct.unpack("<IIIII", raw_bytes[4:24])
        permuted = [p0, p1, p2, p3]
        acc = spec.meta_mac_seed & 0xFFFFFFFF
        for m_b in spec.meta_magic:
            acc = (rotl32(acc, 5) ^ (m_b * 0x45D9 + 0x1B)) & 0xFFFFFFFF
        for w in permuted:
            lo = w & 0xFFFF
            hi = (w >> 16) & 0xFFFF
            acc = (rotl32(acc, 7) + lo * spec.const_mac_c1 + hi * spec.const_mac_c2) & 0xFFFFFFFF
        if (acc & 0xFFFFFFFF) != stored_mac:
            raise ValueError("Build metadata MAC verification failed")
        unpermuted = [0, 0, 0, 0]
        for slot_i in range(4):
            unpermuted[spec.meta_perm[slot_i]] = permuted[slot_i]
        epoch_token, feature_mask, topology_digest, uuid_fold = unpermuted
        if expected_epoch is not None and epoch_token != (expected_epoch & 0xFFFFFFFF):
            raise ValueError("Build metadata epoch token mismatch")
        if expected_features is not None and feature_mask != (expected_features & 0xFFFFFFFF):
            raise ValueError("Build metadata feature mask mismatch")
        return cls(
            raw_bytes=raw_bytes[:24],
            epoch_token=epoch_token,
            feature_mask=feature_mask,
            topology_digest=topology_digest,
            uuid_fold=uuid_fold,
            header_mac=stored_mac,
        )


def compute_decoder_integrity_digest(
    dispatch_pairs: list[tuple[int, int]],
    seed_val: int,
    c1: int,
    c2: int,
) -> int:
    acc = seed_val & 0xFFFFFFFF
    for idx, (op_code, h_idx) in enumerate(dispatch_pairs):
        term = ((op_code + 3) * c1 + (h_idx + 7) * c2 + (idx + 1) * 257) & 0xFFFFFFFF
        acc = (rotl32(acc, 5) ^ term) & 0xFFFFFFFF
    return acc & 0xFFFFFFFF


def _feistel16_round_fn(half: int, rkey: int, round_idx: int) -> int:
    x = ((half ^ rkey) + ((round_idx + 1) * 0x9D)) & 0xFF
    x = (((x * 0x4B) ^ (x >> 3)) + (rkey >> 8)) & 0xFF
    return x


def encode_proto_capability(proto_id: int, k0: int, k1: int) -> int:
    val = proto_id & 0xFFFF
    lo = val & 0xFF
    hi = (val >> 8) & 0xFF
    rkeys = (
        k0 & 0xFFFF,
        k1 & 0xFFFF,
        ((k0 ^ 0x5A3C) + 0x17) & 0xFFFF,
        ((k1 ^ 0xA5C3) + 0x29) & 0xFFFF,
    )
    for r_idx, rk in enumerate(rkeys):
        f_out = _feistel16_round_fn(hi, rk, r_idx)
        lo, hi = hi, (lo ^ f_out) & 0xFF
    return ((hi << 8) | lo) & 0xFFFF


def decode_proto_capability(cap_token: int, k0: int, k1: int) -> int:
    val = cap_token & 0xFFFF
    lo = val & 0xFF
    hi = (val >> 8) & 0xFF
    rkeys = (
        k0 & 0xFFFF,
        k1 & 0xFFFF,
        ((k0 ^ 0x5A3C) + 0x17) & 0xFFFF,
        ((k1 ^ 0xA5C3) + 0x29) & 0xFFFF,
    )
    for r_idx in range(3, -1, -1):
        rk = rkeys[r_idx]
        f_out = _feistel16_round_fn(lo, rk, r_idx)
        lo, hi = (hi ^ f_out) & 0xFF, lo
    return ((hi << 8) | lo) & 0xFFFF


def derive_env_bound_keys(
    pk_lo: int,
    pk_hi: int,
    env_lo: int,
    env_hi: int,
    spec: WraithCipherSpec,
) -> tuple[int, int]:
    e0 = env_lo & 0xFFFFFFFF
    e1 = env_hi & 0xFFFFFFFF
    if e0 == 0 and e1 == 0:
        return (pk_lo & 0xFFFFFFFF) | 1, (pk_hi & 0xFFFFFFFF) | 1
    s0, s1, s2, s3 = sponge_permute(
        pk_lo & 0xFFFFFFFF,
        pk_hi & 0xFFFFFFFF,
        e0,
        e1,
        spec.round_c0,
        spec.round_c1,
        spec.round_c2,
        spec.round_c3,
    )
    return ((s0 ^ s2) & 0xFFFFFFFF) | 1, ((s1 ^ s3) & 0xFFFFFFFF) | 1


def mask_upval_descriptor(in_stack: bool, parent_slot: int, u_idx: int, eff_lo: int, eff_hi: int) -> int:
    raw = (1 if in_stack else 0) | ((parent_slot & 0xFFFF) << 1)
    pad = (rotl32(eff_lo, (u_idx & 15) + 1) ^ eff_hi ^ (((u_idx + 1) * 73244475) & 0xFFFFFFFF)) & 0xFFFFFF
    return (raw ^ pad) & 0xFFFFFF


def unmask_upval_descriptor(enc_val: int, u_idx: int, eff_lo: int, eff_hi: int) -> tuple[bool, int]:
    pad = (rotl32(eff_lo, (u_idx & 15) + 1) ^ eff_hi ^ (((u_idx + 1) * 73244475) & 0xFFFFFFFF)) & 0xFFFFFF
    raw = (enc_val ^ pad) & 0xFFFFFF
    return bool(raw & 1), (raw >> 1) & 0xFFFF


def encode_whitened_radix85(data: bytes, alphabet: str, w_init: int, w_mult: int) -> str:
    raw_digits: list[int] = []
    n = len(data)
    pos = 0
    while pos + 4 <= n:
        val = (
            (data[pos] << 24)
            | (data[pos + 1] << 16)
            | (data[pos + 2] << 8)
            | data[pos + 3]
        )
        c4 = val % 85
        val //= 85
        c3 = val % 85
        val //= 85
        c2 = val % 85
        val //= 85
        c1 = val % 85
        c0 = val // 85
        raw_digits.extend((c0, c1, c2, c3, c4))
        pos += 4

    rem = n - pos
    if rem > 0:
        padded = [0, 0, 0, 0]
        for i in range(rem):
            padded[i] = data[pos + i]
        val = (padded[0] << 24) | (padded[1] << 16) | (padded[2] << 8) | padded[3]
        c4 = val % 85
        val //= 85
        c3 = val % 85
        val //= 85
        c2 = val % 85
        val //= 85
        c1 = val % 85
        c0 = val // 85
        chunk = [c0, c1, c2, c3, c4]
        raw_digits.extend(chunk[: rem + 1])

    out: list[str] = []
    w_st = w_init % 85
    wm = (w_mult % 84) + 1
    for idx0, d in enumerate(raw_digits):
        off = (idx0 * wm) % 85
        enc_d = (d + w_st + off) % 85
        w_st = (w_st * 3 + enc_d + 17) % 85
        out.append(alphabet[enc_d])
    return "".join(out)


def decode_whitened_radix85(
    encoded: str,
    inv_alphabet: tuple[int, ...],
    w_init: int,
    w_mult: int,
) -> bytes:
    out = bytearray()
    cnt = 0
    acc = 0
    w_st = w_init % 85
    wm = (w_mult % 84) + 1
    d_idx = 0
    for ch in encoded:
        code = ord(ch)
        if code < 256:
            raw_d = inv_alphabet[code]
            if raw_d >= 0:
                off = (d_idx * wm) % 85
                d = (raw_d - w_st - off) % 85
                w_st = (w_st * 3 + raw_d + 17) % 85
                d_idx += 1
                acc = acc * 85 + d
                cnt += 1
                if cnt == 5:
                    out.append((acc >> 24) & 0xFF)
                    out.append((acc >> 16) & 0xFF)
                    out.append((acc >> 8) & 0xFF)
                    out.append(acc & 0xFF)
                    cnt = 0
                    acc = 0
    if cnt >= 2:
        for _ in range(cnt, 5):
            acc = acc * 85 + 84
        out.append((acc >> 24) & 0xFF)
        if cnt >= 3:
            out.append((acc >> 16) & 0xFF)
        if cnt >= 4:
            out.append((acc >> 8) & 0xFF)
    return bytes(out)


def pack_bootstrap_tables(spec: WraithCipherSpec) -> tuple[int, ...]:
    raw = [ord(ch) for ch in spec.alphabet] + list(spec.inv_sbox) + [0x5A, 0xC3, 0x96]
    st = spec.boot_table_iv & 0xFF
    b_mult = spec.boot_table_mult & 0xFF
    b_add = spec.boot_table_add & 0xFF
    enc = bytearray(len(raw))
    for i0, pt in enumerate(raw):
        b = pt & 0xFF
        sw = (((b << 4) | (b >> 4)) & 0xFF)
        ct = (((sw + st) & 0xFF) ^ ((i0 * 29 + 11) & 0xFF)) & 0xFF
        enc[i0] = ct
        st = (st * b_mult + b_add + ct) & 0xFF
    words: list[int] = []
    for pos in range(0, len(enc), 4):
        w = enc[pos] | (enc[pos + 1] << 8) | (enc[pos + 2] << 16) | (enc[pos + 3] << 24)
        words.append(w & 0xFFFFFFFF)
    return tuple(words)


def shard_encoded_payload(
    encoded: str,
    spec: WraithCipherSpec,
    seed: bytes,
    domain: str,
) -> tuple[list[str], list[int], int, int, int]:
    drbg = WraithDRBG(seed, domain)
    r_iv = drbg.rand_range(17, 65000)
    r_mult = (drbg.rand_range(101, 30000) * 2 + 1) & 0xFFFF
    r_add = drbg.rand_range(29, 60000)
    if not encoded:
        return [], [], r_iv, r_mult, r_add

    n = len(encoded)
    if n <= 68:
        head_piece = encoded
        tail_pieces: list[str] = []
    else:
        max_head = min(84, n - 4) if n > 72 else n
        head_len = drbg.rand_range(66, max_head + 1) if max_head >= 66 else n
        head_piece = encoded[:head_len]
        tail_pieces = []
        pos = head_len
        while pos < n:
            rem = n - pos
            if rem <= 58:
                tail_pieces.append(encoded[pos:])
                break
            take = drbg.rand_range(28, 59)
            if rem - take < 12:
                take = rem // 2
            tail_pieces.append(encoded[pos : pos + take])
            pos += take

    real_pieces = [head_piece] + tail_pieces
    decoy_count = drbg.rand_range(4, 7) if tail_pieces else 0
    alpha = spec.alphabet
    alpha_len = len(alpha)
    tail_items: list[tuple[str, int]] = [(piece, idx + 1) for idx, piece in enumerate(tail_pieces)]

    for _ in range(decoy_count):
        d_len = drbg.rand_range(24, 56)
        while True:
            chars = [alpha[drbg.rand_range(0, alpha_len)] for _ in range(d_len)]
            cand = "".join(chars)
            if "]==]" not in cand and "]=======]" not in cand:
                tail_items.append((cand, -1))
                break

    shuffled_tail = drbg.shuffle(tail_items)
    carriers: list[str] = [head_piece]
    real_to_carrier: dict[int, int] = {0: 1}
    for offset0, (chunk_str, real_ord) in enumerate(shuffled_tail):
        c_idx1 = offset0 + 2
        carriers.append(chunk_str)
        if real_ord >= 0:
            real_to_carrier[real_ord] = c_idx1

    rst = r_iv & 0xFFFF
    recipe: list[int] = []
    for step0 in range(len(real_pieces)):
        step1 = step0 + 1
        rst = (rst * r_mult + r_add + step1 * 41) & 0xFFFF
        c_idx1 = real_to_carrier[step0]
        recipe.append((c_idx1 ^ rst) & 0xFFFF)

    return carriers, recipe, r_iv, r_mult, r_add


