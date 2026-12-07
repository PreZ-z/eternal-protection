from dataclasses import dataclass
import hashlib
import hmac
import os
import struct
import uuid


class WraithDRBG:
    def __init__(self, seed_bytes: bytes, domain: str) -> None:
        self._key = hmac.new(seed_bytes, domain.encode("utf-8"), hashlib.sha256).digest()
        self._counter = 0
        self._buffer = b""

    def randbytes(self, n: int) -> bytes:
        while len(self._buffer) < n:
            block = hmac.new(
                self._key,
                struct.pack("<Q", self._counter),
                hashlib.sha256,
            ).digest()
            self._counter += 1
            self._buffer += block
        out = self._buffer[:n]
        self._buffer = self._buffer[n:]
        return out

    def rand_u32(self) -> int:
        return struct.unpack("<I", self.randbytes(4))[0]

    def rand_u8(self) -> int:
        return self.randbytes(1)[0]

    def rand_range(self, low: int, high_exclusive: int) -> int:
        span = high_exclusive - low
        if span <= 1:
            return low
        return low + (self.rand_u32() % span)

    def shuffle(self, items: list) -> list:
        out = list(items)
        for i in range(len(out) - 1, 0, -1):
            j = self.rand_range(0, i + 1)
            out[i], out[j] = out[j], out[i]
        return out

    def sample_unique_u8(self, count: int, start: int = 1, end: int = 250) -> list[int]:
        pool = list(range(start, end + 1))
        shuffled = self.shuffle(pool)
        return shuffled[:count]


@dataclass(frozen=True)
class VMADiversificationProfile:
    opcode_map: dict[str, int]
    inverse_opcode_map: dict[int, str]
    layout_permutation_id: int
    key_seed_salt: int
    const_xor_key: int
    opcode_aliases: dict[str, tuple[int, ...]] = ()
    decoy_opcodes: tuple[int, ...] = ()
    enable_superinstructions: bool = True
    handler_shuffle: tuple[str, ...] = ()
    inst_pmix_lo: int = 0x9E3779B9
    inst_pmix_hi: int = 0xC2B2AE35
    inst_imix_lo: int = 0x85EBCA6B
    inst_imix_hi: int = 0x27D4EB2F
    const_stride: int = 13
    str_iv_lo: int = 7
    str_iv_hi: int = 13
    word_slice_id: int = 0
    section_order_id: int = 0
    const_tags: tuple[int, ...] = (0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7)
    pool_secret_lo: int = 0x13579BDF
    pool_secret_hi: int = 0x2468ACE1
    proto_secret_root: int = 0x9E3779B9
    decoder_guard_seed: int = 0x517CC1B7
    cfg_ratchet_rot: int = 7
    cfg_ratchet_add: int = 0x9E3779B9
    pad_rot_hi: int = 13
    header_perm: tuple[int, int, int, int] = (0, 1, 2, 3)


@dataclass(frozen=True)
class VMBDiversificationProfile:
    opcode_map: dict[str, int]
    inverse_opcode_map: dict[int, str]
    stream_iv: int
    const_add_key: int
    opcode_aliases: dict[str, tuple[int, ...]] = ()
    decoy_opcodes: tuple[int, ...] = ()
    enable_superinstructions: bool = True
    dispatch_radix: int = 4
    handler_shuffle: tuple[str, ...] = ()
    stream_step: int = 19
    stream_add: int = 0x5A
    const_stride: int = 17
    str_iv_lo: int = 11
    str_iv_hi: int = 17
    varint_radix_bits: int = 7
    section_order_id: int = 0
    const_tags: tuple[int, ...] = (0x10, 0x20, 0x21, 0x30, 0x40, 0x41, 0x50, 0x51)
    pool_secret_lo: int = 0x31415927
    pool_secret_hi: int = 0x27182819
    proto_secret_root: int = 0x85EBCA6B
    decoder_guard_seed: int = 0x6C62272E
    autokey_rot: int = 5
    autokey_add: int = 0x85EBCA6B
    dispatch_xor_mask: int = 0x5A
    header_perm: tuple[int, int, int, int] = (0, 1, 2, 3)


@dataclass(frozen=True)
class BuildDiversificationConfig:
    deterministic: bool
    master_seed: bytes
    build_id: str
    vm_a_profile: VMADiversificationProfile
    vm_b_profile: VMBDiversificationProfile
    auth_key: bytes
    build_metadata_bytes: bytes = b""
    epoch_token: int = 0
    feature_mask: int = 0xFF

    @classmethod
    def create(
        cls,
        deterministic: bool = True,
        seed: int | str | bytes | None = None,
        vma_mnemonics: tuple[str, ...] = (),
        vmb_mnemonics: tuple[str, ...] = (),
    ) -> "BuildDiversificationConfig":
        if deterministic:
            if seed is None:
                raw_seed = bytes.fromhex("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")
            elif isinstance(seed, int):
                raw_seed = struct.pack("<q", seed)
            elif isinstance(seed, str):
                raw_seed = seed.encode("utf-8")
            else:
                raw_seed = bytes(seed)
            master_seed = hashlib.sha256(raw_seed).digest()
            build_uuid = str(uuid.uuid5(uuid.NAMESPACE_OID, master_seed.hex()))
        else:
            if seed is not None:
                if isinstance(seed, int):
                    raw_seed = struct.pack("<q", seed)
                elif isinstance(seed, str):
                    raw_seed = seed.encode("utf-8")
                else:
                    raw_seed = bytes(seed)
                master_seed = hashlib.sha256(raw_seed + os.urandom(16)).digest()
            else:
                master_seed = hashlib.sha256(os.urandom(32)).digest()
            build_uuid = str(uuid.uuid4())

        drbg_a = WraithDRBG(master_seed, "VM_A_PROFILE_V1")
        a_pool = drbg_a.sample_unique_u8(len(vma_mnemonics) * 2 + 12, start=10, end=245)
        a_codes = a_pool[: len(vma_mnemonics)]
        a_map = {m: c for m, c in zip(vma_mnemonics, a_codes)}
        a_aliases: dict[str, tuple[int, ...]] = {}
        a_inv: dict[int, str] = {}
        extra_idx = len(vma_mnemonics)
        for m, primary_c in a_map.items():
            a_inv[primary_c] = m
            if drbg_a.rand_range(0, 100) < 60 and extra_idx < len(a_pool) - 8:
                sec_c = a_pool[extra_idx]
                extra_idx += 1
                a_aliases[m] = (primary_c, sec_c)
                a_inv[sec_c] = m
            else:
                a_aliases[m] = (primary_c,)
        a_decoys = tuple(a_pool[extra_idx : extra_idx + 6])
        layout_id = drbg_a.rand_range(0, 6)
        salt_a = drbg_a.rand_u32() | 0x01010101
        const_key_a = drbg_a.rand_range(17, 251)

        drbg_a_mix = WraithDRBG(master_seed, "VM_A_MIXING_V1")
        a_pmix_lo = (drbg_a_mix.rand_range(0x1001, 0x7FFF) * 2 + 1) & 0xFFFF
        a_pmix_hi = (drbg_a_mix.rand_range(0x1001, 0x7FFF) * 2 + 1) & 0xFFFF
        a_imix_lo = (drbg_a_mix.rand_range(0x1001, 0x7FFF) * 2 + 1) & 0xFFFF
        a_imix_hi = (drbg_a_mix.rand_range(0x1001, 0x7FFF) * 2 + 1) & 0xFFFF
        a_const_stride = drbg_a_mix.rand_range(11, 251) | 1
        drbg_a_iv = WraithDRBG(master_seed, "VM_A_STR_IV_V1")
        a_str_iv_lo = drbg_a_iv.rand_range(3, 251) | 1
        a_str_iv_hi = drbg_a_iv.rand_range(3, 251) | 1
        drbg_a_shuf = WraithDRBG(master_seed, "VM_A_HANDLER_SHUFFLE_V1")
        a_handler_shuffle = tuple(drbg_a_shuf.shuffle(list(vma_mnemonics)))

        drbg_a_fmt = WraithDRBG(master_seed, "VM_A_FORMAT_V2")
        a_word_slice = drbg_a_fmt.rand_range(0, 4)
        a_sec_order = drbg_a_fmt.rand_range(0, 6)
        a_tags = tuple(drbg_a_fmt.sample_unique_u8(6, start=12, end=244))
        a_pool_lo = drbg_a_fmt.rand_u32() | 0x01010101
        a_pool_hi = drbg_a_fmt.rand_u32() | 0x02020201
        a_proto_root = drbg_a_fmt.rand_u32() | 0x05050501
        a_dec_guard = drbg_a_fmt.rand_u32() | 0x11111111
        a_cfg_rot = drbg_a_fmt.rand_range(3, 29)
        a_cfg_add = drbg_a_fmt.rand_u32() | 1
        a_pad_rot = drbg_a_fmt.rand_range(5, 27)

        drbg_b = WraithDRBG(master_seed, "VM_B_PROFILE_V1")
        b_pool = drbg_b.sample_unique_u8(len(vmb_mnemonics) * 2 + 12, start=5, end=248)
        b_codes = b_pool[: len(vmb_mnemonics)]
        b_map = {m: c for m, c in zip(vmb_mnemonics, b_codes)}
        b_aliases: dict[str, tuple[int, ...]] = {}
        b_inv: dict[int, str] = {}
        b_extra = len(vmb_mnemonics)
        for m, primary_c in b_map.items():
            b_inv[primary_c] = m
            if drbg_b.rand_range(0, 100) < 60 and b_extra < len(b_pool) - 8:
                sec_c = b_pool[b_extra]
                b_extra += 1
                b_aliases[m] = (primary_c, sec_c)
                b_inv[sec_c] = m
            else:
                b_aliases[m] = (primary_c,)
        b_decoys = tuple(b_pool[b_extra : b_extra + 6])
        iv_b = drbg_b.rand_u32() | 0x10203040
        const_key_b = drbg_b.rand_range(29, 249)
        radix_b = [3, 4, 5, 6][drbg_b.rand_range(0, 4)]

        drbg_b_mix = WraithDRBG(master_seed, "VM_B_MIXING_V1")
        b_stream_step = drbg_b_mix.rand_range(11, 251) | 1
        b_stream_add = drbg_b_mix.rand_range(1, 253)
        b_const_stride = drbg_b_mix.rand_range(11, 251) | 1
        drbg_b_iv = WraithDRBG(master_seed, "VM_B_STR_IV_V1")
        b_str_iv_lo = drbg_b_iv.rand_range(3, 251) | 1
        b_str_iv_hi = drbg_b_iv.rand_range(3, 251) | 1
        drbg_b_shuf = WraithDRBG(master_seed, "VM_B_HANDLER_SHUFFLE_V1")
        b_handler_shuffle = tuple(drbg_b_shuf.shuffle(list(vmb_mnemonics)))

        drbg_b_fmt = WraithDRBG(master_seed, "VM_B_FORMAT_V2")
        b_radix_bits = [6, 7][drbg_b_fmt.rand_range(0, 2)]
        b_sec_order = drbg_b_fmt.rand_range(0, 6)
        b_tags = tuple(drbg_b_fmt.sample_unique_u8(6, start=14, end=246))
        b_pool_lo = drbg_b_fmt.rand_u32() | 0x03030301
        b_pool_hi = drbg_b_fmt.rand_u32() | 0x07070701
        b_proto_root = drbg_b_fmt.rand_u32() | 0x09090901
        b_dec_guard = drbg_b_fmt.rand_u32() | 0x22222221
        b_autokey_rot = drbg_b_fmt.rand_range(3, 29)
        b_autokey_add = drbg_b_fmt.rand_u32() | 1
        b_disp_xor = drbg_b_fmt.rand_range(17, 239)

        drbg_auth = WraithDRBG(master_seed, "INTEGRITY_AUTH_KEY_V1")
        auth_key = drbg_auth.randbytes(32)

        meta_drbg = WraithDRBG(master_seed, "BUILD_METADATA_V2")
        meta_ts = meta_drbg.rand_u32() | 0x01000001
        feat_mask = 0x000103FF | ((a_word_slice & 0x3) << 12) | ((b_radix_bits & 0xF) << 16)
        meta_fp = meta_drbg.randbytes(4)
        metadata = (
            b"WBMD"
            + uuid.UUID(build_uuid).bytes
            + struct.pack(">Q", meta_ts)
            + struct.pack(">I", feat_mask)
            + meta_fp
        )

        return cls(
            deterministic=deterministic,
            master_seed=master_seed,
            build_id=build_uuid,
            vm_a_profile=VMADiversificationProfile(
                opcode_map=a_map,
                inverse_opcode_map=a_inv,
                layout_permutation_id=layout_id,
                key_seed_salt=salt_a,
                const_xor_key=const_key_a,
                opcode_aliases=a_aliases,
                decoy_opcodes=a_decoys,
                enable_superinstructions=True,
                handler_shuffle=a_handler_shuffle,
                inst_pmix_lo=a_pmix_lo,
                inst_pmix_hi=a_pmix_hi,
                inst_imix_lo=a_imix_lo,
                inst_imix_hi=a_imix_hi,
                const_stride=a_const_stride,
                str_iv_lo=a_str_iv_lo,
                str_iv_hi=a_str_iv_hi,
                word_slice_id=a_word_slice,
                section_order_id=a_sec_order,
                const_tags=a_tags,
                pool_secret_lo=a_pool_lo,
                pool_secret_hi=a_pool_hi,
                proto_secret_root=a_proto_root,
                decoder_guard_seed=a_dec_guard,
                cfg_ratchet_rot=a_cfg_rot,
                cfg_ratchet_add=a_cfg_add,
                pad_rot_hi=a_pad_rot,
            ),
            vm_b_profile=VMBDiversificationProfile(
                opcode_map=b_map,
                inverse_opcode_map=b_inv,
                stream_iv=iv_b,
                const_add_key=const_key_b,
                opcode_aliases=b_aliases,
                decoy_opcodes=b_decoys,
                enable_superinstructions=True,
                dispatch_radix=radix_b,
                handler_shuffle=b_handler_shuffle,
                stream_step=b_stream_step,
                stream_add=b_stream_add,
                const_stride=b_const_stride,
                str_iv_lo=b_str_iv_lo,
                str_iv_hi=b_str_iv_hi,
                varint_radix_bits=b_radix_bits,
                section_order_id=b_sec_order,
                const_tags=b_tags,
                pool_secret_lo=b_pool_lo,
                pool_secret_hi=b_pool_hi,
                proto_secret_root=b_proto_root,
                decoder_guard_seed=b_dec_guard,
                autokey_rot=b_autokey_rot,
                autokey_add=b_autokey_add,
                dispatch_xor_mask=b_disp_xor,
            ),
            auth_key=auth_key,
            build_metadata_bytes=metadata,
            epoch_token=meta_ts,
            feature_mask=feat_mask,
        )
