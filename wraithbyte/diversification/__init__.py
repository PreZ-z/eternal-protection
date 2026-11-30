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


@dataclass(frozen=True)
class BuildDiversificationConfig:
    deterministic: bool
    master_seed: bytes
    build_id: str
    vm_a_profile: VMADiversificationProfile
    vm_b_profile: VMBDiversificationProfile
    auth_key: bytes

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

        drbg_auth = WraithDRBG(master_seed, "INTEGRITY_AUTH_KEY_V1")
        auth_key = drbg_auth.randbytes(32)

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
            ),
            auth_key=auth_key,
        )
