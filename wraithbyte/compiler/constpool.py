from dataclasses import dataclass
import math
import struct
from typing import Any

from wraithbyte.diversification import WraithDRBG


def encode_zigzag32(n: int) -> int:
    if n >= 0:
        return (n << 1) & 0xFFFFFFFF
    return (((-n - 1) << 1) | 1) & 0xFFFFFFFF


def decode_zigzag32(zz: int) -> int:
    u = zz & 0xFFFFFFFF
    mag = u >> 1
    sgn = u & 1
    return (1 - 2 * sgn) * mag - sgn


def is_exact_signed_i30(val: Any) -> tuple[bool, int]:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False, 0
    fval = float(val)
    if not math.isfinite(fval):
        return False, 0
    if fval == 0.0 and math.copysign(1.0, fval) < 0.0:
        return False, 0
    ival = int(fval)
    if float(ival) != fval:
        return False, 0
    if ival < -1073741824 or ival > 1073741823:
        return False, 0
    return True, ival


def encode_affine_split_payload(n: int, drbg: WraithDRBG, big_endian: bool = False) -> bytes:
    scale = (drbg.rand_range(1, 15) * 2 + 3) & 0xFFFF
    q = drbg.rand_range(0, 40001) - 20000
    rem = n - q * scale
    if rem < -1073741824 or rem > 1073741823:
        q = n // scale
        rem = n - q * scale
    q_zz = encode_zigzag32(q)
    rem_zz = encode_zigzag32(rem)
    fmt = ">IIH" if big_endian else "<IIH"
    return struct.pack(fmt, q_zz, rem_zz, scale)


def decode_affine_split_payload(raw: bytes, big_endian: bool = False) -> int:
    fmt = ">IIH" if big_endian else "<IIH"
    q_zz, rem_zz, scale = struct.unpack(fmt, raw[:10])
    q = decode_zigzag32(q_zz)
    rem = decode_zigzag32(rem_zz)
    return q * scale + rem


@dataclass(frozen=True)
class ConstPoolPermutationPlan:
    proto_id: int
    constants: tuple[Any, ...]
    logical_to_physical: dict[int, int]
    decoy_indices: frozenset[int]


class WraithConstantPoolPlanner:
    _DECOY_STRS: tuple[str, ...] = (
        "__index",
        "__newindex",
        "__metatable",
        "userdata",
        "buffer",
        "vector",
        "coroutine",
        "tostring",
    )

    def __init__(self, master_seed: bytes | None = None, inject_decoys: bool = True) -> None:
        self._seed = master_seed
        self._inject_decoys = inject_decoys

    def plan_prototype_pool(
        self,
        proto_id: int,
        logical_constants: list[Any],
        domain_prefix: str,
    ) -> ConstPoolPermutationPlan:
        dedup_logical: list[tuple[int, Any]] = []
        canonical_map: dict[tuple[str, Any], int] = {}
        logical_remap: dict[int, int] = {}

        for orig_idx, val in enumerate(logical_constants):
            key = self._canonical_const_key(val)
            existing = canonical_map.get(key)
            if existing is not None:
                logical_remap[orig_idx] = existing
            else:
                canon_id = len(dedup_logical)
                canonical_map[key] = canon_id
                dedup_logical.append((canon_id, val))
                logical_remap[orig_idx] = canon_id

        if self._seed is None:
            phys_consts = tuple(val for _, val in dedup_logical)
            return ConstPoolPermutationPlan(
                proto_id=proto_id,
                constants=phys_consts,
                logical_to_physical=logical_remap,
                decoy_indices=frozenset(),
            )

        drbg = WraithDRBG(self._seed, f"{domain_prefix}_CPOOL_{proto_id}")
        tagged_entries: list[tuple[bool, int, Any]] = [
            (False, cid, val) for cid, val in dedup_logical
        ]

        if self._inject_decoys and len(tagged_entries) > 0:
            decoy_count = drbg.rand_range(1, 4)
            for d_i in range(decoy_count):
                kind = drbg.rand_range(0, 3)
                if kind == 0:
                    d_val: Any = drbg.rand_range(1, 65535) * (1 if drbg.rand_range(0, 2) == 0 else -1)
                elif kind == 1:
                    d_val = bool(drbg.rand_range(0, 2))
                else:
                    d_val = self._DECOY_STRS[drbg.rand_range(0, len(self._DECOY_STRS))]
                tagged_entries.append((True, -(d_i + 1), d_val))

        shuffled = drbg.shuffle(tagged_entries)
        canon_to_phys: dict[int, int] = {}
        decoys: set[int] = set()
        out_consts: list[Any] = []
        for phys_idx, (is_decoy, cid, val) in enumerate(shuffled):
            out_consts.append(val)
            if is_decoy:
                decoys.add(phys_idx)
            else:
                canon_to_phys[cid] = phys_idx

        final_map = {
            orig_idx: canon_to_phys[canon_id]
            for orig_idx, canon_id in logical_remap.items()
        }
        return ConstPoolPermutationPlan(
            proto_id=proto_id,
            constants=tuple(out_consts),
            logical_to_physical=final_map,
            decoy_indices=frozenset(decoys),
        )

    @staticmethod
    def _canonical_const_key(val: Any) -> tuple[str, Any]:
        if val is None:
            return ("nil", None)
        if isinstance(val, bool):
            return ("bool", val)
        if isinstance(val, (int, float)):
            fval = float(val)
            if math.isnan(fval):
                return ("nan", 0)
            if fval == 0.0:
                return ("zero", -1 if math.copysign(1.0, fval) < 0.0 else 1)
            return ("num", struct.pack("<d", fval))
        if isinstance(val, str):
            return ("str", val)
        return ("raw", repr(val))
