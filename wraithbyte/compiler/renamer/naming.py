from dataclasses import dataclass
from enum import Enum

from wraithbyte.diversification import WraithDRBG


LUAU_RESERVED_WORDS: frozenset[str] = frozenset(
    {
        "and",
        "break",
        "do",
        "else",
        "elseif",
        "end",
        "false",
        "for",
        "function",
        "if",
        "in",
        "local",
        "nil",
        "not",
        "or",
        "repeat",
        "return",
        "then",
        "true",
        "until",
        "while",
        "continue",
        "type",
        "export",
        "typeof",
        "self",
        "_G",
        "_ENV",
        "_VERSION",
    }
)


class RenamingStyle(str, Enum):
    MANGLED_COMPACT = "mangled_compact"
    HOMOGLYPH_CONFUSION = "homoglyph_confusion"
    HEX_HASH = "hex_hash"
    UNDERSCORE_BINARY = "underscore_binary"
    SEMANTIC_DECOY = "semantic_decoy"


_FIRST_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_"
_REST_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
_HOMOGLYPH_FIRST = "Il_"
_HOMOGLYPH_REST = "Il1_"
_BINARY_FIRST = "O_"
_BINARY_REST = "O0_"
_DECOY_STEMS: tuple[str, ...] = (
    "_vm_ctx",
    "_reg_ptr",
    "_stk_sp",
    "_op_disp",
    "_env_ref",
    "_upv_cell",
    "_proto_id",
    "_crc_acc",
    "_blk_idx",
    "_frame_st",
    "_iter_fn",
    "_const_k",
    "_tuple_n",
    "_hash_v",
    "_slot_id",
    "_mask_lo",
)


@dataclass
class IdentifierNameGenerator:
    style: RenamingStyle
    drbg: WraithDRBG
    forbidden_names: set[str]

    def __post_init__(self) -> None:
        self._allocated: set[str] = set()
        self._compact_counter: int = 0
        self._color_to_name: dict[int, str] = {}

    def name_for_color(self, color_id: int, extra_forbidden: set[str] | None = None) -> str:
        if color_id in self._color_to_name:
            cached = self._color_to_name[color_id]
            if not extra_forbidden or cached not in extra_forbidden:
                return cached
        name = self.next_unique_name(extra_forbidden=extra_forbidden)
        if color_id not in self._color_to_name:
            self._color_to_name[color_id] = name
        return name

    def next_unique_name(self, extra_forbidden: set[str] | None = None) -> str:
        while True:
            candidate = self._synthesize_candidate()
            if candidate in LUAU_RESERVED_WORDS:
                continue
            if candidate in self.forbidden_names:
                continue
            if extra_forbidden and candidate in extra_forbidden:
                continue
            if candidate in self._allocated:
                continue
            self._allocated.add(candidate)
            return candidate

    def _synthesize_candidate(self) -> str:
        if self.style == RenamingStyle.MANGLED_COMPACT:
            idx = self._compact_counter
            self._compact_counter += 1
            return self._encode_base53(idx)

        if self.style == RenamingStyle.HOMOGLYPH_CONFUSION:
            first = _HOMOGLYPH_FIRST[self.drbg.rand_range(0, len(_HOMOGLYPH_FIRST))]
            length = self.drbg.rand_range(9, 14)
            rest = "".join(
                _HOMOGLYPH_REST[self.drbg.rand_range(0, len(_HOMOGLYPH_REST))]
                for _ in range(length)
            )
            return first + rest

        if self.style == RenamingStyle.HEX_HASH:
            val = self.drbg.rand_u32() & 0xFFFFFF
            return f"_0x{val:06x}"

        if self.style == RenamingStyle.UNDERSCORE_BINARY:
            first = _BINARY_FIRST[self.drbg.rand_range(0, len(_BINARY_FIRST))]
            length = self.drbg.rand_range(8, 13)
            rest = "".join(
                _BINARY_REST[self.drbg.rand_range(0, len(_BINARY_REST))]
                for _ in range(length)
            )
            return first + rest

        if self.style == RenamingStyle.SEMANTIC_DECOY:
            stem = _DECOY_STEMS[self.drbg.rand_range(0, len(_DECOY_STEMS))]
            suffix = self.drbg.rand_u32() & 0xFFF
            return f"{stem}_{suffix:03x}"

        raise ValueError(f"Unsupported RenamingStyle: {self.style}")

    @staticmethod
    def _encode_base53(num: int) -> str:
        first_len = len(_FIRST_CHARS)
        rest_len = len(_REST_CHARS)
        first_ch = _FIRST_CHARS[num % first_len]
        rem = num // first_len
        if rem == 0:
            return first_ch
        chars = [first_ch]
        while rem > 0:
            rem -= 1
            chars.append(_REST_CHARS[rem % rest_len])
            rem //= rest_len
        return "".join(chars)
