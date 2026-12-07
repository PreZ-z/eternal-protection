from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from wraithbyte.security.antitamper_gen.models import (
    ConstantExpressionMode,
    IdentifierGrammar,
    LiteralEncodingStrategy,
)
from wraithbyte.security.crypto import mul32, rotl32, rotr32

if TYPE_CHECKING:
    from wraithbyte.diversification import WraithDRBG


LUAU_RESERVED_KEYWORDS: frozenset[str] = frozenset({
    "and", "break", "continue", "do", "else", "elseif", "end", "false",
    "for", "function", "if", "in", "local", "nil", "not", "or", "repeat",
    "return", "then", "true", "type", "typeof", "until", "while", "export",
})

RESERVED_RUNTIME_GLOBALS: frozenset[str] = frozenset({
    "Bridge", "H_ENV", "NATIVE_PROTOS", "VMA_PROTOS", "VMB_PROTOS",
    "VMA_SLICES", "VMB_SLICES", "VMA_HTBL", "VMB_HTBL", "VMA_HTAG", "VMB_HTAG",
    "WB1A_B85", "WB1B_B85", "debug", "string", "table", "math", "coroutine",
    "bit32", "buffer", "vector", "utf8", "os", "task", "game", "workspace",
    "Instance", "UDim2", "Vector2", "Vector3", "Color3", "Enum", "Faces",
    "pcall", "xpcall", "error", "assert", "type", "typeof", "tostring",
    "tonumber", "rawget", "rawset", "rawequal", "rawlen", "getmetatable",
    "setmetatable", "getfenv", "setfenv", "next", "pairs", "ipairs", "select",
    "unpack", "print", "warn", "loadstring", "request", "newproxy", "_G",
    "_ENV", "shared", "getrenv", "getgenv", "iscclosure", "islclosure",
    "isfunctionhooked", "newcclosure", "clonefunction", "identifyexecutor",
    "hookfunction", "hookmetamethod", "getnamecallmethod",
})


_SYLLABLES_ONSET = (
    "br", "cr", "dr", "fr", "gr", "kr", "pr", "tr", "vr", "zr",
    "bl", "cl", "fl", "gl", "kl", "pl", "sl", "vl", "st", "sk",
    "sp", "sn", "sm", "sw", "th", "sh", "ch", "ph", "qu", "nx",
)
_SYLLABLES_NUCLEUS = ("a", "e", "i", "o", "u", "y")
_SYLLABLES_CODA = ("n", "r", "s", "t", "x", "k", "l", "m", "p", "v", "d", "z")
_ROLE_PREFIXES = ("nd", "vx", "sg", "ch", " mx", "tk", "pr", "gt", "fl", "rk")


class PolymorphicIdentifierSynthesizer:
    def __init__(self, drbg: "WraithDRBG", grammar: IdentifierGrammar) -> None:
        self._drbg = drbg
        self._grammar = grammar
        self._used: set[str] = set()
        self._build_tag = self._make_alpha_tag(drbg.rand_range(2, 3))
        self._counter = drbg.rand_range(11, 89)

    def _make_alpha_tag(self, length: int) -> str:
        alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ"
        return "".join(alphabet[self._drbg.rand_range(0, len(alphabet) - 1)] for _ in range(length))

    def fresh(self, role: str = "v") -> str:
        self._counter += self._drbg.rand_range(1, 7)
        for _ in range(64):
            cand = self._generate_candidate(role)
            if (
                cand not in self._used
                and cand not in LUAU_RESERVED_KEYWORDS
                and cand not in RESERVED_RUNTIME_GLOBALS
                and not cand.startswith("_wb_")
            ):
                self._used.add(cand)
                return cand
        fallback = f"z{self._build_tag}_{self._counter}_{len(self._used)}"
        self._used.add(fallback)
        return fallback

    def _generate_candidate(self, role: str) -> str:
        d = self._drbg
        if self._grammar == IdentifierGrammar.LEXICAL_SYLLABLE:
            s1 = (
                _SYLLABLES_ONSET[d.rand_range(0, len(_SYLLABLES_ONSET) - 1)].strip()
                + _SYLLABLES_NUCLEUS[d.rand_range(0, len(_SYLLABLES_NUCLEUS) - 1)]
                + _SYLLABLES_CODA[d.rand_range(0, len(_SYLLABLES_CODA) - 1)]
            )
            s2 = (
                _SYLLABLES_ONSET[d.rand_range(0, len(_SYLLABLES_ONSET) - 1)].strip()
                + _SYLLABLES_NUCLEUS[d.rand_range(0, len(_SYLLABLES_NUCLEUS) - 1)]
            )
            num = d.rand_range(10, 99)
            return f"{s1}_{s2}{num}"
        if self._grammar == IdentifierGrammar.COMPACT_REGISTER:
            lead = "rkvstmnxqp"[d.rand_range(0, 9)]
            mid = self._make_alpha_tag(2)
            num = d.rand_range(100, 999)
            return f"{lead}{mid}{num}"
        if self._grammar == IdentifierGrammar.MIXED_HEX_STEM:
            hx = "".join("0123456789abcdef"[d.rand_range(0, 15)] for _ in range(4))
            stem = "ghjklmnpqrstvwxyz"[d.rand_range(0, 16)]
            return f"{stem}{self._build_tag}_{hx}"
        if self._grammar == IdentifierGrammar.GRAPH_ROLE_TOKEN:
            rp = ("nd", "vx", "sg", "ch", "mx", "tk", "pr", "gt", "fl", "rk")[d.rand_range(0, 9)]
            rc = role[0].lower() if role and role[0].isalpha() else "x"
            salt = d.rand_range(17, 4095)
            return f"{rp}{rc}_{self._build_tag}{salt:x}"
        p1 = self._make_alpha_tag(3).lower()
        p2 = self._make_alpha_tag(3).capitalize()
        num = d.rand_range(1, 97)
        return f"{p1}{p2}{num}"


class PolymorphicConstantSynthesizer:
    def __init__(self, drbg: "WraithDRBG", mode: ConstantExpressionMode) -> None:
        self._drbg = drbg
        self._mode = mode

    def emit_u32(self, value: int, allow_compound: bool = True) -> str:
        u = value & 0xFFFFFFFF
        if not allow_compound or self._drbg.rand_range(0, 2) == 0:
            return str(u)
        mode = self._mode
        if mode == ConstantExpressionMode.MIXED_ARITH_BIT:
            pick = self._drbg.rand_range(0, 3)
            mode = (
                ConstantExpressionMode.XOR_SPLIT,
                ConstantExpressionMode.AFFINE_FACTOR,
                ConstantExpressionMode.ROTATE_MASK,
            )[pick]
        if mode == ConstantExpressionMode.XOR_SPLIT:
            mask = self._drbg.rand_range(0x1001, 0x7FFF_FFFF) & 0xFFFFFFFF
            other = (u ^ mask) & 0xFFFFFFFF
            return f"_wb_bxor({other}, {mask})"
        if mode == ConstantExpressionMode.AFFINE_FACTOR and u <= 0x3FFF_FFFF:
            div = self._drbg.rand_range(7, 251)
            q = u // div
            rem = u % div
            return f"({q} * {div} + {rem})"
        if mode == ConstantExpressionMode.ROTATE_MASK:
            rot = self._drbg.rand_range(3, 29)
            pre = rotr32(u, rot)
            assert rotl32(pre, rot) == u
            return f"_wb_rotl32({pre}, {rot})"
        mask = self._drbg.rand_range(0x111, 0xFFFFF)
        return f"_wb_bxor({u ^ mask}, {mask})"

    def emit_small_int(self, value: int) -> str:
        if value < 0 or value > 0x1FFF_FFFF or self._drbg.rand_range(0, 2) == 0:
            return str(value)
        if self._mode in (ConstantExpressionMode.XOR_SPLIT, ConstantExpressionMode.ROTATE_MASK):
            m = self._drbg.rand_range(3, 255)
            return f"_wb_bxor({value ^ m}, {m})"
        d = self._drbg.rand_range(3, 37)
        return f"({value // d} * {d} + {value % d})"


_HASH_COLLISION_CORPUS: tuple[str, ...] = tuple(RESERVED_RUNTIME_GLOBALS) + (
    "abs", "acos", "arshift", "asin", "atan", "atan2", "band", "bnot", "bor", "btest",
    "byte", "ceil", "char", "clamp", "clear", "clone", "concat", "copy", "cos", "cosh",
    "countlz", "countrz", "create", "deg", "dot", "exp", "extract", "fill", "find",
    "floor", "fmod", "foreach", "foreachi", "format", "freeze", "frexp", "fromstring",
    "gmatch", "gsub", "info", "insert", "isfrozen", "isyieldable", "ldexp", "len",
    "log", "log10", "lower", "lrotate", "lshift", "magnitude", "match", "max", "maxn",
    "min", "modf", "move", "noise", "pack", "packsize", "pi", "pow", "rad", "random",
    "randomseed", "readf32", "readf64", "readi16", "readi32", "readi8", "readstring",
    "readu16", "readu32", "readu8", "remove", "rep", "replace", "resume", "reverse",
    "round", "rrotate", "rshift", "running", "sign", "sin", "sinh", "sort", "split",
    "sqrt", "status", "sub", "tan", "tanh", "tostring", "traceback", "unpack", "upper",
    "wrap", "writef32", "writef64", "writei16", "writei32", "writei8", "writestring",
    "writeu16", "writeu32", "writeu8", "yield", "new", "X", "Scale", "[C]", "dead",
    "suspended", "running", "normal", "vector", "readonly", "__index", "__newindex",
    "__call", "__tostring", "__len", "__unm", "__add", "TrackedPath", "StoredValue",
)


class PolymorphicLiteralVault:
    def __init__(
        self,
        drbg: "WraithDRBG",
        strategy: LiteralEncodingStrategy,
        ident_gen: PolymorphicIdentifierSynthesizer,
        const_gen: PolymorphicConstantSynthesizer,
    ) -> None:
        self._drbg = drbg
        self._strategy = strategy
        self._ident = ident_gen
        self._const = const_gen
        self._entries: dict[str, int] = {}
        self._ordered_strings: list[str] = []
        self._fn_decode = ident_gen.fresh("strdec")
        self._cache_tbl = ident_gen.fresh("strcat")
        self._fn_hmac = ident_gen.fresh("shmac")
        self._fn_hget = ident_gen.fresh("shget")
        self._fn_hkey = ident_gen.fresh("shkey")
        self._fn_hsub = ident_gen.fresh("shsub")
        self._fn_dopt = ident_gen.fresh("sdopt")
        self._v_sstr = ident_gen.fresh("sstr")
        self._v_rt_d = ident_gen.fresh("rtd")
        self._used_hmac = False
        self._used_hget = False
        self._used_hkey = False
        self._used_hsub = False
        self._used_dopt = False

        self._h_m1 = (drbg.rand_range(1013, 15991) * 2 + 1) & 0xFFFF
        self._h_m2 = (drbg.rand_u32() | 0x01010101) & 0xFFFFFFFF
        self._h_rot1 = drbg.rand_range(5, 13)
        self._h_rot2 = drbg.rand_range(15, 25)
        self._h_salt = (drbg.rand_u32() | 0x05050505) & 0xFFFFFFFF
        base_seed = (drbg.rand_u32() | 0x10101011) & 0xFFFFFFFF
        self._h_seed = base_seed
        for step in range(64):
            cand = (base_seed + step * 7919) & 0xFFFFFFFF
            self._h_seed = cand
            seen = set()
            ok = True
            for w in _HASH_COLLISION_CORPUS:
                hv = self._compute_hash(w)
                if hv in seen or hv == 0:
                    ok = False
                    break
                seen.add(hv)
            if ok:
                break

        self._m_anchor = drbg.rand_range(149, 251)
        self._cal_k = drbg.rand_range(13, 239) * 2 + 1
        self._cal_f32 = -(self._cal_k * 0.125)
        self._cal_u32_f = struct.unpack("<I", struct.pack("<f", self._cal_f32))[0]
        self._co_in = drbg.rand_range(17, 83)
        self._co_mul = drbg.rand_range(3, 9)
        self._co_add = drbg.rand_range(5, 29)
        self._mt_k = drbg.rand_range(7, 31)

        r1 = self._co_in * self._co_mul + self._co_add
        r2 = r1 + 13
        h_dead = self._compute_hash("dead")
        mt_val = (self._mt_k * 5 + 3) + 37
        refl_val = 1980
        w_cal = (
            self._cal_u32_f
            ^ rotl32((r1 * 257 + r2) & 0xFFFFFFFF, 7)
            ^ h_dead
            ^ ((mt_val * 4099 + refl_val) & 0xFFFFFFFF)
        ) & 0xFFFFFFFF
        self._rt_delta = (w_cal % self._m_anchor) + 11

    def _compute_hash(self, text: str) -> int:
        raw = text.encode("latin1")
        acc = self._h_seed
        for idx, b in enumerate(raw):
            term = ((b + 17) * (self._h_m1 + idx * 257)) & 0xFFFFFFFF
            acc = (rotl32(acc, self._h_rot1) ^ term) & 0xFFFFFFFF
            acc = (acc + self._h_salt + idx * 4099) & 0xFFFFFFFF
        mixed = (acc ^ rotl32(acc, self._h_rot2) ^ ((len(raw) * 65537) & 0xFFFFFFFF)) & 0xFFFFFFFF
        return mul32(mixed, self._h_m2)

    def hash_tag(self, text: str) -> int:
        return self._compute_hash(text)

    def hash_eq_expr(self, val_expr: str, expected_text: str) -> str:
        self._used_hmac = True
        ht = self.hash_tag(expected_text)
        return f"({self._fn_hmac}({val_expr}) == {self._const.emit_u32(ht)})"

    def substr_hash_expr(self, haystack_expr: str, needle_text: str) -> str:
        self._used_hmac = True
        self._used_hsub = True
        ht = self.hash_tag(needle_text)
        nlen = len(needle_text.encode("latin1"))
        return f"{self._fn_hsub}({haystack_expr}, {nlen}, {self._const.emit_u32(ht)})"

    def field_expr(self, tbl_expr: str, field_name: str) -> str:
        self._used_hmac = True
        self._used_hget = True
        ht = self.hash_tag(field_name)
        return f"{self._fn_hget}({tbl_expr}, {self._const.emit_u32(ht)})"

    def field_by_tag_expr(self, tbl_expr: str, tag_expr: str) -> str:
        self._used_hmac = True
        self._used_hget = True
        return f"{self._fn_hget}({tbl_expr}, {tag_expr})"

    def key_of_expr(self, tbl_expr: str, field_name: str) -> str:
        self._used_hmac = True
        self._used_hget = True
        self._used_hkey = True
        ht = self.hash_tag(field_name)
        return f"{self._fn_hkey}({tbl_expr}, {self._const.emit_u32(ht)})"

    def key_by_tag_expr(self, tbl_expr: str, tag_expr: str) -> str:
        self._used_hmac = True
        self._used_hget = True
        self._used_hkey = True
        return f"{self._fn_hkey}({tbl_expr}, {tag_expr})"

    def dbg_opt_expr(self, opts: str) -> str:
        self._used_dopt = True
        cmap = {"f": 1, "l": 2, "s": 3, "n": 4, "a": 5}
        code = 0
        mul = 1
        for ch in opts:
            code += cmap[ch] * mul
            mul *= 8
        masked = code ^ self._rt_delta
        return f"{self._fn_dopt}({masked})"

    def intern(self, text: str) -> int:
        if text in self._entries:
            return self._entries[text]
        idx = len(self._ordered_strings) + 1
        self._ordered_strings.append(text)
        self._entries[text] = idx
        return idx

    def expr(self, text: str) -> str:
        slot_id = self.intern(text)
        return f"{self._fn_decode}({slot_id})"

    def _emit_core_helpers(self, fn_bstr: str, need_bstr: bool) -> str:
        ident = self._ident
        vs = ident.fresh("hs")
        vacc = ident.fresh("ha")
        vn = ident.fresh("hn")
        vi = ident.fresh("hi")
        vb = ident.fresh("hb")
        vtm = ident.fresh("ht")
        vmx = ident.fresh("hm")

        need_hmac = (
            self._used_hmac
            or self._used_hget
            or self._used_hkey
            or self._used_hsub
            or need_bstr
            or bool(self._ordered_strings)
            or self._used_dopt
        )
        parts: list[str] = [f"local {self._v_sstr} = _wb_type(_wb_str_fn)"]

        if need_hmac:
            parts.append(
                f"local function {self._fn_hmac}({vs})\n"
                f"    if _wb_type({vs}) ~= {self._v_sstr} then return 0 end\n"
                f"    local {vacc} = {self._const.emit_u32(self._h_seed)}\n"
                f"    local {vn} = #{vs}\n"
                f"    for {vi} = 1, {vn} do\n"
                f"        local {vb} = _wb_byte({vs}, {vi})\n"
                f"        local {vtm} = (({vb} + 17) * ({self._h_m1} + ({vi} - 1) * 257)) % 4294967296\n"
                f"        {vacc} = _wb_bxor(_wb_rotl32({vacc}, {self._h_rot1}), {vtm})\n"
                f"        {vacc} = ({vacc} + {self._const.emit_u32(self._h_salt)} + ({vi} - 1) * 4099) % 4294967296\n"
                f"    end\n"
                f"    local {vmx} = _wb_bxor({vacc}, _wb_rotl32({vacc}, {self._h_rot2}), ({vn} * 65537) % 4294967296)\n"
                f"    return _wb_mul32({vmx}, {self._const.emit_u32(self._h_m2)})\n"
                f"end"
            )

        v_hv_cache = ident.fresh("hvc")
        v_hk_cache = ident.fresh("hkc")
        if self._used_hget or self._used_hkey:
            vtbl = ident.fresh("tb")
            vtag = ident.fresh("tg")
            vmv = ident.fresh("mv")
            vmk = ident.fresh("mk")
            vk = ident.fresh("tk")
            vv = ident.fresh("tv")
            vhk = ident.fresh("hk")
            parts.append(f"local {v_hv_cache} = {{}}")
            if self._used_hkey:
                parts.append(f"local {v_hk_cache} = {{}}")
            fill_hk = f"            {vmk}[{vhk}] = {vk}\n" if self._used_hkey else ""
            init_hk = f"        local {vmk} = {{}}\n" if self._used_hkey else ""
            save_hk = f"        {v_hk_cache}[{vtbl}] = {vmk}\n" if self._used_hkey else ""
            parts.append(
                f"local function {self._fn_hget}({vtbl}, {vtag})\n"
                f"    if _wb_type({vtbl}) ~= _wb_str_tbl then return nil end\n"
                f"    local {vmv} = {v_hv_cache}[{vtbl}]\n"
                f"    if {vmv} == nil then\n"
                f"        {vmv} = {{}}\n"
                f"{init_hk}"
                f"        for {vk}, {vv} in _wb_next, {vtbl} do\n"
                f"            if _wb_type({vk}) == {self._v_sstr} then\n"
                f"                local {vhk} = {self._fn_hmac}({vk})\n"
                f"                {vmv}[{vhk}] = {vv}\n"
                f"{fill_hk}"
                f"            end\n"
                f"        end\n"
                f"        {v_hv_cache}[{vtbl}] = {vmv}\n"
                f"{save_hk}"
                f"    end\n"
                f"    return {vmv}[{vtag}]\n"
                f"end"
            )
            if self._used_hkey:
                vt2 = ident.fresh("t2")
                vg2 = ident.fresh("g2")
                vm2 = ident.fresh("m2")
                parts.append(
                    f"local function {self._fn_hkey}({vt2}, {vg2})\n"
                    f"    if _wb_type({vt2}) ~= _wb_str_tbl then return nil end\n"
                    f"    if {v_hk_cache}[{vt2}] == nil then {self._fn_hget}({vt2}, {vg2}) end\n"
                    f"    local {vm2} = {v_hk_cache}[{vt2}]\n"
                    f"    return {vm2} and {vm2}[{vg2}] or nil\n"
                    f"end"
                )

        if self._used_hsub:
            vhs = ident.fresh("ss")
            vnl = ident.fresh("nl")
            vht = ident.fresh("ht")
            vsl = ident.fresh("sl")
            vof = ident.fresh("of")
            vac2 = ident.fresh("ac")
            vj = ident.fresh("jj")
            vb2 = ident.fresh("bb")
            vt2 = ident.fresh("tt")
            vmx2 = ident.fresh("mx")
            parts.append(
                f"local function {self._fn_hsub}({vhs}, {vnl}, {vht})\n"
                f"    if _wb_type({vhs}) ~= {self._v_sstr} then return false end\n"
                f"    local {vsl} = #{vhs}\n"
                f"    if {vsl} < {vnl} then return false end\n"
                f"    for {vof} = 1, {vsl} - {vnl} + 1 do\n"
                f"        local {vac2} = {self._const.emit_u32(self._h_seed)}\n"
                f"        for {vj} = 1, {vnl} do\n"
                f"            local {vb2} = _wb_byte({vhs}, {vof} + {vj} - 1)\n"
                f"            local {vt2} = (({vb2} + 17) * ({self._h_m1} + ({vj} - 1) * 257)) % 4294967296\n"
                f"            {vac2} = _wb_bxor(_wb_rotl32({vac2}, {self._h_rot1}), {vt2})\n"
                f"            {vac2} = ({vac2} + {self._const.emit_u32(self._h_salt)} + ({vj} - 1) * 4099) % 4294967296\n"
                f"        end\n"
                f"        local {vmx2} = _wb_bxor({vac2}, _wb_rotl32({vac2}, {self._h_rot2}), ({vnl} * 65537) % 4294967296)\n"
                f"        if _wb_mul32({vmx2}, {self._const.emit_u32(self._h_m2)}) == {vht} then return true end\n"
                f"    end\n"
                f"    return false\n"
                f"end"
            )

        need_rt_cal = need_bstr or bool(self._ordered_strings) or self._used_dopt
        if need_rt_cal:
            vwf32 = ident.fresh("wf")
            vwu8 = ident.fresh("w8")
            vrstr = ident.fresh("rs")
            vbk = ident.fresh("bk")
            vbv = ident.fresh("bv")
            vbh = ident.fresh("bh")
            vcc = ident.fresh("cc")
            vcr = ident.fresh("cr")
            vcy = ident.fresh("cy")
            vcs = ident.fresh("cs")
            vck = ident.fresh("ck")
            vcv = ident.fresh("cv")
            vch = ident.fresh("ch")
            vuf = ident.fresh("uf")
            vba = ident.fresh("ba")
            vco = ident.fresh("co")
            vcx = ident.fresh("cx")
            vo1 = ident.fresh("o1")
            vr1 = ident.fresh("r1")
            vo2 = ident.fresh("o2")
            vr2 = ident.fresh("r2")
            vhd = ident.fresh("hd")
            vtm_t = ident.fresh("tm")
            vtt_t = ident.fresh("tt")
            voc = ident.fresh("oc")
            vrc = ident.fresh("rc")
            vmv_c = ident.fresh("mc")
            vrf_c = ident.fresh("rf")
            vwc = ident.fresh("wc")

            h_wf32 = self.hash_tag("writef32")
            h_wu8 = self.hash_tag("writeu8")
            h_rstr = self.hash_tag("readstring")
            h_ccr = self.hash_tag("create")
            h_crs = self.hash_tag("resume")
            h_cyl = self.hash_tag("yield")
            h_cst = self.hash_tag("status")

            parts.append(
                f"local {self._v_rt_d} = (_wb_str_num == _wb_str_tbl and 3 or 0)\n"
                f"local {vwu8}, {vrstr} = nil, nil\n"
                f"do\n"
                f"    local {vwf32} = nil\n"
                f"    if _wb_type(buffer) == _wb_str_tbl then\n"
                f"        for {vbk}, {vbv} in _wb_next, buffer do\n"
                f"            if _wb_type({vbk}) == {self._v_sstr} then\n"
                f"                local {vbh} = {self._fn_hmac}({vbk})\n"
                f"                if {vbh} == {h_wf32} then {vwf32} = {vbv}\n"
                f"                elseif {vbh} == {h_wu8} then {vwu8} = {vbv}\n"
                f"                elseif {vbh} == {h_rstr} then {vrstr} = {vbv} end\n"
                f"            end\n"
                f"        end\n"
                f"    end\n"
                f"    local {vcc}, {vcr}, {vcy}, {vcs} = nil, nil, nil, nil\n"
                f"    if _wb_type(coroutine) == _wb_str_tbl then\n"
                f"        for {vck}, {vcv} in _wb_next, coroutine do\n"
                f"            if _wb_type({vck}) == {self._v_sstr} then\n"
                f"                local {vch} = {self._fn_hmac}({vck})\n"
                f"                if {vch} == {h_ccr} then {vcc} = {vcv}\n"
                f"                elseif {vch} == {h_crs} then {vcr} = {vcv}\n"
                f"                elseif {vch} == {h_cyl} then {vcy} = {vcv}\n"
                f"                elseif {vch} == {h_cst} then {vcs} = {vcv} end\n"
                f"            end\n"
                f"        end\n"
                f"    end\n"
                f"    local {vuf} = 0\n"
                f"    if _wb_type(_wb_bcreate) == _wb_str_fn and _wb_type({vwf32}) == _wb_str_fn and _wb_type(_wb_bru32) == _wb_str_fn then\n"
                f"        local {vba} = _wb_bcreate(4)\n"
                f"        {vwf32}({vba}, 0, {self._cal_f32})\n"
                f"        {vuf} = _wb_bru32({vba}, 0)\n"
                f"        _wb_bwu32({vba}, 0, 0)\n"
                f"    end\n"
                f"    local {vr1}, {vr2}, {vhd} = 0, 0, 0\n"
                f"    if _wb_type({vcc}) == _wb_str_fn and _wb_type({vcr}) == _wb_str_fn and _wb_type({vcy}) == _wb_str_fn and _wb_type({vcs}) == _wb_str_fn then\n"
                f"        local {vco} = {vcc}(function({vcx}) return {vcy}({vcx} * {self._co_mul} + {self._co_add}) + 13 end)\n"
                f"        local {vo1}, {vr1}_t = {vcr}({vco}, {self._co_in})\n"
                f"        local {vo2}, {vr2}_t = {vcr}({vco}, {vr1}_t or 0)\n"
                f"        if {vo1} and {vo2} then\n"
                f"            {vr1} = {vr1}_t\n"
                f"            {vr2} = {vr2}_t\n"
                f"            {vhd} = {self._fn_hmac}({vcs}({vco}))\n"
                f"        end\n"
                f"    end\n"
                f"    local {vtm_t} = {{}}\n"
                f"    _wb_rawset({vtm_t}, _wb_str_idx, function(_, k) return k * 5 + 3 end)\n"
                f"    _wb_rawset({vtm_t}, _wb_str_call, function(_, z) return z * 7 + 9 end)\n"
                f"    local {vtt_t} = _wb_setmt({{}}, {vtm_t})\n"
                f"    local {voc}, {vrc} = _wb_pcall({vtt_t}, 4)\n"
                f"    local {vmv_c} = (_wb_type({vtt_t}[{self._mt_k}]) == _wb_str_num and {vtt_t}[{self._mt_k}] or 0) + ({voc} and _wb_type({vrc}) == _wb_str_num and {vrc} or 0)\n"
                f"    local {vrf_c} = _wb_byte(_wb_str_fn, 4) * 13 + _wb_byte(_wb_str_tbl, 3) * 7 + #_wb_str_bool\n"
                f"    local {vwc} = _wb_bxor({vuf}, _wb_rotl32(({vr1} * 257 + {vr2}) % 4294967296, 7), {vhd}, ({vmv_c} * 4099 + {vrf_c}) % 4294967296)\n"
                f"    {self._v_rt_d} = ({vwc} % {self._m_anchor}) + 11\n"
                f"end"
            )

            if need_bstr:
                varr = ident.fresh("ar")
                vlen = ident.fresh("ln")
                vbf = ident.fresh("bf")
                vbi = ident.fresh("bi")
                vbs = ident.fresh("bs")
                vbo = ident.fresh("bo")
                parts.append(
                    f"local function {fn_bstr}({varr}, {vlen})\n"
                    f"    if _wb_type(_wb_bcreate) == _wb_str_fn and _wb_type({vwu8}) == _wb_str_fn and _wb_type({vrstr}) == _wb_str_fn then\n"
                    f"        if {vlen} <= 0 then return {vrstr}(_wb_bcreate(0), 0, 0) end\n"
                    f"        local {vbf} = _wb_bcreate({vlen})\n"
                    f"        for {vbi} = 1, {vlen} do\n"
                    f"            {vwu8}({vbf}, {vbi} - 1, {varr}[{vbi}])\n"
                    f"            {varr}[{vbi}] = 0\n"
                    f"        end\n"
                    f"        local {vbs} = {vrstr}({vbf}, 0, {vlen})\n"
                    f"        for {vbi} = 0, {vlen} - 1 do {vwu8}({vbf}, {vbi}, 0) end\n"
                    f"        return {vbs}\n"
                    f"    end\n"
                    f"    local {vbo} = {{}}\n"
                    f"    for {vbi} = 1, {vlen} do {vbo}[{vbi}] = _wb_char({varr}[{vbi}]) end\n"
                    f"    return _wb_concat({vbo})\n"
                    f"end"
                )

        if self._used_dopt:
            vocache = ident.fresh("oc")
            vcmap = ident.fresh("cm")
            vmcode = ident.fresh("mc")
            vhit = ident.fresh("oh")
            vraw = ident.fresh("rw")
            vout = ident.fresh("oa")
            von = ident.fresh("on")
            vdg = ident.fresh("dg")
            parts.append(
                f"local {vocache} = {{}}\n"
                f"local {vcmap} = {{ _wb_byte(_wb_str_fn, 1), _wb_byte(_wb_str_tbl, 4), _wb_byte({self._v_sstr}, 1), _wb_byte(_wb_str_num, 1), _wb_byte(_wb_str_tbl, 2) }}\n"
                f"local function {self._fn_dopt}({vmcode})\n"
                f"    local {vhit} = {vocache}[{vmcode}]\n"
                f"    if {vhit} ~= nil then return {vhit} end\n"
                f"    local {vraw} = _wb_bxor({vmcode}, {self._v_rt_d})\n"
                f"    local {vout} = {{}}\n"
                f"    local {von} = 0\n"
                f"    while {vraw} > 0 do\n"
                f"        local {vdg} = {vraw} % 8\n"
                f"        {von} += 1\n"
                f"        {vout}[{von}] = {vcmap}[{vdg}] or 95\n"
                f"        {vraw} = ({vraw} - {vdg}) / 8\n"
                f"    end\n"
                f"    {vhit} = {fn_bstr}({vout}, {von})\n"
                f"    {vocache}[{vmcode}] = {vhit}\n"
                f"    return {vhit}\n"
                f"end"
            )

        return "\n".join(parts)

    def emit_runtime_decoder(self) -> str:
        fn_bstr = self._ident.fresh("bstr")
        if not self._ordered_strings:
            return self._emit_core_helpers(fn_bstr, need_bstr=self._used_dopt)
        if self._strategy == LiteralEncodingStrategy.PACKED_XOR_SLICE_TABLE:
            return self._emit_packed_xor_slice_table(fn_bstr)
        if self._strategy == LiteralEncodingStrategy.DUAL_PART_SPLIT_DECODER:
            return self._emit_dual_part_split_decoder(fn_bstr)
        return self._emit_nibble_permuted_u32_pool(fn_bstr)

    def _emit_packed_xor_slice_table(self, fn_bstr: str) -> str:
        d = self._drbg
        iv = d.rand_range(17, 241)
        mult = (d.rand_range(15, 119) * 2 + 1) % 256
        if mult % 4 != 1:
            mult = (mult | 1)
        add = (d.rand_range(7, 121) * 2 + 1) % 256
        idx_mask = d.rand_range(0x101, 0x7FFF)
        rt_delta = self._rt_delta
        rt_nl = ((rt_delta * 37 + 19) ^ (rt_delta * 5)) & 0xFF
        v_rt_d = self._v_rt_d

        perm = d.shuffle(list(range(len(self._ordered_strings))))
        blob_bytes: list[int] = []
        meta_offs: list[int] = [0] * len(self._ordered_strings)
        meta_lens: list[int] = [0] * len(self._ordered_strings)
        meta_keys: list[int] = [0] * len(self._ordered_strings)

        for phys_i in perm:
            raw = self._ordered_strings[phys_i].encode("latin1")
            off = len(blob_bytes)
            local_k = d.rand_range(1, 254)
            st = (iv ^ local_k ^ rt_nl) & 0xFF
            for j, b in enumerate(raw):
                st = (st * mult + add + j * 13) & 0xFF
                ct = ((b ^ st) + rt_delta) & 0xFF
                blob_bytes.append(ct)
            meta_offs[phys_i] = (off + rt_delta) ^ idx_mask
            meta_lens[phys_i] = (len(raw) + rt_delta) ^ (idx_mask & 0xFF)
            meta_keys[phys_i] = (local_k + rt_delta) & 0xFF

        helper = self._emit_core_helpers(fn_bstr, need_bstr=True)

        v_pool = self._ident.fresh("pool")
        v_offs = self._ident.fresh("offs")
        v_lens = self._ident.fresh("lens")
        v_keys = self._ident.fresh("keys")
        v_id = self._ident.fresh("sid")
        v_hit = self._ident.fresh("hit")
        v_off = self._ident.fresh("off")
        v_ln = self._ident.fresh("ln")
        v_lk = self._ident.fresh("lk")
        v_rnl = self._ident.fresh("rnl")
        v_st = self._ident.fresh("st")
        v_out = self._ident.fresh("out")
        v_i = self._ident.fresh("idx")
        v_cb = self._ident.fresh("cb")

        pool_s = ",".join([v_rt_d] + [str(x) for x in blob_bytes])
        offs_s = ",".join([v_rt_d] + [str(x) for x in meta_offs])
        lens_s = ",".join([v_rt_d] + [str(x) for x in meta_lens])
        keys_s = ",".join([v_rt_d] + [str(x) for x in meta_keys])

        return (
            f"{helper}\n"
            f"local {self._cache_tbl} = {{}}\n"
            f"local {v_pool} = {{{pool_s}}}\n"
            f"local {v_offs} = {{{offs_s}}}\n"
            f"local {v_lens} = {{{lens_s}}}\n"
            f"local {v_keys} = {{{keys_s}}}\n"
            f"local function {self._fn_decode}({v_id})\n"
            f"    local {v_hit} = {self._cache_tbl}[{v_id}]\n"
            f"    if {v_hit} ~= nil then return {v_hit} end\n"
            f"    local {v_off} = _wb_bxor({v_offs}[{v_id} + 1], {idx_mask}) - {v_rt_d}\n"
            f"    local {v_ln} = _wb_bxor({v_lens}[{v_id} + 1], {idx_mask & 0xFF}) - {v_rt_d}\n"
            f"    if {v_ln} <= 0 then\n"
            f"        {self._cache_tbl}[{v_id}] = {fn_bstr}({{}}, 0)\n"
            f"        return {self._cache_tbl}[{v_id}]\n"
            f"    end\n"
            f"    local {v_lk} = ({v_keys}[{v_id} + 1] - {v_rt_d}) % 256\n"
            f"    local {v_rnl} = _wb_band(_wb_bxor({v_rt_d} * 37 + 19, {v_rt_d} * 5), 255)\n"
            f"    local {v_st} = _wb_bxor({iv}, {v_lk}, {v_rnl})\n"
            f"    local {v_out} = {{}}\n"
            f"    for {v_i} = 1, {v_ln} do\n"
            f"        {v_st} = _wb_band({v_st} * {mult} + {add} + ({v_i} - 1) * 13, 255)\n"
            f"        local {v_cb} = ({v_pool}[{v_off} + {v_i} + 1] - {v_rt_d}) % 256\n"
            f"        {v_out}[{v_i}] = _wb_bxor({v_cb}, {v_st})\n"
            f"    end\n"
            f"    {v_hit} = {fn_bstr}({v_out}, {v_ln})\n"
            f"    {self._cache_tbl}[{v_id}] = {v_hit}\n"
            f"    return {v_hit}\n"
            f"end"
        )

    def _emit_dual_part_split_decoder(self, fn_bstr: str) -> str:
        d = self._drbg
        part_a_tbl: list[str] = []
        part_b_tbl: list[str] = []
        key_tbl: list[int] = []
        bias = d.rand_range(19, 233)
        rt_delta = self._rt_delta
        rt_nl = ((rt_delta * 43 + 17) ^ (rt_delta * 3)) & 0xFF
        v_rt_d = self._v_rt_d

        helper = self._emit_core_helpers(fn_bstr, need_bstr=True)

        for s in self._ordered_strings:
            raw = s.encode("latin1")
            mid = len(raw) // 2
            ra, rb = raw[:mid], raw[mid:]
            ka = d.rand_range(1, 254)
            kb = d.rand_range(1, 254)
            key_tbl.append(ka + kb * 256 + rt_delta)
            ea = [((((b + bias) & 0xFF) ^ ((ka + rt_nl + idx * 7) & 0xFF)) + rt_delta) & 0xFF for idx, b in enumerate(ra)]
            eb = [((((b + bias) & 0xFF) ^ ((kb + rt_nl + idx * 11) & 0xFF)) + rt_delta) & 0xFF for idx, b in enumerate(rb)]
            part_a_tbl.append("{" + ",".join(str(x) for x in ea) + "}")
            part_b_tbl.append("{" + ",".join(str(x) for x in eb) + "}")

        v_pa = self._ident.fresh("pa")
        v_pb = self._ident.fresh("pb")
        v_pk = self._ident.fresh("pk")
        v_id = self._ident.fresh("sid")
        v_hit = self._ident.fresh("hit")
        v_kw = self._ident.fresh("kw")
        v_ka = self._ident.fresh("ka")
        v_kb = self._ident.fresh("kb")
        v_rnl = self._ident.fresh("rnl")
        v_sa = self._ident.fresh("sa")
        v_sb = self._ident.fresh("sb")
        v_buf = self._ident.fresh("bf")
        v_n = self._ident.fresh("nn")
        v_i = self._ident.fresh("ii")
        v_b = self._ident.fresh("bb")

        pk_items = ",".join([v_rt_d] + [str(k) for k in key_tbl])

        return (
            f"{helper}\n"
            f"local {self._cache_tbl} = {{}}\n"
            f"local {v_pa} = {{{','.join(part_a_tbl)}}}\n"
            f"local {v_pb} = {{{','.join(part_b_tbl)}}}\n"
            f"local {v_pk} = {{{pk_items}}}\n"
            f"local function {self._fn_decode}({v_id})\n"
            f"    local {v_hit} = {self._cache_tbl}[{v_id}]\n"
            f"    if {v_hit} ~= nil then return {v_hit} end\n"
            f"    local {v_kw} = {v_pk}[{v_id} + 1] - {v_rt_d}\n"
            f"    local {v_ka} = _wb_band({v_kw}, 255)\n"
            f"    local {v_kb} = _wb_band(_wb_rshift({v_kw}, 8), 255)\n"
            f"    local {v_rnl} = _wb_band(_wb_bxor({v_rt_d} * 43 + 17, {v_rt_d} * 3), 255)\n"
            f"    local {v_sa} = {v_pa}[{v_id}]\n"
            f"    local {v_sb} = {v_pb}[{v_id}]\n"
            f"    local {v_buf} = {{}}\n"
            f"    local {v_n} = 0\n"
            f"    for {v_i} = 1, #{v_sa} do\n"
            f"        local {v_b} = (_wb_bxor(({v_sa}[{v_i}] - {v_rt_d}) % 256, _wb_band({v_ka} + {v_rnl} + ({v_i} - 1) * 7, 255)) - {bias}) % 256\n"
            f"        {v_n} += 1\n"
            f"        {v_buf}[{v_n}] = {v_b}\n"
            f"    end\n"
            f"    for {v_i} = 1, #{v_sb} do\n"
            f"        local {v_b} = (_wb_bxor(({v_sb}[{v_i}] - {v_rt_d}) % 256, _wb_band({v_kb} + {v_rnl} + ({v_i} - 1) * 11, 255)) - {bias}) % 256\n"
            f"        {v_n} += 1\n"
            f"        {v_buf}[{v_n}] = {v_b}\n"
            f"    end\n"
            f"    {v_hit} = {fn_bstr}({v_buf}, {v_n})\n"
            f"    {self._cache_tbl}[{v_id}] = {v_hit}\n"
            f"    return {v_hit}\n"
            f"end"
        )

    def _emit_nibble_permuted_u32_pool(self, fn_bstr: str) -> str:
        d = self._drbg
        word_mask = d.rand_range(0x1020304, 0x7EADBEEF) & 0xFFFFFFFF
        rt_delta = self._rt_delta
        rt_nl = ((rt_delta * 53 + 23) ^ (rt_delta * 7)) & 0xFF
        v_rt_d = self._v_rt_d
        words: list[int] = []
        starts: list[int] = []
        lengths: list[int] = []
        salts: list[int] = []

        helper = self._emit_core_helpers(fn_bstr, need_bstr=True)

        for s in self._ordered_strings:
            raw = s.encode("latin1")
            starts.append(len(words) + 2 + rt_delta)
            lengths.append(len(raw) + rt_delta)
            salt = d.rand_range(1, 0xFFFF)
            salts.append(salt + rt_delta)
            padded = raw + b"\x00" * ((4 - (len(raw) % 4)) % 4)
            for wi in range(0, len(padded), 4):
                chunk = padded[wi : wi + 4]
                ns: list[int] = []
                for bi, b in enumerate(chunk):
                    sw = ((b >> 4) | ((b & 0x0F) << 4)) & 0xFF
                    ns.append((sw ^ ((salt + rt_nl + wi + bi * 17) & 0xFF)) & 0xFF)
                u32 = ns[0] | (ns[1] << 8) | (ns[2] << 16) | (ns[3] << 24)
                words.append((u32 ^ word_mask ^ ((salt * 65537 + wi * 257) & 0xFFFFFFFF)) & 0xFFFFFFFF)

        v_words = self._ident.fresh("wds")
        v_st = self._ident.fresh("wst")
        v_ln = self._ident.fresh("wln")
        v_sl = self._ident.fresh("wsl")
        v_id = self._ident.fresh("sid")
        v_hit = self._ident.fresh("hit")
        v_len = self._ident.fresh("len")
        v_base = self._ident.fresh("bas")
        v_salt = self._ident.fresh("slt")
        v_rnl = self._ident.fresh("rnl")
        v_out = self._ident.fresh("out")
        v_pos = self._ident.fresh("pos")
        v_wi = self._ident.fresh("wi")
        v_u = self._ident.fresh("uw")
        v_bi = self._ident.fresh("bi")
        v_eb = self._ident.fresh("eb")
        v_sw = self._ident.fresh("sw")

        w_items = ",".join([v_rt_d] + [str(w) for w in words])
        st_items = ",".join([v_rt_d] + [str(x) for x in starts])
        ln_items = ",".join([v_rt_d] + [str(x) for x in lengths])
        sl_items = ",".join([v_rt_d] + [str(x) for x in salts])

        return (
            f"{helper}\n"
            f"local {self._cache_tbl} = {{}}\n"
            f"local {v_words} = {{{w_items}}}\n"
            f"local {v_st} = {{{st_items}}}\n"
            f"local {v_ln} = {{{ln_items}}}\n"
            f"local {v_sl} = {{{sl_items}}}\n"
            f"local function {self._fn_decode}({v_id})\n"
            f"    local {v_hit} = {self._cache_tbl}[{v_id}]\n"
            f"    if {v_hit} ~= nil then return {v_hit} end\n"
            f"    local {v_len} = {v_ln}[{v_id} + 1] - {v_rt_d}\n"
            f"    local {v_base} = {v_st}[{v_id} + 1] - {v_rt_d}\n"
            f"    local {v_salt} = {v_sl}[{v_id} + 1] - {v_rt_d}\n"
            f"    local {v_rnl} = _wb_band(_wb_bxor({v_rt_d} * 53 + 23, {v_rt_d} * 7), 255)\n"
            f"    local {v_out} = {{}}\n"
            f"    local {v_pos} = 0\n"
            f"    local {v_wi} = 0\n"
            f"    while {v_pos} < {v_len} do\n"
            f"        local {v_u} = _wb_bxor({v_words}[{v_base} + {v_wi}], {word_mask}, _wb_band({v_salt} * 65537 + ({v_wi} * 4) * 257, 4294967295))\n"
            f"        for {v_bi} = 0, 3 do\n"
            f"            if {v_pos} < {v_len} then\n"
            f"                local {v_eb} = _wb_band(_wb_rshift({v_u}, {v_bi} * 8), 255)\n"
            f"                local {v_sw} = _wb_bxor({v_eb}, _wb_band({v_salt} + {v_rnl} + ({v_wi} * 4) + {v_bi} * 17, 255))\n"
            f"                {v_pos} += 1\n"
            f"                {v_out}[{v_pos}] = _wb_bor(_wb_rshift({v_sw}, 4), _wb_band(_wb_lshift({v_sw}, 4), 240))\n"
            f"            end\n"
            f"        end\n"
            f"        {v_wi} += 1\n"
            f"    end\n"
            f"    {v_hit} = {fn_bstr}({v_out}, {v_len})\n"
            f"    {self._cache_tbl}[{v_id}] = {v_hit}\n"
            f"    return {v_hit}\n"
            f"end"
        )
