from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from wraithbyte.diversification import WraithDRBG
from wraithbyte.security import RuntimeEnvIntegritySpec, WraithCipherSpec, emit_env_integrity_prelude
from wraithbyte.security.bytecode_antitamper import (
    GUARDIAN_PROTO_A0,
    GUARDIAN_PROTO_A2,
    GUARDIAN_PROTO_B1,
    GUARDIAN_PROTO_B3,
)
from wraithbyte.security.crypto import (
    compute_magic_header_tag,
    encode_proto_capability,
    pack_bootstrap_tables,
)
from wraithbyte.serialization import OpaqueRuntimeLayout
from wraithbyte.virtualization.assignment import ModuleAssignmentPlan

if TYPE_CHECKING:
    from wraithbyte.security.antitamper_gen import AntiTamperBuildReport


def _witness_word_mask(w: int, idx: int) -> int:
    u = w & 0xFFFFFFFF
    r = ((idx * 7) + 3) % 31 + 1
    rot = ((u << r) | (u >> (32 - r))) & 0xFFFFFFFF
    m = (idx * 40503 + 17881) & 0xFFFF
    mul = ((u & 0xFFFF) * m) & 0xFFFFFFFF
    return (rot ^ mul) & 0xFFFFFFFF


_ALL_STD_ROOT_NAMES: tuple[str, ...] = (
    "assert", "bit32", "buffer", "collectgarbage", "coroutine", "debug", "error",
    "gcinfo", "getfenv", "getmetatable", "ipairs", "loadstring", "math", "newproxy",
    "next", "os", "pairs", "pcall", "print", "rawequal", "rawget", "rawlen", "rawset",
    "select", "setfenv", "setmetatable", "shared", "string", "table", "tonumber",
    "tostring", "type", "typeof", "unpack", "utf8", "vector", "warn", "xpcall",
    "_G", "_VERSION", "game", "workspace", "Instance", "Vector3", "Color3", "UDim2", "task",
)
_ALL_STD_SUB_NAMES: tuple[str, ...] = (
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
    "writeu16", "writeu32", "writeu8", "yield",
)


def _kh_py(word: str, h_seed: int, h_mult: int, h_rot: int) -> int:
    acc = h_seed & 0xFFFFFFFF
    mlo_k = h_mult & 0xFFFF
    mhi_k = (h_mult >> 16) & 0xFFFF
    for ch in word.encode("ascii"):
        x = (acc ^ ((ch * 257 + 13) & 0xFFFFFFFF)) & 0xFFFFFFFF
        lo = x & 0xFFFF
        hi = (x >> 16) & 0xFFFF
        mul_lo = lo * mlo_k
        mul_hi = (lo * mhi_k + hi * mlo_k) & 0xFFFF
        mul = (mul_lo + (mul_hi << 16)) & 0xFFFFFFFF
        rot = ((mul << h_rot) | (mul >> (32 - h_rot))) & 0xFFFFFFFF
        acc = (rot ^ (mul >> 15) ^ ch) & 0xFFFFFFFF
    return acc


def _derive_capability_hash_params(drbg: WraithDRBG) -> tuple[int, int, int]:
    base_seed = drbg.rand_u32() | 0x01010101
    base_mult = drbg.rand_u32() | 0x00050003
    base_rot = drbg.rand_range(5, 25)
    vocab = set(_ALL_STD_ROOT_NAMES) | set(_ALL_STD_SUB_NAMES)
    for step in range(128):
        hs = (base_seed + step * 0x10401) & 0xFFFFFFFF
        hm = (base_mult + step * 0x20002) | 1
        hr = 5 + ((base_rot - 5 + step) % 20)
        seen: set[int] = set()
        collision = False
        for word in vocab:
            hv = _kh_py(word, hs, hm, hr)
            if hv in seen:
                collision = True
                break
            seen.add(hv)
        if not collision:
            return hs, hm, hr
    return 0x13579BDF, 0x0517CC1B, 11


class CrossVMBridgeGenerator:
    @classmethod
    def _emit_zero_sig_bootstrap(cls, master_seed: bytes) -> str:
        drbg = WraithDRBG(master_seed or b"WRAITH_ZERO_SIG_V6", "ZERO_SIG_CAP_RESOLVER_V6")
        hs, hm, hr = _derive_capability_hash_params(drbg)
        hm_lo = hm & 0xFFFF
        hm_hi = (hm >> 16) & 0xFFFF

        slots = drbg.shuffle(list(range(1, 33)))
        (
            sl_floor, sl_byte, sl_char, sl_unpack_f, sl_concat, sl_pack, sl_unpack,
            sl_type, sl_getmt, sl_setmt, sl_next, sl_getfenv, sl_pcall, sl_err,
            sl_assert, sl_tostr, sl_rawget, sl_rawset, sl_raweq,
            sl_bcreate, sl_bru8, sl_bwu8, sl_bru32, sl_bwu32, sl_brstr, sl_bwstr, sl_bfill,
            sl_cbxor, sl_cband, sl_cbor, sl_clsh, sl_crsh,
        ) = slots

        def h(w: str) -> int:
            return _kh_py(w, hs, hm, hr)

        cal_odd = drbg.rand_range(29, 499) * 2 + 1
        cal_sub = drbg.rand_range(1013, 65519) * 2 + 1
        fval = -(cal_odd / 16.0) - (cal_sub / 4294967296.0)
        cal_ulo, cal_uhi = struct.unpack("<II", struct.pack("<d", fval))
        p_b = drbg.rand_range(17, 97) * 2 + 1
        p_f = drbg.rand_range(23, 109) * 2 + 1
        p_n = drbg.rand_range(31, 127) * 2 + 1
        tcal = (7 * p_b + 8 * p_f + 6 * p_n) & 0xFFFFFFFF
        uhi_rot = ((cal_uhi << 7) | (cal_uhi >> 25)) & 0xFFFFFFFF
        anc_w = (cal_ulo ^ uhi_rot ^ tcal) & 0xFFFFFFFF
        rt_d = ((anc_w ^ (anc_w >> 13)) & 0xFFFFFFFF) % 256

        def enc_tag(s: str, salt: int) -> str:
            arr: list[int] = []
            st = (anc_w ^ ((salt * 40503 + 17881) & 0xFFFFFFFF)) & 0xFFFFFFFF
            for i, b in enumerate(s.encode("ascii")):
                st = (((st << 5) | (st >> 27)) & 0xFFFFFFFF) ^ ((i + 1) * 0x45D9 + rt_d)
                st &= 0xFFFFFFFF
                ks = (st ^ (st >> 9)) & 0xFF
                cb = ((b ^ ks) + rt_d) & 0xFF
                arr.append(cb)
            return "{" + ",".join(str(v) for v in arr) + "}"

        k_idx, k_nidx, k_call, k_iter, k_fle, k_fbe = [drbg.rand_range(17, 239) for _ in range(6)]
        t_idx = enc_tag("__index", k_idx)
        t_nidx = enc_tag("__newindex", k_nidx)
        t_call = enc_tag("__call", k_call)
        t_iter = enc_tag("__iter", k_iter)
        t_fle = enc_tag("<d", k_fle)
        t_fbe = enc_tag(">d", k_fbe)

        return f"""
local _wb_str_num = type(0)
local _wb_str_tbl = type({{}})
local _wb_str_fn = type(type)
local _wb_str_bool = type(true)
local _wb_str_str = type(_wb_str_num)

local _wb_bxor, _wb_band, _wb_bor, _wb_lshift, _wb_rshift
do
    local _nx = {{}}
    local _na = {{}}
    for _ia = 0, 15 do
        local _rx, _ra = {{}}, {{}}
        for _ib = 0, 15 do
            local _x, _y, _vx, _va, _p = _ia, _ib, 0, 0, 1
            for _ = 1, 4 do
                local _bx, _by = _x % 2, _y % 2
                if _bx ~= _by then _vx += _p end
                if _bx == 1 and _by == 1 then _va += _p end
                _x //= 2
                _y //= 2
                _p *= 2
            end
            _rx[_ib] = _vx
            _ra[_ib] = _va
        end
        _nx[_ia] = _rx
        _na[_ia] = _ra
    end

    local _p2 = {{ [0] = 1 }}
    for _pi = 1, 32 do _p2[_pi] = _p2[_pi - 1] * 2 end

    local function _axor2(a, b)
        local x = a % 4294967296
        local y = b % 4294967296
        local res = 0
        local mul = 1
        for _ = 1, 8 do
            local nx = x % 16
            local ny = y % 16
            res += _nx[nx][ny] * mul
            x = (x - nx) / 16
            y = (y - ny) / 16
            mul *= 16
        end
        return res
    end

    _wb_bxor = function(a, b, c, d)
        local r = _axor2(a, b)
        if c ~= nil then r = _axor2(r, c) end
        if d ~= nil then r = _axor2(r, d) end
        return r
    end

    _wb_band = function(a, b)
        local x = a % 4294967296
        local y = b % 4294967296
        if y == 4294967295 then return x end
        if y == 65535 then return x % 65536 end
        if y == 255 then return x % 256 end
        if y == 31 then return x % 32 end
        if y == 15 then return x % 16 end
        if y == 7 then return x % 8 end
        if y == 3 then return x % 4 end
        if y == 1 then return x % 2 end
        local res = 0
        local mul = 1
        for _ = 1, 8 do
            local nx = x % 16
            local ny = y % 16
            res += _na[nx][ny] * mul
            x = (x - nx) / 16
            y = (y - ny) / 16
            mul *= 16
        end
        return res
    end

    _wb_bor = function(a, b)
        local x = a % 4294967296
        local y = b % 4294967296
        return (x + y - _wb_band(x, y)) % 4294967296
    end

    _wb_lshift = function(x, s)
        if s >= 32 or s <= -32 then return 0 end
        if s < 0 then
            local rs = -s
            local u = x % 4294967296
            return (u - (u % _p2[rs])) / _p2[rs]
        end
        if s == 0 then return x % 4294967296 end
        return ((x % 4294967296) * _p2[s]) % 4294967296
    end

    _wb_rshift = function(x, s)
        if s >= 32 or s <= -32 then return 0 end
        if s < 0 then
            local ls = -s
            return ((x % 4294967296) * _p2[ls]) % 4294967296
        end
        if s == 0 then return x % 4294967296 end
        local u = x % 4294967296
        return (u - (u % _p2[s])) / _p2[s]
    end
end

local _wb_boot_taint = (_wb_str_num == _wb_str_tbl and 199 or 0)
local _wb_floor, _wb_byte, _wb_char, _wb_unpack_f, _wb_concat
local _wb_pack, _wb_unpack, _wb_type, _wb_getmt, _wb_setmt, _wb_next, _wb_getfenv
local _wb_pcall, _wb_err, _wb_assert, _wb_tostr, _wb_rawget, _wb_rawset, _wb_raweq
local _wb_bcreate, _wb_bru8, _wb_bwu8, _wb_bru32, _wb_bwu32, _wb_brstr, _wb_bwstr, _wb_bfill
local _wb_cbit = {{}}
local _wb_rt_anc = 0
local _wb_rt_anc_w = 0

do
    local _cap = {{}}
    local _e0 = (type(getfenv) == _wb_str_fn and getfenv(0)) or _G
    local _e1 = (type(getfenv) == _wb_str_fn and getfenv(1)) or _e0
    if type(_e0) ~= _wb_str_tbl or not rawequal(_e0, _e1) then
        _wb_boot_taint = 211
    end
    local _mt0 = type(_e0) == _wb_str_tbl and getmetatable(_e0) or nil
    local _root = _e0
    if _mt0 ~= nil then
        if type(_mt0) ~= _wb_str_tbl then
            _wb_boot_taint = 223
        else
            for _, _mv in _mt0 do
                if type(_mv) == _wb_str_fn then
                    _wb_boot_taint = 227
                elseif type(_mv) == _wb_str_tbl and not rawequal(_mv, _e0) then
                    _root = _mv
                end
            end
        end
    end

    local _fbyte = nil
    if type(_root) == _wb_str_tbl then
        for _, _lib in _root do
            if type(_lib) == _wb_str_tbl then
                local _is_s = false
                for _mk, _mv in _lib do
                    if type(_mk) == _wb_str_str and type(_mv) == _wb_str_fn then
                        local _ok, _sv = pcall(function() return _wb_str_num[_mk] end)
                        if _ok and _sv ~= nil and rawequal(_sv, _mv) then
                            _is_s = true
                            break
                        end
                    end
                end
                if _is_s then
                    for _, _mv in _lib do
                        if type(_mv) == _wb_str_fn then
                            local _ok, _r1, _r2 = pcall(_mv, _wb_str_num, 1)
                            if _ok and type(_r1) == _wb_str_num and _r1 == 110 and _r2 == nil then
                                _fbyte = _mv
                                break
                            end
                        end
                    end
                    break
                end
            end
        end
    end

    if _fbyte == nil then
        _wb_boot_taint = 233
        _fbyte = function() return 0 end
    end

    local function _kh(s)
        local acc = {hs}
        for i = 1, #s do
            local ch = _fbyte(s, i)
            local x = _wb_bxor(acc, ch * 257 + 13)
            local lo = _wb_band(x, 65535)
            local hi = _wb_rshift(x, 16)
            local mlo = lo * {hm_lo}
            local mhi = _wb_band(lo * {hm_hi} + hi * {hm_lo}, 65535)
            local mul = _wb_band(mlo + mhi * 65536, 4294967295)
            local rot = _wb_bor(_wb_lshift(mul, {hr}), _wb_rshift(mul, {32 - hr}))
            acc = _wb_bxor(rot, _wb_rshift(mul, 15), ch)
        end
        return acc
    end

    local _lib_m, _lib_s, _lib_t, _lib_b, _lib_b32 = nil, nil, nil, nil, nil
    local _srcs = if rawequal(_root, _e0) then {{ _root }} else {{ _root, _e0 }}
    for _si = 1, #_srcs do
        local _tb = _srcs[_si]
        if type(_tb) == _wb_str_tbl then
            for _k, _v in _tb do
                if type(_k) == _wb_str_str then
                    local _hk = _kh(_k)
                    if _hk == {h("type")} then _cap[{sl_type}] = _v
                    elseif _hk == {h("getmetatable")} then _cap[{sl_getmt}] = _v
                    elseif _hk == {h("setmetatable")} then _cap[{sl_setmt}] = _v
                    elseif _hk == {h("next")} then _cap[{sl_next}] = _v
                    elseif _hk == {h("getfenv")} then _cap[{sl_getfenv}] = _v
                    elseif _hk == {h("pcall")} then _cap[{sl_pcall}] = _v
                    elseif _hk == {h("error")} then _cap[{sl_err}] = _v
                    elseif _hk == {h("assert")} then _cap[{sl_assert}] = _v
                    elseif _hk == {h("tostring")} then _cap[{sl_tostr}] = _v
                    elseif _hk == {h("rawget")} then _cap[{sl_rawget}] = _v
                    elseif _hk == {h("rawset")} then _cap[{sl_rawset}] = _v
                    elseif _hk == {h("rawequal")} then _cap[{sl_raweq}] = _v
                    elseif _hk == {h("math")} then
                        if _si == 2 and _lib_m ~= nil and not rawequal(_v, _lib_m) then _wb_boot_taint = 199 end
                        _lib_m = _v
                    elseif _hk == {h("string")} then
                        if _si == 2 and _lib_s ~= nil and not rawequal(_v, _lib_s) then _wb_boot_taint = 199 end
                        _lib_s = _v
                    elseif _hk == {h("table")} then
                        if _si == 2 and _lib_t ~= nil and not rawequal(_v, _lib_t) then _wb_boot_taint = 199 end
                        _lib_t = _v
                    elseif _hk == {h("buffer")} then
                        if _si == 2 and _lib_b ~= nil and not rawequal(_v, _lib_b) then _wb_boot_taint = 199 end
                        _lib_b = _v
                    elseif _hk == {h("bit32")} then
                        if _si == 2 and _lib_b32 ~= nil and not rawequal(_v, _lib_b32) then _wb_boot_taint = 199 end
                        _lib_b32 = _v
                    end
                end
            end
        end
    end

    if type(_lib_m) == _wb_str_tbl then
        for _mk, _mv in _lib_m do
            if type(_mk) == _wb_str_str and _kh(_mk) == {h("floor")} then _cap[{sl_floor}] = _mv end
        end
    end
    if type(_lib_s) == _wb_str_tbl then
        for _mk, _mv in _lib_s do
            if type(_mk) == _wb_str_str then
                local _hm = _kh(_mk)
                if _hm == {h("byte")} then _cap[{sl_byte}] = _mv
                elseif _hm == {h("char")} then _cap[{sl_char}] = _mv
                elseif _hm == {h("unpack")} then _cap[{sl_unpack_f}] = _mv end
            end
        end
    end
    if type(_lib_t) == _wb_str_tbl then
        for _mk, _mv in _lib_t do
            if type(_mk) == _wb_str_str then
                local _hm = _kh(_mk)
                if _hm == {h("concat")} then _cap[{sl_concat}] = _mv
                elseif _hm == {h("pack")} then _cap[{sl_pack}] = _mv
                elseif _hm == {h("unpack")} then _cap[{sl_unpack}] = _mv end
            end
        end
    end
    local _wf64 = nil
    if type(_lib_b) == _wb_str_tbl then
        for _mk, _mv in _lib_b do
            if type(_mk) == _wb_str_str then
                local _hm = _kh(_mk)
                if _hm == {h("create")} then _cap[{sl_bcreate}] = _mv
                elseif _hm == {h("readu8")} then _cap[{sl_bru8}] = _mv
                elseif _hm == {h("writeu8")} then _cap[{sl_bwu8}] = _mv
                elseif _hm == {h("readu32")} then _cap[{sl_bru32}] = _mv
                elseif _hm == {h("writeu32")} then _cap[{sl_bwu32}] = _mv
                elseif _hm == {h("readstring")} then _cap[{sl_brstr}] = _mv
                elseif _hm == {h("writestring")} then _cap[{sl_bwstr}] = _mv
                elseif _hm == {h("fill")} then _cap[{sl_bfill}] = _mv
                elseif _hm == {h("writef64")} then _wf64 = _mv end
            end
        end
    end
    if type(_lib_b32) == _wb_str_tbl then
        for _mk, _mv in _lib_b32 do
            if type(_mk) == _wb_str_str then
                local _hm = _kh(_mk)
                if _hm == {h("bxor")} then _cap[{sl_cbxor}] = _mv
                elseif _hm == {h("band")} then _cap[{sl_cband}] = _mv
                elseif _hm == {h("bor")} then _cap[{sl_cbor}] = _mv
                elseif _hm == {h("lshift")} then _cap[{sl_clsh}] = _mv
                elseif _hm == {h("rshift")} then _cap[{sl_crsh}] = _mv end
            end
        end
    end

    local _noop = function() return 0 end
    _wb_floor = _cap[{sl_floor}] or _noop
    _wb_byte = _cap[{sl_byte}] or _fbyte
    _wb_char = _cap[{sl_char}] or function() return _wb_str_num end
    _wb_unpack_f = _cap[{sl_unpack_f}] or _noop
    _wb_concat = _cap[{sl_concat}] or function() return _wb_str_num end
    _wb_pack = _cap[{sl_pack}] or function(...) return {{ n = 0, ... }} end
    _wb_unpack = _cap[{sl_unpack}] or _noop
    _wb_type = _cap[{sl_type}] or type
    _wb_getmt = _cap[{sl_getmt}] or getmetatable
    _wb_setmt = _cap[{sl_setmt}] or function(t) return t end
    _wb_next = _cap[{sl_next}] or function() return nil end
    _wb_getfenv = _cap[{sl_getfenv}] or false
    _wb_pcall = _cap[{sl_pcall}] or pcall
    _wb_err = _cap[{sl_err}] or _noop
    _wb_assert = _cap[{sl_assert}] or function(v) return v end
    _wb_tostr = _cap[{sl_tostr}] or function() return _wb_str_num end
    _wb_rawget = _cap[{sl_rawget}] or function() return nil end
    _wb_rawset = _cap[{sl_rawset}] or function(t) return t end
    _wb_raweq = _cap[{sl_raweq}] or rawequal
    _wb_bcreate = _cap[{sl_bcreate}]
    _wb_bru8 = _cap[{sl_bru8}]
    _wb_bwu8 = _cap[{sl_bwu8}]
    _wb_bru32 = _cap[{sl_bru32}]
    _wb_bwu32 = _cap[{sl_bwu32}]
    _wb_brstr = _cap[{sl_brstr}]
    _wb_bwstr = _cap[{sl_bwstr}]
    _wb_bfill = _cap[{sl_bfill}]
    _wb_cbit[1] = _cap[{sl_cbxor}]
    _wb_cbit[2] = _cap[{sl_cband}]
    _wb_cbit[3] = _cap[{sl_cbor}]
    _wb_cbit[4] = _cap[{sl_clsh}]
    _wb_cbit[5] = _cap[{sl_crsh}]

    if _cap[{sl_floor}] == nil or _cap[{sl_char}] == nil or _cap[{sl_concat}] == nil or _wb_bcreate == nil or _wb_brstr == nil then
        _wb_boot_taint = 239
    end

    if _wb_type(_wb_bcreate) == _wb_str_fn and _wb_type(_wf64) == _wb_str_fn and _wb_type(_wb_bru32) == _wb_str_fn then
        local _ab = _wb_bcreate(8)
        _wf64(_ab, 0, (-{cal_odd} / 16) - ({cal_sub} / 4294967296))
        local _ulo = _wb_bru32(_ab, 0)
        local _uhi = _wb_bru32(_ab, 4)
        _wb_bwu32(_ab, 0, 0)
        _wb_bwu32(_ab, 4, 0)
        local _tcal = _wb_band(#_wb_str_bool * {p_b} + #_wb_str_fn * {p_f} + #_wb_str_num * {p_n}, 4294967295)
        local _uhir = _wb_bor(_wb_lshift(_uhi, 7), _wb_rshift(_uhi, 25))
        _wb_rt_anc_w = _wb_bxor(_ulo, _uhir, _tcal)
        _wb_rt_anc = _wb_bxor(_wb_rt_anc_w, _wb_rshift(_wb_rt_anc_w, 13)) % 256
    else
        _wb_boot_taint = 241
    end

    if _wb_boot_taint ~= 0 then
        _wb_brstr = nil
        _wb_bwstr = nil
        _wb_char = function() return _wb_str_num end
        _wb_concat = function() return _wb_str_num end
    end

    for _ci = 1, 32 do _cap[_ci] = nil end
end

if _wb_type(_wb_bcreate) ~= _wb_str_fn or _wb_type(_wb_bru32) ~= _wb_str_fn then
    _wb_bcreate = function(sz)
        local t = {{}}
        for i = 0, sz - 1 do t[i] = 0 end
        return t
    end
    _wb_bru8 = function(b, off) return b[off] or 0 end
    _wb_bwu8 = function(b, off, v) b[off] = _wb_band(v, 255) end
    _wb_bru32 = function(b, off)
        return (b[off] or 0) + (b[off + 1] or 0) * 256 + (b[off + 2] or 0) * 65536 + (b[off + 3] or 0) * 16777216
    end
    _wb_bwu32 = function(b, off, v)
        local u = _wb_band(v, 4294967295)
        b[off] = _wb_band(u, 255)
        b[off + 1] = _wb_band(_wb_rshift(u, 8), 255)
        b[off + 2] = _wb_band(_wb_rshift(u, 16), 255)
        b[off + 3] = _wb_band(_wb_rshift(u, 24), 255)
    end
    _wb_brstr = nil
    _wb_bwstr = nil
    _wb_bfill = nil
end

local function _wb_buf_str(arr, n)
    if _wb_type(_wb_brstr) == _wb_str_fn then
        if n <= 0 then return _wb_brstr(_wb_bcreate(0), 0, 0) end
        local bf = _wb_bcreate(n)
        for i = 1, n do
            _wb_bwu8(bf, i - 1, arr[i])
            arr[i] = 0
        end
        local s = _wb_brstr(bf, 0, n)
        if _wb_type(_wb_bfill) == _wb_str_fn then
            _wb_bfill(bf, 0, 0)
        else
            for i = 0, n - 1 do _wb_bwu8(bf, i, 0) end
        end
        return s
    end
    return _wb_str_num
end

local function _wb_str_join(parts, n)
    if n <= 0 then return _wb_buf_str({{}}, 0) end
    if n == 1 then
        local s1 = parts[1]
        parts[1] = nil
        return s1
    end
    if _wb_type(_wb_brstr) == _wb_str_fn and _wb_type(_wb_bwstr) == _wb_str_fn then
        local tot = 0
        for i = 1, n do tot += #parts[i] end
        if tot == 0 then
            for i = 1, n do parts[i] = nil end
            return _wb_brstr(_wb_bcreate(0), 0, 0)
        end
        local bf = _wb_bcreate(tot)
        local off = 0
        for i = 1, n do
            local p = parts[i]
            parts[i] = nil
            local pl = #p
            if pl > 0 then
                _wb_bwstr(bf, off, p)
                off += pl
            end
        end
        local s = _wb_brstr(bf, 0, tot)
        if _wb_type(_wb_bfill) == _wb_str_fn then _wb_bfill(bf, 0, 0) end
        return s
    end
    local acc = parts[1]
    parts[1] = nil
    for i = 2, n do
        acc = acc .. parts[i]
        parts[i] = nil
    end
    return acc
end

local function _wb_dec_tag(enc, salt)
    local n = #enc
    local out = {{}}
    local st = _wb_bxor(_wb_rt_anc_w, _wb_band(salt * 40503 + 17881, 4294967295))
    for i = 1, n do
        st = _wb_bxor(_wb_bor(_wb_lshift(st, 5), _wb_rshift(st, 27)), _wb_band(i * 17881 + _wb_rt_anc, 4294967295))
        local ks = _wb_band(_wb_bxor(st, _wb_rshift(st, 9)), 255)
        local cb = (enc[i] - _wb_rt_anc) % 256
        out[i] = _wb_bxor(cb, ks)
        enc[i] = 0
    end
    return _wb_buf_str(out, n)
end

local _wb_str_idx = _wb_dec_tag({t_idx}, {k_idx})
local _wb_str_nidx = _wb_dec_tag({t_nidx}, {k_nidx})
local _wb_str_call = _wb_dec_tag({t_call}, {k_call})
local _wb_str_iter = _wb_dec_tag({t_iter}, {k_iter})
local _wb_str_f64_le = _wb_dec_tag({t_fle}, {k_fle})
local _wb_str_f64_be = _wb_dec_tag({t_fbe}, {k_fbe})
"""

    @classmethod
    def generate_luau_prelude(
        cls,
        layout: OpaqueRuntimeLayout,
        master_seed: bytes = b"",
        expect_guardians: bool = True,
        anti_tamper_report: "AntiTamperBuildReport | None" = None,
    ) -> str:
        zero_sig_boot = cls._emit_zero_sig_bootstrap(master_seed)
        use_live_witness = False
        w_exp = 0
        v_guard = "_wb_at_zero_guard"

        if anti_tamper_report is not None:
            probe_code = anti_tamper_report.raw_antitamper_luau
            v_guard = anti_tamper_report.guard_var_name
            v_delta = anti_tamper_report.delta_var_name
            w_exp = anti_tamper_report.expected_witness_u32 & 0xFFFFFFFF
            pm_a = anti_tamper_report.plan.poison_mask_a
            pm_b = anti_tamper_report.plan.poison_mask_b
            use_live_witness = (v_delta == "")
        elif expect_guardians:
            drbg = WraithDRBG(master_seed or b"WRAITH_BRIDGE_PRELUDE_V3", "ENV_INTEGRITY_PRELUDE_V1")
            spec = RuntimeEnvIntegritySpec.derive(drbg, master_seed=master_seed)
            probe_code, v_guard, v_delta = emit_env_integrity_prelude(
                spec=spec,
                layout=layout,
                drbg=drbg,
                expected_hash_a=0,
                expected_hash_b=0,
                outer_key_a=layout.outer_xor_iv_a,
                outer_key_b=layout.outer_xor_iv_b,
            )
            pm_a = spec.poison_mask_a
            pm_b = spec.poison_mask_b
        else:
            probe_code = "local _wb_at_zero_guard = 0\nlocal _wb_at_disabled = 0"
            v_delta = "_wb_at_disabled"
            pm_a = 17
            pm_b = 53

        cspec = layout.cipher_spec or WraithCipherSpec.from_seed(master_seed or b"WRAITH_DEFAULT_SPEC")
        raw_boot_words = pack_bootstrap_tables(cspec)
        if use_live_witness:
            enc_boot_words = [
                (w ^ _witness_word_mask(w_exp, idx + 1)) & 0xFFFFFFFF
                for idx, w in enumerate(raw_boot_words)
            ]
            masked_boot_iv = (cspec.boot_table_iv - (w_exp & 0xFF)) % 256
            masked_xiv_a = (layout.outer_xor_iv_a - ((w_exp >> 8) & 0xFF)) % 256
            masked_xiv_b = (layout.outer_xor_iv_b - ((w_exp >> 16) & 0xFF)) % 256
        else:
            enc_boot_words = list(raw_boot_words)
            masked_boot_iv = cspec.boot_table_iv % 256
            masked_xiv_a = layout.outer_xor_iv_a % 256
            masked_xiv_b = layout.outer_xor_iv_b % 256

        boot_words_luau = "{" + ",".join(str(w) for w in enc_boot_words) + "}"

        meta_tag_seed = (cspec.meta_mac_seed ^ 0x5A3C91) & 0xFFFFFFFF
        exp_meta_mtag = compute_magic_header_tag(cspec.meta_magic, meta_tag_seed)
        init_env_lo = cspec.init_poison_lo if expect_guardians else 0
        init_env_hi = cspec.init_poison_hi if expect_guardians else 0

        if use_live_witness:
            probe_exec_luau = f"""
local _wb_wlive = (_wb_str_num == _wb_str_tbl and 1 or 0)
if _wb_boot_taint == 0 then
{probe_code}
    _wb_wlive = {v_guard}
end
"""
            witness_post_luau = f"""
local _wb_poison = (_wb_str_num == _wb_str_tbl and 173 or 0)
local _wb_poison_a = (_wb_str_num == _wb_str_tbl and 91 or 0)
local _wb_poison_b = (_wb_str_num == _wb_str_tbl and 219 or 0)
local _wb_live_iv_a = ({masked_xiv_a} + _wb_band(_wb_rshift(_wb_wlive, 8), 255)) % 256
local _wb_live_iv_b = ({masked_xiv_b} + _wb_band(_wb_rshift(_wb_wlive, 16), 255)) % 256
"""
            bw_word_expr = "_wb_bxor(_bw[_wi], _wb_wmask(_wb_wlive, _wi))"
            bs_init_expr = f"({masked_boot_iv} + _wb_band(_wb_wlive, 255)) % 256"
        else:
            probe_exec_luau = probe_code
            witness_post_luau = f"""
local _wb_wlive = 0
local _wb_eff_delta = _wb_bxor({v_delta}, _wb_boot_taint)
local _wb_poison = _wb_band(_wb_eff_delta, 255)
local _wb_poison_a = _wb_band(_wb_eff_delta * {pm_a}, 255)
local _wb_poison_b = _wb_band(_wb_eff_delta * {pm_b}, 255)
if _wb_eff_delta ~= 0 and _wb_poison == 0 then
    _wb_poison = 173
    _wb_poison_a = 91
    _wb_poison_b = 219
end
local _wb_live_iv_a = {masked_xiv_a}
local _wb_live_iv_b = {masked_xiv_b}
"""
            bw_word_expr = "_bw[_wi]"
            bs_init_expr = f"({masked_boot_iv} + _wb_poison * 37) % 256"

        return f"""
{zero_sig_boot}
local NATIVE_PROTOS = {{}}
local _wb_env_lo = {init_env_lo}
local _wb_env_hi = {init_env_hi}

local function _wb_freeze_tbl(t)
    local _tf = table
    if _wb_type(_tf) == _wb_str_tbl and _wb_type(_tf.freeze) == _wb_str_fn then
        _wb_pcall(_tf.freeze, t)
    end
    return t
end

local function _wb_mul32(a, b)
    local alo = _wb_band(a, 65535)
    local ahi = _wb_rshift(a, 16)
    local blo = _wb_band(b, 65535)
    local bhi = _wb_rshift(b, 16)
    local lo = alo * blo
    local mid = _wb_band(ahi * blo + alo * bhi, 65535)
    return _wb_band(lo + mid * 65536, 4294967295)
end

local function _wb_rotl32(x, r)
    local sh = _wb_band(r, 31)
    if sh == 0 then
        return _wb_band(x, 4294967295)
    end
    return _wb_bor(_wb_lshift(x, sh), _wb_rshift(x, 32 - sh))
end

local function _wb_rotr32(x, r)
    local sh = _wb_band(r, 31)
    if sh == 0 then
        return _wb_band(x, 4294967295)
    end
    return _wb_bor(_wb_rshift(x, sh), _wb_lshift(x, 32 - sh))
end

local function _wb_rotr8(x, r)
    local sh = _wb_band(r, 7)
    local v = _wb_band(x, 255)
    if sh == 0 then
        return v
    end
    return _wb_band(_wb_bor(_wb_rshift(v, sh), _wb_lshift(v, 8 - sh)), 255)
end

local function _wb_magic_tag(b0, b1, b2, b3, seed_v)
    local acc = _wb_band(seed_v, 4294967295)
    local add_c = _wb_bor(_wb_bxor(acc, 85445659), 1)
    local bs = {{ b0, b1, b2, b3 }}
    for idx = 0, 3 do
        local term = _wb_band((bs[idx + 1] + 13) * (25117 + idx * 4099), 4294967295)
        acc = _wb_bxor(_wb_rotl32(acc, 7), term)
        acc = _wb_band(_wb_rotl32(acc, 11) + add_c, 4294967295)
    end
    return acc
end

local function _wb_wmask(w, idx)
    local u = _wb_band(w, 4294967295)
    local r = ((idx * 7) + 3) % 31 + 1
    local rot = _wb_rotl32(u, r)
    local m = _wb_band(idx * 40503 + 17881, 65535)
    local mul = _wb_band(_wb_band(u, 65535) * m, 4294967295)
    return _wb_bxor(rot, mul)
end

{probe_exec_luau}
{witness_post_luau}

local _wb_inv_alpha = {{}}
local _wb_inv_sbox = {{}}
do
    local _bw = {boot_words_luau}
    local _bs = {bs_init_expr}
    local _seen_s = {{}}
    local _scnt = 0
    local _acnt = 0
    local _bi = 0
    repeat
        if _bi >= 341 then
            break
        end
        local _wi = _wb_rshift(_bi, 2) + 1
        local _sh = _wb_band(_bi, 3) * 8
        local _uw = {bw_word_expr}
        local _ct = _wb_band(_wb_rshift(_uw, _sh), 255)
        local _ux = _wb_bxor(_ct, _wb_band(_bi * 29 + 11, 255))
        local _sw = (_ux - _bs) % 256
        local _pt = _wb_bor(_wb_rshift(_sw, 4), _wb_band(_wb_lshift(_sw, 4), 240))
        _bs = (_bs * {cspec.boot_table_mult} + {cspec.boot_table_add} + _ct) % 256
        if _bi < 85 then
            if _wb_inv_alpha[_pt] == nil then _acnt += 1 end
            _wb_inv_alpha[_pt] = _bi
        else
            if not _seen_s[_pt] then
                _seen_s[_pt] = true
                _scnt += 1
            end
            _wb_inv_sbox[_bi - 85] = _pt
        end
        _bi += 1
    until _bi >= 341
    for _wi = 1, #_bw do
        _bw[_wi] = nil
    end
    if _wb_boot_taint ~= 0 or _acnt ~= 85 or _scnt ~= 256 then
        _wb_poison = 173
        _wb_poison_a = _wb_bor(_wb_band(_acnt * {pm_a}, 255), 1)
        _wb_poison_b = _wb_bor(_wb_band(_scnt * {pm_b}, 255), 1)
    elseif _wb_poison == 0 and _wb_type(_wb_cbit[1]) == _wb_str_fn and _wb_type(_wb_cbit[2]) == _wb_str_fn and _wb_type(_wb_cbit[3]) == _wb_str_fn and _wb_type(_wb_cbit[4]) == _wb_str_fn and _wb_type(_wb_cbit[5]) == _wb_str_fn then
        _wb_bxor = _wb_cbit[1]
        _wb_band = _wb_cbit[2]
        _wb_bor = _wb_cbit[3]
        _wb_lshift = _wb_cbit[4]
        _wb_rshift = _wb_cbit[5]
    end
    for _ci = 1, 5 do _wb_cbit[_ci] = nil end
    _wb_freeze_tbl(_wb_inv_alpha)
    _wb_freeze_tbl(_wb_inv_sbox)
end

local function _wb_kspine(x0, x1, x2, x3, ...)
    local y0 = _wb_band(x0, 4294967295)
    local y1 = _wb_band(x1, 4294967295)
    local y2 = _wb_bxor(y0, _wb_band(x2, 4294967295))
    local y3 = _wb_bxor(y1, _wb_band(x3, 4294967295))
    return y0, y1, y2, y3, _wb_bxor(y0, y1), _wb_bxor(y2, y3), ...
end

local function _wb_live_guard(salt16)
    local tag = _wb_band(_wb_band(salt16, 65535) * 17881 + 15217, 65535)
    if _wb_poison ~= 0 then
        return _wb_bxor(tag, 43981)
    end
    return tag
end

local function _wb_zz_dec(zz)
    local u = _wb_band(zz, 4294967295)
    local mag = _wb_rshift(u, 1)
    if _wb_band(u, 1) == 1 then
        return -mag - 1
    end
    return mag
end

local _wb_cell_seq = {cspec.cap_k0}
local _wb_cell_nil = {{}}

local function _wb_cell_set(cell, v)
    local kt = cell[1]
    local kp = cell[2]
    local m = cell[3]
    if v == nil then
        cell[kt] = 1
        cell[kp] = _wb_cell_nil
    elseif _wb_type(v) == _wb_str_bool then
        cell[kt] = 2
        cell[kp] = _wb_bxor(if v then 1 else 0, _wb_band(m, 1))
    elseif _wb_type(v) == _wb_str_num and v == v and _wb_floor(v) == v and v >= -1073741824 and v <= 1073741824 and not (v == 0 and (1 / v) < 0) then
        local bias = _wb_band(m, 65535) - 32768
        cell[kt] = 3
        cell[kp] = v + bias
    else
        cell[kt] = 4
        cell[kp] = v
    end
end

local function _wb_cell_new(init_v)
    _wb_cell_seq = _wb_band(_wb_cell_seq * 1664525 + 1013904223, 2147483647)
    local m = _wb_bxor(_wb_cell_seq, {cspec.cap_k1}, _wb_poison * 65793)
    local kt = 16 + _wb_band(m, 255)
    local kp = 280 + _wb_band(_wb_rshift(m, 8), 255)
    local c = {{ [1] = kt, [2] = kp, [3] = m }}
    _wb_cell_set(c, init_v)
    return c
end

local function _wb_cell_get(cell)
    local tg = cell[cell[1]]
    local py = cell[cell[2]]
    if tg == 1 then
        return nil
    elseif tg == 2 then
        return _wb_bxor(py, _wb_band(cell[3], 1)) == 1
    elseif tg == 3 then
        local bias = _wb_band(cell[3], 65535) - 32768
        return py - bias + _wb_poison
    end
    return py
end

local _wb_crc_tbl = {{}}
for ci = 0, 255 do
    local c = ci
    for _ = 1, 8 do
        if _wb_band(c, 1) == 1 then
            c = _wb_bxor(_wb_rshift(c, 1), {cspec.crc_poly})
        else
            c = _wb_rshift(c, 1)
        end
    end
    _wb_crc_tbl[ci] = c
end
_wb_freeze_tbl(_wb_crc_tbl)

local function _wb_crc32_arr(arr, start_i, end_i)
    local c = {cspec.crc_init}
    for idx = start_i, end_i do
        local b = arr[idx]
        local t_i = _wb_band(_wb_bxor(c, b), 255)
        c = _wb_bxor(_wb_rshift(c, 8), _wb_crc_tbl[t_i])
    end
    return _wb_bxor(c, {cspec.crc_xorout})
end

local function _wb_fnv32_arr(arr, start_i, end_i, init_v)
    local h = _wb_band(init_v, 4294967295)
    for idx = start_i, end_i do
        local x = _wb_bxor(h, arr[idx])
        local lo = _wb_band(x, 65535)
        local hi = _wb_rshift(x, 16)
        local p_lo = lo * {cspec.fnv_mult_lo & 0xFFFF}
        local p_hi = _wb_band(hi * {cspec.fnv_mult_lo & 0xFFFF} + lo * {cspec.fnv_shift_mix & 0xFFFF}, 65535)
        h = _wb_band(p_lo + p_hi * 65536, 4294967295)
    end
    return h
end

local function _wb_reassemble_shards(carriers, recipe, r_iv, r_mult, r_add, poison_v)
    local n_rec = #recipe
    local n_car = #carriers
    if n_rec == 0 or poison_v ~= 0 then
        for ci = 1, n_car + 8 do carriers[ci] = nil end
        for ri = 1, n_rec do recipe[ri] = nil end
        return _wb_buf_str({{}}, 0)
    end
    local parts = {{}}
    local rst = _wb_band(r_iv + poison_v * 257, 65535)
    local si = 1
    repeat
        if si > n_rec then
            break
        end
        rst = _wb_band(rst * r_mult + r_add + si * 41, 65535)
        local cidx = _wb_bxor(recipe[si], rst)
        parts[si] = carriers[cidx] or _wb_buf_str({{}}, 0)
        carriers[cidx] = nil
        recipe[si] = nil
        si += 1
        if _wb_band(rst, 0) ~= 0 then
            continue
        end
    until si > n_rec
    for ci = 1, n_car + 8 do
        carriers[ci] = nil
    end
    return _wb_str_join(parts, n_rec)
end

local function _wb_b85_dec(raw, w_init, w_mult)
    local out = {{}}
    local n_out = 0
    local cnt = 0
    local acc = 0
    local rlen = #raw
    local use_w = (w_init ~= nil and w_mult ~= nil)
    local w_st = if use_w then ((w_init + _wb_poison) % 85) else 0
    local wm = if use_w then ((w_mult % 84) + 1) else 1
    local d_idx = 0
    local idx = 1
    repeat
        if idx > rlen then
            break
        end
        local b = _wb_byte(raw, idx)
        idx += 1
        local raw_d = _wb_inv_alpha[b]
        if raw_d == nil then
            continue
        end
        local d = raw_d
        if use_w then
            local off = (d_idx * wm) % 85
            d = (raw_d - w_st - off) % 85
            w_st = (w_st * 3 + raw_d + 17) % 85
            d_idx += 1
        end
        acc = acc * 85 + d
        cnt += 1
        if cnt < 5 then
            continue
        end
        out[n_out + 1] = _wb_floor(acc / 16777216) % 256
        out[n_out + 2] = _wb_floor(acc / 65536) % 256
        out[n_out + 3] = _wb_floor(acc / 256) % 256
        out[n_out + 4] = acc % 256
        n_out += 4
        cnt = 0
        acc = 0
    until idx > rlen
    if cnt >= 2 then
        for _ = cnt + 1, 5 do
            acc = acc * 85 + 84
        end
        n_out += 1
        out[n_out] = _wb_floor(acc / 16777216) % 256
        if cnt >= 3 then
            n_out += 1
            out[n_out] = _wb_floor(acc / 65536) % 256
        end
        if cnt >= 4 then
            n_out += 1
            out[n_out] = _wb_floor(acc / 256) % 256
        end
    end
    return out
end

local function _wb_rolling_unmask(arr, mult_k, add_k, fall_k, fk1, fk2)
    local alen = #arr
    if alen < 2 then
        return {{}}
    end
    local st = (arr[1] + _wb_poison) % 256
    arr[1] = 0
    if st == 0 then
        st = fall_k
    end
    local eff_fk1 = _wb_bxor(fk1, _wb_band(_wb_poison, 15))
    local eff_fk2 = _wb_bxor(fk2, _wb_band(_wb_rshift(_wb_poison, 4), 15))
    local out = {{}}
    local dlen = alen - 1
    local idx = 1
    repeat
        if idx > dlen then
            break
        end
        if st == 0 then
            st = fall_k
        end
        local eb = arr[idx + 1]
        arr[idx + 1] = 0
        local fb = (eb - st) % 256
        local pos0 = idx - 1
        local L = _wb_rshift(fb, 4)
        local R = _wb_band(fb, 15)
        local r2 = (L * eff_fk2 + _wb_rshift(st, 4) + _wb_band(_wb_rshift(pos0, 4), 15)) % 16
        local pL = (R - r2) % 16
        local pR = L
        local r1 = (pL * eff_fk1 + _wb_band(st, 15) + _wb_band(pos0, 15)) % 16
        local oL = (pR - r1) % 16
        local oR = pL
        out[idx] = oL * 16 + oR
        st = (st * mult_k + add_k + eb) % 256
        idx += 1
        if _wb_band(_wb_mul32(_wb_bor(idx, 1), _wb_bor(idx, 1)), 7) ~= 1 then
            continue
        end
    until idx > dlen
    return out
end

local function _wb_sponge_perm(s0, s1, s2, s3, rc0, rc1, rc2, rc3)
    s0 = _wb_band(s0 + rc0, 4294967295)
    s1 = _wb_bxor(s1, _wb_rotl32(s0, 7))
    s2 = _wb_band(s2 + s1, 4294967295)
    s3 = _wb_bxor(s3, _wb_rotl32(s2, 13))
    s0 = _wb_band(s0 + s3, 4294967295)
    s1 = _wb_bxor(s1, _wb_rotl32(s0, 11))
    s2 = _wb_band(s2 + _wb_bxor(s1, rc1), 4294967295)
    s3 = _wb_bxor(s3, _wb_rotl32(s2, 19))
    s0 = _wb_band(s0 + _wb_bxor(s3, rc2), 4294967295)
    s1 = _wb_bxor(s1, _wb_rotl32(s0, 5))
    s2 = _wb_band(s2 + s1, 4294967295)
    s3 = _wb_bxor(_wb_rotl32(s2, 17), s3, rc3)
    return s0, s1, s2, s3
end

local function _wb_eff_pk(pk_lo, pk_hi, is_guardian)
    local k0, k1 = _wb_kspine(pk_lo, pk_hi, _wb_env_lo, _wb_env_hi)
    if is_guardian then
        return _wb_bor(k0, 1), _wb_bor(k1, 1)
    end
    if _wb_env_lo == 0 and _wb_env_hi == 0 then
        return _wb_bor(k0, 1), _wb_bor(k1, 1)
    end
    local s0, s1, s2, s3 = _wb_sponge_perm(
        k0,
        k1,
        _wb_band(_wb_env_lo, 4294967295),
        _wb_band(_wb_env_hi, 4294967295),
        {cspec.round_c0}, {cspec.round_c1}, {cspec.round_c2}, {cspec.round_c3}
    )
    local _, _, _, _, r_lo, r_hi = _wb_kspine(s0, s2, _wb_bxor(s0, s1), _wb_bxor(s2, s3))
    return _wb_bor(r_lo, 1), _wb_bor(r_hi, 1)
end

local function _wb_duplex_dec(ct_arr, nonce_v, dom_v, exp_tag, poison_v)
    local clen = #ct_arr
    local rc0, rc1, rc2, rc3 = {cspec.round_c0}, {cspec.round_c1}, {cspec.round_c2}, {cspec.round_c3}
    local s0 = _wb_bxor({cspec.k0}, nonce_v, poison_v)
    local s1 = _wb_bxor({cspec.k1}, dom_v)
    local s2 = _wb_bxor({cspec.k2}, _wb_mul32(clen, {cspec.duplex_len_mult}))
    local s3 = _wb_bxor({cspec.k3}, _wb_rotl32(_wb_bxor(nonce_v, dom_v), 15))
    s0, s1, s2, s3 = _wb_sponge_perm(s0, s1, s2, s3, rc0, rc1, rc2, rc3)
    local out = {{}}
    local idx = 1
    repeat
        if idx > clen then
            break
        end
        local i0 = idx - 1
        local lane = _wb_band(i0, 3)
        if lane == 0 then
            s0, s1, s2, s3 = _wb_sponge_perm(s0, s1, s2, s3, rc0, rc1, rc2, rc3)
        end
        local ksw = if lane < 2 then _wb_bxor(s0, s2) else _wb_bxor(s1, s3)
        local sh = _wb_band(lane, 1) * 16 + _wb_band(_wb_rshift(i0, 2), 1) * 8
        local ksb = _wb_band(_wb_rshift(ksw, sh), 255)
        local rot = _wb_band(_wb_rshift(s3, _wb_band(lane * 5, 24)) + i0, 7)
        local ct = ct_arr[idx]
        ct_arr[idx] = 0
        local unx = _wb_bxor(ct, _wb_band(_wb_rshift(s1, lane * 8), 255))
        local unrot = _wb_rotr8(unx, rot)
        local sub = (unrot - ksb) % 256
        local pt = _wb_inv_sbox[sub]
        out[idx] = pt
        local abs1 = _wb_lshift(ct, _wb_band(lane * 8, 24))
        local abs2 = _wb_lshift(_wb_bxor(pt, ksb), _wb_band((lane + 1) * 8, 24))
        s0 = _wb_bxor(s0, _wb_bor(abs1, abs2))
        s2 = _wb_band(s2 + ct + i0 + 1, 4294967295)
        idx += 1
        if _wb_band(s0, 0) ~= 0 then
            continue
        end
    until idx > clen
    s0 = _wb_bxor(s0, 2147483649)
    s0, s1, s2, s3 = _wb_sponge_perm(s0, s1, s2, s3, rc0, rc1, rc2, rc3)
    s0, s1, s2, s3 = _wb_sponge_perm(s0, s1, s2, s3, rc2, rc3, rc0, rc1)
    local tag = _wb_bxor(s0, s1, s2, s3)
    local tdiff = _wb_bxor(tag, exp_tag)
    return out, tdiff
end

local function _wb_verify_meta(bytes, exp_epoch, exp_feat, exp_topo, exp_ufold)
    if #bytes < 24 then
        return 193
    end
    if _wb_magic_tag(bytes[1], bytes[2], bytes[3], bytes[4], {meta_tag_seed}) ~= {exp_meta_mtag} then
        return 211
    end
    local w = {{}}
    for wi = 0, 3 do
        local o = 5 + wi * 4
        w[wi + 1] = bytes[o] + bytes[o + 1] * 256 + bytes[o + 2] * 65536 + bytes[o + 3] * 16777216
    end
    local hmac = bytes[21] + bytes[22] * 256 + bytes[23] * 65536 + bytes[24] * 16777216
    local acc = {cspec.meta_mac_seed}
    for mi = 1, 4 do
        acc = _wb_bxor(_wb_rotl32(acc, 5), _wb_band(bytes[mi] * 17881 + 27, 4294967295))
    end
    for wi = 1, 4 do
        local v = w[wi]
        local lo = _wb_band(v, 65535)
        local hi = _wb_rshift(v, 16)
        acc = _wb_band(_wb_rotl32(acc, 7) + lo * {cspec.const_mac_c1} + hi * {cspec.const_mac_c2}, 4294967295)
    end
    if acc ~= hmac then
        return 223
    end
    local unp = {{}}
    unp[{cspec.meta_perm[0] + 1}] = w[1]
    unp[{cspec.meta_perm[1] + 1}] = w[2]
    unp[{cspec.meta_perm[2] + 1}] = w[3]
    unp[{cspec.meta_perm[3] + 1}] = w[4]
    if unp[1] ~= exp_epoch or unp[2] ~= exp_feat or unp[3] ~= exp_topo or unp[4] ~= exp_ufold then
        return 229
    end
    return 0
end

local function _wb_derive_pk(root_sec, pid, psalt, poison_v)
    local s = _wb_bxor(root_sec, psalt, _wb_band((pid + 1) * {cspec.proto_derive_c1}, 4294967295), poison_v)
    local x = _wb_rotl32(s, {cspec.proto_derive_rot1})
    local lo = _wb_bxor(_wb_band(x + _wb_band(psalt, 65535) * {cspec.proto_derive_c2} + (pid + 5) * {cspec.proto_derive_c1}, 4294967295), s)
    local y = _wb_rotl32(_wb_bxor(lo, psalt), {cspec.proto_derive_rot2})
    local hi = _wb_bxor(_wb_band(y + _wb_rshift(psalt, 16) * {cspec.proto_derive_c1} + (pid + 11) * {cspec.proto_derive_c2}, 4294967295), x)
    local k_lo, k_hi = _wb_kspine(lo, hi, s, x)
    return _wb_bor(k_lo, 1), _wb_bor(k_hi, 1)
end

local function _wb_dec_const_env(ct_arr, pid, kidx, pk_lo, pk_hi, exp_mac)
    local clen = #ct_arr
    local st = _wb_bxor(pk_lo, _wb_band((pid + 3) * {cspec.const_mac_c1}, 4294967295), _wb_band((kidx + 7) * {cspec.const_mac_c2}, 4294967295))
    local fb = _wb_band(_wb_rshift(pk_hi, 3), 255)
    local out = {{}}
    local m_acc = _wb_bxor(_wb_band(pk_lo, 65535), _wb_band((pid + 1) * {cspec.const_mac_c1}, 4294967295), _wb_band((kidx + 1) * {cspec.const_mac_c2}, 4294967295), _wb_band(clen * 257, 4294967295))
    local idx = 1
    repeat
        if idx > clen then
            break
        end
        local i0 = idx - 1
        st = _wb_band(_wb_rotl32(st, 7) + (i0 + 1) * {cspec.const_mac_c2} + fb, 4294967295)
        local ks = _wb_band(_wb_bxor(_wb_rshift(st, _wb_band(i0, 3) * 8), _wb_rshift(st, 11)), 255)
        local rot = _wb_band(_wb_rshift(st, 19) + i0, 7)
        local ct = ct_arr[idx]
        local unfb = (ct - fb) % 256
        local unrot = _wb_rotr8(unfb, rot)
        local sb = _wb_bxor(unrot, ks)
        local pt = _wb_inv_sbox[sb]
        out[idx] = pt
        fb = _wb_band(_wb_bxor(fb, ct, _wb_band(i0 * 13 + 5, 255)), 255)
        local step = _wb_band((pt + 1) * {cspec.const_mac_c1} + (i0 + 1) * {cspec.const_mac_c2}, 4294967295)
        m_acc = _wb_bxor(_wb_rotl32(m_acc, 5), step)
        idx += 1
    until idx > clen
    return out, (m_acc == exp_mac)
end

local function _wb_dec_guard_digest(pairs_arr, n_pairs, seed_v)
    local acc = seed_v
    for idx = 1, n_pairs do
        local p = pairs_arr[idx]
        local term = _wb_band((p[1] + 3) * {cspec.const_mac_c1} + (p[2] + 7) * {cspec.const_mac_c2} + idx * 257, 4294967295)
        acc = _wb_bxor(_wb_rotl32(acc, 5), term)
    end
    return acc
end
"""

    @classmethod
    def generate_luau_bridge(
        cls,
        plan: ModuleAssignmentPlan,
        entry_func_id: int,
        layout: OpaqueRuntimeLayout,
        expect_guardians: bool = True,
        has_vma: bool = True,
    ) -> str:
        t_tag = layout.tuple_tag_key
        t_len = layout.tuple_len_key
        pa = layout.proto_a_keys
        pb = layout.proto_b_keys
        pa_upv = pa[4]
        pb_upv = pb[6]

        cspec = layout.cipher_spec or WraithCipherSpec.from_seed(b"WRAITH_DEFAULT_SPEC")
        entry_cap = encode_proto_capability(entry_func_id, cspec.cap_k0, cspec.cap_k1)
        cap_a0 = encode_proto_capability(GUARDIAN_PROTO_A0, cspec.cap_k0, cspec.cap_k1)
        cap_b1 = encode_proto_capability(GUARDIAN_PROTO_B1, cspec.cap_k0, cspec.cap_k1)
        cap_a2 = encode_proto_capability(GUARDIAN_PROTO_A2, cspec.cap_k0, cspec.cap_k1)
        cap_b3 = encode_proto_capability(GUARDIAN_PROTO_B3, cspec.cap_k0, cspec.cap_k1)

        if has_vma:
            vma_lookup_block = (
                f"local proto_a = vma_get_proto(cap_id)\n"
                f"    if proto_a then\n"
                f"        local eff_lo, eff_hi = _wb_eff_pk(proto_a[{pa[11]}], proto_a[{pa[12]}], proto_a[{pa[16]}])\n"
                f"        local bound = _wb_bind_upvals(proto_a[{pa_upv}], eff_lo, eff_hi, parent_slots, parent_cells, parent_upvals, slot_bias)\n"
                f"        return function(...)\n"
                f"            return vma_execute(proto_a, bound, H_ENV, Bridge, ...)\n"
                f"        end\n"
                f"    end\n"
                f"    "
            )
            vma_decode_call = "vma_decode_blob(WB1A_B85)"
        else:
            vma_lookup_block = ""
            vma_decode_call = ""

        guardian_boot = ""
        if expect_guardians:
            if has_vma:
                guardian_boot = f"""
if vma_has_proto({cap_a2}) and vma_has_proto({cap_a0}) and vmb_has_proto({cap_b1}) and vmb_has_proto({cap_b3}) then
    local _ga2 = Bridge[3]({cap_a2}, {{}}, {{}}, {{}}, 0)
    local _ga0 = Bridge[3]({cap_a0}, {{}}, {{}}, {{}}, 0)
    local _gb1 = Bridge[3]({cap_b1}, {{}}, {{}}, {{}}, 0)
    local _gb3 = Bridge[3]({cap_b3}, {{}}, {{}}, {{}}, 0)
    local _ok_g, _wlo, _whi = _wb_pcall(_ga2, _ga0, _gb1, _gb3)
    VMA_PROTOS[{cap_a0}] = nil
    VMA_PROTOS[{cap_a2}] = nil
    VMB_PROTOS[{cap_b1}] = nil
    VMB_PROTOS[{cap_b3}] = nil
    if _ok_g and _wb_type(_wlo) == _wb_str_num and _wb_type(_whi) == _wb_str_num and (_wlo ~= 0 or _whi ~= 0) then
        _wb_env_lo = _wb_band(_wlo, 4294967295)
        _wb_env_hi = _wb_band(_whi, 4294967295)
    end
end
"""
            else:
                guardian_boot = f"""
if vmb_has_proto({cap_b1}) and vmb_has_proto({cap_b3}) then
    local _gb1 = Bridge[3]({cap_b1}, {{}}, {{}}, {{}}, 0)
    local _gb3 = Bridge[3]({cap_b3}, {{}}, {{}}, {{}}, 0)
    local _ok_g, _wlo, _whi = _wb_pcall(_gb3, _gb1)
    VMB_PROTOS[{cap_b1}] = nil
    VMB_PROTOS[{cap_b3}] = nil
    if _ok_g and _wb_type(_wlo) == _wb_str_num and _wb_type(_whi) == _wb_str_num and (_wlo ~= 0 or _whi ~= 0) then
        _wb_env_lo = _wb_band(_wlo, 4294967295)
        _wb_env_hi = _wb_band(_whi, 4294967295)
    end
end
"""

        entry_seq = (
            f"local entry_closure = Bridge[3]({entry_cap}, {{}}, {{}}, {{}}, 0)\n"
            "return entry_closure(...)"
        )
        if layout.entry_style == 1:
            entry_seq = (
                f"local entry_pack = {{ [false] = Bridge[3], [true] = {entry_cap} }}\n"
                "local entry_closure = entry_pack[false](entry_pack[true], {}, {}, {}, 0)\n"
                "return entry_closure(...)"
            )
        elif layout.entry_style == 2:
            entry_seq = (
                f"local entry_fn = function(...) return Bridge[3]({entry_cap}, {{}}, {{}}, {{}}, 0)(...) end\n"
                "return entry_fn(...)"
            )
        elif layout.entry_style == 3:
            entry_seq = (
                f"local entry_arr = _wb_pack(Bridge[3], {entry_cap}, {{}}, {{}}, {{}}, 0)\n"
                "return entry_arr[1](entry_arr[2], entry_arr[3], entry_arr[4], entry_arr[5], entry_arr[6])(...)"
            )

        return f"""
local H_ENV = (_wb_type(_wb_getfenv) == _wb_str_fn and _wb_getfenv()) or _ENV or _G
if _wb_poison ~= 0 then
    local _sink_fn = function() end
    H_ENV = _wb_setmt({{}}, {{ [_wb_str_idx] = function() return _sink_fn end, [_wb_str_nidx] = _sink_fn }})
end

local Bridge = {{}}

Bridge[1] = function(R, arg_regs, num_args, last_is_multret, r_bias, cd_mask)
    if num_args == 0 then
        return {{}}, 0
    end
    local rb = r_bias or 0
    local cm = cd_mask or 0
    local out = {{}}
    local limit = if last_is_multret then (num_args - 1) else num_args
    for i = 1, limit do
        local ar = if cm ~= 0 then _wb_bxor(arg_regs[i], _wb_band(cm + i * 31, 65535)) else arg_regs[i]
        out[i] = R[rb + ar]
    end
    local total = limit
    if last_is_multret then
        local last_ar = if cm ~= 0 then _wb_bxor(arg_regs[num_args], _wb_band(cm + num_args * 31, 65535)) else arg_regs[num_args]
        local last_val = R[rb + last_ar]
        if _wb_type(last_val) == _wb_str_tbl and last_val[{t_tag}] then
            local tn = last_val[{t_len}]
            for ti = 1, tn do
                total += 1
                out[total] = last_val[ti]
            end
        else
            total += 1
            out[total] = last_val
        end
    end
    return out, total
end

Bridge[2] = function(S, base, num_args, last_is_multret)
    if num_args == 0 then
        return {{}}, 0
    end
    local out = {{}}
    local limit = if last_is_multret then (num_args - 1) else num_args
    for i = 1, limit do
        out[i] = S[base + i]
        S[base + i] = nil
    end
    local total = limit
    if last_is_multret then
        local last_val = S[base + num_args]
        S[base + num_args] = nil
        if _wb_type(last_val) == _wb_str_tbl and last_val[{t_tag}] then
            local tn = last_val[{t_len}]
            for ti = 1, tn do
                total += 1
                out[total] = last_val[ti]
            end
        else
            total += 1
            out[total] = last_val
        end
    end
    return out, total
end

Bridge[4] = function(r0, r1, r2)
    if _wb_type(r0) == _wb_str_fn then
        return r0, r1, r2
    end
    local mt = _wb_getmt(r0)
    if _wb_type(mt) == _wb_str_tbl then
        local it_fn = mt[_wb_str_iter]
        if _wb_type(it_fn) == _wb_str_fn then
            return it_fn(r0)
        end
        if _wb_type(mt[_wb_str_call]) == _wb_str_fn then
            return r0, r1, r2
        end
    end
    if _wb_type(r0) == _wb_str_tbl then
        return _wb_next, r0, nil
    end
    return r0, r1, r2
end

local function _wb_bind_upvals(udescs, eff_lo, eff_hi, parent_slots, parent_cells, parent_upvals, slot_bias)
    local bound = {{}}
    local sb = slot_bias or 0
    for i = 1, #udescs do
        local enc_u = udescs[i]
        local u_idx = i - 1
        local pad = _wb_band(_wb_bxor(_wb_rotl32(eff_lo, _wb_band(u_idx, 15) + 1), eff_hi, _wb_band((u_idx + 1) * 73244475, 4294967295)), 16777215)
        local raw = _wb_bxor(enc_u, pad)
        local ps = _wb_band(_wb_rshift(raw, 1), 65535)
        if _wb_band(raw, 1) == 1 then
            local idx = sb + ps
            local c = parent_cells[idx]
            if not c then
                c = _wb_cell_new(parent_slots[idx])
                parent_cells[idx] = c
            end
            bound[i] = c
        else
            bound[i] = parent_upvals[ps + 1]
        end
    end
    return bound
end

Bridge[3] = function(cap_id, parent_slots, parent_cells, parent_upvals, slot_bias)
    {vma_lookup_block}local proto_b = vmb_get_proto(cap_id)
    if proto_b then
        local eff_lo, eff_hi = _wb_eff_pk(proto_b[{pb[11]}], proto_b[{pb[12]}], proto_b[{pb[16]}])
        local bound = _wb_bind_upvals(proto_b[{pb_upv}], eff_lo, eff_hi, parent_slots, parent_cells, parent_upvals, slot_bias)
        return function(...)
            return vmb_execute(proto_b, bound, H_ENV, Bridge, ...)
        end
    end
    local proto_n = NATIVE_PROTOS[cap_id]
    if proto_n then
        local eff_lo, eff_hi = _wb_eff_pk(proto_n[3], proto_n[4], false)
        local bound = _wb_bind_upvals(proto_n[1], eff_lo, eff_hi, parent_slots, parent_cells, parent_upvals, slot_bias)
        local nfn = proto_n[2]
        return function(...)
            return nfn(bound, H_ENV, Bridge, ...)
        end
    end
    return function() end
end
_wb_freeze_tbl(Bridge)

{vma_decode_call}
vmb_decode_blob(WB1B_B85)
{guardian_boot}
{entry_seq}
"""
