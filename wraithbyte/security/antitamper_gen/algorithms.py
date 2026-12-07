from __future__ import annotations

import math
from typing import TYPE_CHECKING

from wraithbyte.security.antitamper_gen.models import (
    DigestEngineFamily,
    FailureResponseMode,
    FingerprintAlgorithm,
    StateLayoutStrategy,
)
from wraithbyte.security.antitamper_gen.naming_constants import (
    PolymorphicConstantSynthesizer,
    PolymorphicIdentifierSynthesizer,
)
from wraithbyte.security.crypto import mul32, rotl32

if TYPE_CHECKING:
    from wraithbyte.diversification import WraithDRBG


_MOD24_PRIMES: tuple[int, ...] = (
    8388593, 9437179, 10485751, 11534329, 12582917,
    13631477, 14680063, 15728629, 16252913, 16777213,
)

_ODD_32_PRIMES: tuple[int, ...] = (
    0x6B8D3A1F, 0x93E547B3, 0xA7C1D95B, 0x4F2E8B7D,
    0xD39A51C7, 0x7E4B9329, 0xB562C8E3, 0x5D17F4A9,
)

_CRC_POLYS_32: tuple[int, ...] = (
    0x82F63B79, 0xEB31D82F, 0xD5828281, 0xA833982B,
    0xB71DC105, 0x992C1A4D, 0xC96C5795, 0xBA0DC66B,
)


def derive_fingerprint_params(drbg: "WraithDRBG", algo: FingerprintAlgorithm) -> tuple[int, ...]:
    if algo == FingerprintAlgorithm.DUAL_LANE_MOD52:
        p0 = _MOD24_PRIMES[drbg.rand_range(0, len(_MOD24_PRIMES) - 1)]
        p1 = _MOD24_PRIMES[drbg.rand_range(0, len(_MOD24_PRIMES) - 1)]
        if p1 == p0:
            p1 = _MOD24_PRIMES[( _MOD24_PRIMES.index(p0) + 3 ) % len(_MOD24_PRIMES)]
        m0 = drbg.rand_range(131, 3999) | 1
        m1 = drbg.rand_range(131, 3999) | 1
        s0 = drbg.rand_range(10007, p0 - 100)
        s1 = drbg.rand_range(10007, p1 - 100)
        cfold = _ODD_32_PRIMES[drbg.rand_range(0, len(_ODD_32_PRIMES) - 1)]
        rot = drbg.rand_range(5, 27)
        return (p0, p1, m0, m1, s0, s1, cfold, rot)

    if algo == FingerprintAlgorithm.FNV1A_ROT_MIX:
        seed0 = drbg.rand_range(0x1020304, 0x7FFFFFFF) | 1
        fnv_p = _ODD_32_PRIMES[drbg.rand_range(0, len(_ODD_32_PRIMES) - 1)]
        fin_p = _ODD_32_PRIMES[drbg.rand_range(0, len(_ODD_32_PRIMES) - 1)]
        rot1 = drbg.rand_range(3, 19)
        r_step = drbg.rand_range(5, 61) | 1
        c_tag = drbg.rand_range(257, 65521) | 1
        return (seed0, fnv_p, fin_p, rot1, r_step, c_tag)

    if algo == FingerprintAlgorithm.SIP_ARX_ROUND:
        s0 = drbg.rand_range(0x01010101, 0x7FFFFFFF) | 1
        s1 = drbg.rand_range(0x01010101, 0x7FFFFFFF) | 1
        r1 = drbg.rand_range(5, 15)
        r2 = drbg.rand_range(17, 27)
        cmul = drbg.rand_range(0x101, 0x7FFF) | 1
        cstep = drbg.rand_range(0x111, 0x7FFF) | 1
        return (s0, s1, r1, r2, cmul, cstep)

    if algo == FingerprintAlgorithm.MURMUR_BMX32:
        seed0 = drbg.rand_range(0x100001, 0x7FFFFFFF) | 1
        c1 = _ODD_32_PRIMES[drbg.rand_range(0, len(_ODD_32_PRIMES) - 1)]
        c2 = _ODD_32_PRIMES[drbg.rand_range(0, len(_ODD_32_PRIMES) - 1)]
        r1 = drbg.rand_range(7, 19)
        r2 = drbg.rand_range(9, 23)
        cadd = drbg.rand_range(0x10001, 0x3FFFFFFF) | 1
        return (seed0, c1, c2, r1, r2, cadd)

    if algo == FingerprintAlgorithm.GALOIS_LFSR_CRC:
        seed0 = drbg.rand_range(0x11111111, 0x7FFFFFFF) | 1
        poly = _CRC_POLYS_32[drbg.rand_range(0, len(_CRC_POLYS_32) - 1)] ^ ((drbg.rand_range(0, 255) << 1) | 1)
        poly = (poly | 0x80000001) & 0xFFFFFFFF
        xor_out = drbg.rand_range(0x01020304, 0x7FFFFFFF)
        return (seed0, poly, xor_out)

    seed0 = drbg.rand_range(0x01020304, 0x7FFFFFFF) | 1
    fm1 = drbg.rand_range(131, 4093) | 1
    fm2 = drbg.rand_range(257, 8191) | 1
    cout = _ODD_32_PRIMES[drbg.rand_range(0, len(_ODD_32_PRIMES) - 1)]
    return (seed0, fm1, fm2, cout)


def canonicalize_value_py(value: object) -> tuple[int, list[int]]:
    if isinstance(value, bool):
        return 4, [1 if value else 0]
    if isinstance(value, str):
        return 1, [ord(ch) & 0xFF for ch in value]
    if isinstance(value, (int, float)):
        fv = float(value)
        if fv == 0.0:
            fv = 0.0
        tag = 3 if fv < 0.0 else 2
        absv = -fv if fv < 0.0 else fv
        mag = int(math.floor(absv))
        frac = int(math.floor((absv - mag) * 65536.0)) & 0xFFFF
        mag32 = mag & 0xFFFFFFFF
        bs = [
            mag32 & 0xFF,
            (mag32 >> 8) & 0xFF,
            (mag32 >> 16) & 0xFF,
            (mag32 >> 24) & 0xFF,
            frac & 0xFF,
            (frac >> 8) & 0xFF,
        ]
        return tag, bs
    if value is None:
        return 5, [0]
    return 5, [7]


def eval_fingerprint_py(algo: FingerprintAlgorithm, params: tuple[int, ...], value: object) -> int:
    tag, bs = canonicalize_value_py(value)
    n = len(bs)

    if algo == FingerprintAlgorithm.DUAL_LANE_MOD52:
        p0, p1, m0, m1, s0_init, s1_init, cfold, rot = params
        s0 = (s0_init + tag * 997 + n * 31) % p0
        s1 = (s1_init + tag * 1999 + n * 53) % p1
        for idx0, b in enumerate(bs):
            idx = idx0 + 1
            s0 = (s0 * m0 + b + idx * 17) % p0
            s1 = (s1 * m1 + b * 3 + idx) % p1
        return (rotl32(s0, rot) ^ mul32(s1, cfold)) & 0xFFFFFFFF

    if algo == FingerprintAlgorithm.FNV1A_ROT_MIX:
        seed0, fnv_p, fin_p, rot1, r_step, c_tag = params
        acc = (seed0 ^ ((tag * c_tag + n * 257) & 0xFFFFFFFF)) & 0xFFFFFFFF
        for idx0, b in enumerate(bs):
            idx = idx0 + 1
            acc = mul32((acc ^ ((b + idx * r_step) & 0xFFFFFFFF)) & 0xFFFFFFFF, fnv_p)
            acc = rotl32(acc, rot1)
        acc = (acc ^ (acc >> 15)) & 0xFFFFFFFF
        acc = mul32(acc, fin_p)
        acc = (acc ^ (acc >> 13)) & 0xFFFFFFFF
        return acc

    if algo == FingerprintAlgorithm.SIP_ARX_ROUND:
        s0, s1, r1, r2, cmul, cstep = params
        v0 = (s0 ^ ((tag * 0x9E37 + n) & 0xFFFFFFFF)) & 0xFFFFFFFF
        v1 = (s1 ^ ((n * 0x517C + tag) & 0xFFFFFFFF)) & 0xFFFFFFFF
        for idx0, b in enumerate(bs):
            idx = idx0 + 1
            m = (b * cmul + idx * cstep) & 0xFFFFFFFF
            v1 = (v1 ^ m) & 0xFFFFFFFF
            v0 = (v0 + v1) & 0xFFFFFFFF
            v1 = (rotl32(v1, r1) ^ v0) & 0xFFFFFFFF
            v0 = rotl32(v0, 16)
            v0 = (v0 + v1) & 0xFFFFFFFF
            v1 = (rotl32(v1, r2) ^ v0) & 0xFFFFFFFF
            v0 = (v0 ^ m) & 0xFFFFFFFF
        v0 = (v0 + v1 + 255) & 0xFFFFFFFF
        v1 = (rotl32(v1, r1) ^ v0) & 0xFFFFFFFF
        return (v0 ^ v1) & 0xFFFFFFFF

    if algo == FingerprintAlgorithm.MURMUR_BMX32:
        seed0, c1, c2, r1, r2, cadd = params
        h = (seed0 ^ ((tag * 4099 + n * 131) & 0xFFFFFFFF)) & 0xFFFFFFFF
        idx = 1
        while idx <= n:
            b0 = bs[idx - 1]
            b1 = bs[idx] if idx < n else 0x80
            pair_w = (b0 + b1 * 256 + idx * 257) & 0xFFFFFFFF
            k = mul32(pair_w, c1)
            k = mul32(rotl32(k, r1), c2)
            h = (rotl32((h ^ k) & 0xFFFFFFFF, r2) * 5 + cadd) & 0xFFFFFFFF
            idx += 2
        h = (h ^ (h >> 16)) & 0xFFFFFFFF
        h = mul32(h, c1)
        h = (h ^ (h >> 13)) & 0xFFFFFFFF
        return h

    if algo == FingerprintAlgorithm.GALOIS_LFSR_CRC:
        seed0, poly, xor_out = params
        reg = (seed0 ^ ((tag * 65537 + n * 17) & 0xFFFFFFFF)) & 0xFFFFFFFF
        for b in bs:
            reg = (reg ^ b) & 0xFFFFFFFF
            for _ in range(8):
                if (reg & 1) == 1:
                    reg = ((reg >> 1) ^ poly) & 0xFFFFFFFF
                else:
                    reg = (reg >> 1) & 0xFFFFFFFF
        return (reg ^ xor_out) & 0xFFFFFFFF

    seed0, fm1, fm2, cout = params
    st = (seed0 ^ ((tag * 8191 + n * 293) & 0xFFFFFFFF)) & 0xFFFFFFFF
    left = (st >> 16) & 0xFFFF
    right = st & 0xFFFF
    for idx0, b in enumerate(bs):
        idx = idx0 + 1
        for rnd in range(1, 4):
            prod = (right * fm1 + b * fm2 + idx * 29 + rnd * 113) & 0xFFFFFFFF
            fval = (prod ^ (prod >> 7)) & 0xFFFF
            left, right = right, (left ^ fval) & 0xFFFF
    merged = ((left << 16) | right) & 0xFFFFFFFF
    return mul32(merged, cout)


def emit_fingerprint_function_luau(
    fn_name: str,
    algo: FingerprintAlgorithm,
    params: tuple[int, ...],
    ident: PolymorphicIdentifierSynthesizer,
    const: PolymorphicConstantSynthesizer,
) -> str:
    v_val = ident.fresh("val")
    v_tp = ident.fresh("tp")
    v_tag = ident.fresh("tg")
    v_bs = ident.fresh("bs")
    v_n = ident.fresh("nn")
    v_i = ident.fresh("ii")
    v_abs = ident.fresh("ab")
    v_mag = ident.fresh("mg")
    v_fr = ident.fresh("fr")
    v_m32 = ident.fresh("m3")

    canon_prelude = (
        f"    local {v_tp} = _wb_type({v_val})\n"
        f"    local {v_tag} = 5\n"
        f"    local {v_bs} = {{}}\n"
        f"    local {v_n} = 0\n"
        f"    if {v_tp} == _wb_str_bool then\n"
        f"        {v_tag} = 4\n"
        f"        {v_bs}[1] = if {v_val} then 1 else 0\n"
        f"        {v_n} = 1\n"
        f"    elseif {v_tp} == _wb_type(_wb_str_num) then\n"
        f"        {v_tag} = 1\n"
        f"        {v_n} = #{v_val}\n"
        f"        for {v_i} = 1, {v_n} do\n"
        f"            {v_bs}[{v_i}] = _wb_byte({v_val}, {v_i})\n"
        f"        end\n"
        f"    elseif {v_tp} == _wb_str_num then\n"
        f"        if {v_val} == 0 then {v_val} = 0 end\n"
        f"        {v_tag} = if {v_val} < 0 then 3 else 2\n"
        f"        local {v_abs} = if {v_val} < 0 then -{v_val} else {v_val}\n"
        f"        local {v_mag} = _wb_floor({v_abs})\n"
        f"        local {v_fr} = _wb_band(_wb_floor(({v_abs} - {v_mag}) * 65536), 65535)\n"
        f"        local {v_m32} = _wb_band({v_mag}, 4294967295)\n"
        f"        {v_bs}[1] = _wb_band({v_m32}, 255)\n"
        f"        {v_bs}[2] = _wb_band(_wb_rshift({v_m32}, 8), 255)\n"
        f"        {v_bs}[3] = _wb_band(_wb_rshift({v_m32}, 16), 255)\n"
        f"        {v_bs}[4] = _wb_band(_wb_rshift({v_m32}, 24), 255)\n"
        f"        {v_bs}[5] = _wb_band({v_fr}, 255)\n"
        f"        {v_bs}[6] = _wb_band(_wb_rshift({v_fr}, 8), 255)\n"
        f"        {v_n} = 6\n"
        f"    else\n"
        f"        {v_bs}[1] = if {v_val} == nil then 0 else 7\n"
        f"        {v_n} = 1\n"
        f"    end\n"
    )

    if algo == FingerprintAlgorithm.DUAL_LANE_MOD52:
        p0, p1, m0, m1, s0_init, s1_init, cfold, rot = params
        vs0 = ident.fresh("s0")
        vs1 = ident.fresh("s1")
        vb = ident.fresh("bb")
        body = (
            f"    local {vs0} = ({const.emit_u32(s0_init)} + {v_tag} * 997 + {v_n} * 31) % {p0}\n"
            f"    local {vs1} = ({const.emit_u32(s1_init)} + {v_tag} * 1999 + {v_n} * 53) % {p1}\n"
            f"    for {v_i} = 1, {v_n} do\n"
            f"        local {vb} = {v_bs}[{v_i}]\n"
            f"        {vs0} = ({vs0} * {m0} + {vb} + {v_i} * 17) % {p0}\n"
            f"        {vs1} = ({vs1} * {m1} + {vb} * 3 + {v_i}) % {p1}\n"
            f"    end\n"
            f"    return _wb_bxor(_wb_rotl32({vs0}, {rot}), _wb_mul32({vs1}, {const.emit_u32(cfold)}))\n"
        )
    elif algo == FingerprintAlgorithm.FNV1A_ROT_MIX:
        seed0, fnv_p, fin_p, rot1, r_step, c_tag = params
        vacc = ident.fresh("ac")
        body = (
            f"    local {vacc} = _wb_bxor({const.emit_u32(seed0)}, _wb_band({v_tag} * {c_tag} + {v_n} * 257, 4294967295))\n"
            f"    for {v_i} = 1, {v_n} do\n"
            f"        {vacc} = _wb_mul32(_wb_bxor({vacc}, _wb_band({v_bs}[{v_i}] + {v_i} * {r_step}, 4294967295)), {const.emit_u32(fnv_p)})\n"
            f"        {vacc} = _wb_rotl32({vacc}, {rot1})\n"
            f"    end\n"
            f"    {vacc} = _wb_bxor({vacc}, _wb_rshift({vacc}, 15))\n"
            f"    {vacc} = _wb_mul32({vacc}, {const.emit_u32(fin_p)})\n"
            f"    return _wb_bxor({vacc}, _wb_rshift({vacc}, 13))\n"
        )
    elif algo == FingerprintAlgorithm.SIP_ARX_ROUND:
        s0, s1, r1, r2, cmul, cstep = params
        vv0 = ident.fresh("v0")
        vv1 = ident.fresh("v1")
        vm = ident.fresh("mm")
        body = (
            f"    local {vv0} = _wb_bxor({const.emit_u32(s0)}, _wb_band({v_tag} * 40503 + {v_n}, 4294967295))\n"
            f"    local {vv1} = _wb_bxor({const.emit_u32(s1)}, _wb_band({v_n} * 20860 + {v_tag}, 4294967295))\n"
            f"    for {v_i} = 1, {v_n} do\n"
            f"        local {vm} = _wb_band({v_bs}[{v_i}] * {cmul} + {v_i} * {cstep}, 4294967295)\n"
            f"        {vv1} = _wb_bxor({vv1}, {vm})\n"
            f"        {vv0} = _wb_band({vv0} + {vv1}, 4294967295)\n"
            f"        {vv1} = _wb_bxor(_wb_rotl32({vv1}, {r1}), {vv0})\n"
            f"        {vv0} = _wb_rotl32({vv0}, 16)\n"
            f"        {vv0} = _wb_band({vv0} + {vv1}, 4294967295)\n"
            f"        {vv1} = _wb_bxor(_wb_rotl32({vv1}, {r2}), {vv0})\n"
            f"        {vv0} = _wb_bxor({vv0}, {vm})\n"
            f"    end\n"
            f"    {vv0} = _wb_band({vv0} + {vv1} + 255, 4294967295)\n"
            f"    {vv1} = _wb_bxor(_wb_rotl32({vv1}, {r1}), {vv0})\n"
            f"    return _wb_bxor({vv0}, {vv1})\n"
        )
    elif algo == FingerprintAlgorithm.MURMUR_BMX32:
        seed0, c1, c2, r1, r2, cadd = params
        vh = ident.fresh("hh")
        vidx = ident.fresh("ix")
        vb0 = ident.fresh("b0")
        vb1 = ident.fresh("b1")
        vpw = ident.fresh("pw")
        vk = ident.fresh("kk")
        body = (
            f"    local {vh} = _wb_bxor({const.emit_u32(seed0)}, _wb_band({v_tag} * 4099 + {v_n} * 131, 4294967295))\n"
            f"    local {vidx} = 1\n"
            f"    while {vidx} <= {v_n} do\n"
            f"        local {vb0} = {v_bs}[{vidx}]\n"
            f"        local {vb1} = if {vidx} < {v_n} then {v_bs}[{vidx} + 1] else 128\n"
            f"        local {vpw} = _wb_band({vb0} + {vb1} * 256 + {vidx} * 257, 4294967295)\n"
            f"        local {vk} = _wb_mul32(_wb_rotl32(_wb_mul32({vpw}, {const.emit_u32(c1)}), {r1}), {const.emit_u32(c2)})\n"
            f"        {vh} = _wb_band(_wb_rotl32(_wb_bxor({vh}, {vk}), {r2}) * 5 + {const.emit_u32(cadd)}, 4294967295)\n"
            f"        {vidx} += 2\n"
            f"    end\n"
            f"    {vh} = _wb_bxor({vh}, _wb_rshift({vh}, 16))\n"
            f"    {vh} = _wb_mul32({vh}, {const.emit_u32(c1)})\n"
            f"    return _wb_bxor({vh}, _wb_rshift({vh}, 13))\n"
        )
    elif algo == FingerprintAlgorithm.GALOIS_LFSR_CRC:
        seed0, poly, xor_out = params
        vreg = ident.fresh("rg")
        vbit = ident.fresh("bt")
        body = (
            f"    local {vreg} = _wb_bxor({const.emit_u32(seed0)}, _wb_band({v_tag} * 65537 + {v_n} * 17, 4294967295))\n"
            f"    for {v_i} = 1, {v_n} do\n"
            f"        {vreg} = _wb_bxor({vreg}, {v_bs}[{v_i}])\n"
            f"        for {vbit} = 1, 8 do\n"
            f"            if _wb_band({vreg}, 1) == 1 then\n"
            f"                {vreg} = _wb_bxor(_wb_rshift({vreg}, 1), {const.emit_u32(poly)})\n"
            f"            else\n"
            f"                {vreg} = _wb_rshift({vreg}, 1)\n"
            f"            end\n"
            f"        end\n"
            f"    end\n"
            f"    return _wb_bxor({vreg}, {const.emit_u32(xor_out)})\n"
        )
    else:
        seed0, fm1, fm2, cout = params
        vst = ident.fresh("st")
        vl = ident.fresh("lf")
        vr = ident.fresh("rt")
        vrnd = ident.fresh("rn")
        vpr = ident.fresh("pr")
        vfv = ident.fresh("fv")
        body = (
            f"    local {vst} = _wb_bxor({const.emit_u32(seed0)}, _wb_band({v_tag} * 8191 + {v_n} * 293, 4294967295))\n"
            f"    local {vl} = _wb_band(_wb_rshift({vst}, 16), 65535)\n"
            f"    local {vr} = _wb_band({vst}, 65535)\n"
            f"    for {v_i} = 1, {v_n} do\n"
            f"        for {vrnd} = 1, 3 do\n"
            f"            local {vpr} = _wb_band({vr} * {fm1} + {v_bs}[{v_i}] * {fm2} + {v_i} * 29 + {vrnd} * 113, 4294967295)\n"
            f"            local {vfv} = _wb_band(_wb_bxor({vpr}, _wb_rshift({vpr}, 7)), 65535)\n"
            f"            {vl}, {vr} = {vr}, _wb_band(_wb_bxor({vl}, {vfv}), 65535)\n"
            f"        end\n"
            f"    end\n"
            f"    return _wb_mul32(_wb_bor(_wb_lshift({vl}, 16), {vr}), {const.emit_u32(cout)})\n"
        )

    return f"local function {fn_name}({v_val})\n{canon_prelude}{body}end"


def derive_digest_params(drbg: "WraithDRBG", family: DigestEngineFamily) -> tuple[int, ...]:
    if family == DigestEngineFamily.DUPLEX_ARX_SPONGE:
        r1 = drbg.rand_range(5, 15)
        r2 = drbg.rand_range(17, 27)
        c1 = _ODD_32_PRIMES[drbg.rand_range(0, len(_ODD_32_PRIMES) - 1)]
        c2 = _ODD_32_PRIMES[drbg.rand_range(0, len(_ODD_32_PRIMES) - 1)]
        return (r1, r2, c1, c2)
    if family == DigestEngineFamily.CROSS_COUPLED_LCG_TRIPLE:
        p0 = _MOD24_PRIMES[drbg.rand_range(0, len(_MOD24_PRIMES) - 1)]
        p1 = _MOD24_PRIMES[drbg.rand_range(0, len(_MOD24_PRIMES) - 1)]
        p2 = _MOD24_PRIMES[drbg.rand_range(0, len(_MOD24_PRIMES) - 1)]
        m0 = drbg.rand_range(131, 2047) | 1
        m1 = drbg.rand_range(131, 2047) | 1
        m2 = drbg.rand_range(131, 2047) | 1
        return (p0, p1, p2, m0, m1, m2)
    if family == DigestEngineFamily.MERKLE_TREE_CASCADE:
        r1 = drbg.rand_range(5, 25)
        r2 = drbg.rand_range(3, 29)
        c1 = _ODD_32_PRIMES[drbg.rand_range(0, len(_ODD_32_PRIMES) - 1)]
        c2 = _ODD_32_PRIMES[drbg.rand_range(0, len(_ODD_32_PRIMES) - 1)]
        return (r1, r2, c1, c2)
    if family == DigestEngineFamily.MIYAGUCHI_PRENEEL_CHAIN:
        c1 = _ODD_32_PRIMES[drbg.rand_range(0, len(_ODD_32_PRIMES) - 1)]
        c2 = _ODD_32_PRIMES[drbg.rand_range(0, len(_ODD_32_PRIMES) - 1)]
        r1 = drbg.rand_range(5, 23)
        r2 = drbg.rand_range(7, 27)
        return (c1, c2, r1, r2)
    m01 = drbg.rand_range(3, 61) | 1
    m02 = drbg.rand_range(5, 59) | 1
    m12 = drbg.rand_range(7, 53) | 1
    r0 = drbg.rand_range(3, 15)
    r1 = drbg.rand_range(9, 23)
    r2 = drbg.rand_range(11, 27)
    ct = _ODD_32_PRIMES[drbg.rand_range(0, len(_ODD_32_PRIMES) - 1)]
    return (m01, m02, m12, r0, r1, r2, ct)


def derive_failure_params(drbg: "WraithDRBG", mode: FailureResponseMode) -> tuple[int, ...]:
    c1 = _ODD_32_PRIMES[drbg.rand_range(0, len(_ODD_32_PRIMES) - 1)]
    c2 = _ODD_32_PRIMES[drbg.rand_range(0, len(_ODD_32_PRIMES) - 1)]
    rot = drbg.rand_range(5, 27)
    bias = drbg.rand_range(0x10101, 0x3FFFFFFF) | 1
    return (c1, c2, rot, bias)


class PolymorphicStateDigestSimulator:
    def __init__(
        self,
        lane_count: int,
        group_count: int,
        initial_lanes: tuple[int, ...],
        group_seeds: tuple[int, ...],
        digest_family: DigestEngineFamily,
        digest_params: tuple[int, ...],
        failure_mode: FailureResponseMode,
        failure_params: tuple[int, ...],
    ) -> None:
        self.lane_count = max(4, lane_count)
        self.group_count = group_count
        self.lanes = [x & 0xFFFFFFFF for x in initial_lanes]
        self.groups = [x & 0xFFFFFFFF for x in group_seeds]
        self.step_count = 0
        self.failure_acc = 0
        self.digest_family = digest_family
        self.digest_params = digest_params
        self.failure_mode = failure_mode
        self.failure_params = failure_params
        self.verify_eq_count = 0
        self.verify_hash_count = 0
        self.fold_obs_count = 0
        self.group_ckpt_count = 0

    def absorb_observation(self, group_idx: int, obs_u32: int, tag_u32: int) -> None:
        obs = obs_u32 & 0xFFFFFFFF
        tag = tag_u32 & 0xFFFFFFFF
        gi = group_idx - 1
        self.step_count = (self.step_count + 1) & 0xFFFFFFFF
        sc = self.step_count

        if self.digest_family == DigestEngineFamily.DUPLEX_ARX_SPONGE:
            r1, r2, c1, c2 = self.digest_params
            l0 = (self.lanes[0] ^ mul32(obs ^ tag, c1)) & 0xFFFFFFFF
            l1 = (self.lanes[1] + mul32(tag + group_idx * 257 + sc, c2)) & 0xFFFFFFFF
            l2 = (self.lanes[2] ^ rotl32(l0, r1)) & 0xFFFFFFFF
            l3 = (self.lanes[3] + rotl32(l1, r2)) & 0xFFFFFFFF
            l0 = (l0 + l3) & 0xFFFFFFFF
            l2 = rotl32(l2 ^ l1, r2)
            self.lanes[0], self.lanes[1], self.lanes[2], self.lanes[3] = l0, l1, l2, l3
            self.groups[gi] = (rotl32(self.groups[gi], r1) ^ l0 ^ mul32(obs + sc, c1)) & 0xFFFFFFFF
        elif self.digest_family == DigestEngineFamily.CROSS_COUPLED_LCG_TRIPLE:
            p0, p1, p2, m0, m1, m2 = self.digest_params
            a = self.lanes[0] % p0
            b = self.lanes[1] % p1
            c = self.lanes[2] % p2
            ob_m = obs % p0
            tg_m = tag % p1
            na = (a * m0 + b + ob_m + group_idx * 97 + sc) % p0
            nb = (b * m1 + c + tg_m + (obs % p1) + sc * 17) % p1
            nc = (c * m2 + na + (tag % p2) + group_idx * 257) % p2
            self.lanes[0], self.lanes[1], self.lanes[2] = na, nb, nc
            self.lanes[3] = (self.lanes[3] ^ rotl32(na + nb, 9) ^ nc) & 0xFFFFFFFF
            self.groups[gi] = ((self.groups[gi] % p0) * m0 + na + nb + tg_m) % p0
        elif self.digest_family == DigestEngineFamily.MERKLE_TREE_CASCADE:
            r1, r2, c1, c2 = self.digest_params
            leaf = mul32((obs ^ rotl32(tag, r2)) & 0xFFFFFFFF, c1)
            self.groups[gi] = (rotl32(self.groups[gi], r1) ^ leaf ^ (sc * 65537 & 0xFFFFFFFF)) & 0xFFFFFFFF
            self.lanes[0] = (self.lanes[0] + self.groups[gi] + group_idx * 131) & 0xFFFFFFFF
            self.lanes[1] = (self.lanes[1] ^ mul32(self.lanes[0], c2)) & 0xFFFFFFFF
            self.lanes[2] = rotl32((self.lanes[2] + obs + tag) & 0xFFFFFFFF, r2)
        elif self.digest_family == DigestEngineFamily.MIYAGUCHI_PRENEEL_CHAIN:
            c1, c2, r1, r2 = self.digest_params
            key = (mul32(obs, c1) ^ rotl32((tag + group_idx * 257 + sc) & 0xFFFFFFFF, r1)) & 0xFFFFFFFF
            enc = rotl32((mul32((self.lanes[0] ^ key) & 0xFFFFFFFF, c2) + self.lanes[1]) & 0xFFFFFFFF, r2)
            nl0 = (enc ^ self.lanes[0] ^ obs) & 0xFFFFFFFF
            self.lanes[3] = self.lanes[2]
            self.lanes[2] = self.lanes[1]
            self.lanes[1] = self.lanes[0]
            self.lanes[0] = nl0
            self.groups[gi] = (self.groups[gi] ^ rotl32(nl0, r1) ^ key) & 0xFFFFFFFF
        else:
            m01, m02, m12, r0, r1, r2, ct = self.digest_params
            x0, x1, x2 = self.lanes[0], self.lanes[1], self.lanes[2]
            n0 = (x0 + (x1 * m01) + (x2 * m02) + obs) & 0xFFFFFFFF
            n1 = (x1 + (x2 * m12) + tag) & 0xFFFFFFFF
            n2 = (x2 + obs + sc * 257 + group_idx * 19) & 0xFFFFFFFF
            tmask = mul32((tag + sc) & 0xFFFFFFFF, ct)
            self.lanes[0] = rotl32(n0, r0) ^ tmask
            self.lanes[1] = rotl32(n1, r1) ^ self.lanes[0]
            self.lanes[2] = rotl32(n2, r2)
            self.lanes[3] = (self.lanes[3] + self.lanes[0]) & 0xFFFFFFFF
            self.groups[gi] = (rotl32(self.groups[gi], r0) + self.lanes[1]) & 0xFFFFFFFF

        if self.lane_count > 4:
            extra_idx = 4 + ((sc - 1) % (self.lane_count - 4))
            self.lanes[extra_idx] = (rotl32(self.lanes[extra_idx], 7) ^ self.lanes[0] ^ tag) & 0xFFFFFFFF

    def checkpoint_group(self, group_idx: int, salt_u32: int) -> None:
        self.group_ckpt_count += 1
        gi = group_idx - 1
        salt = salt_u32 & 0xFFFFFFFF
        gval = self.groups[gi]
        ckpt_mult = ((self.digest_params[-1] ^ 0x13579BDF) | 1) & 0xFFFFFFFF
        ckpt_xor = ((self.digest_params[-2] ^ 0x2468ACF1) | 1) & 0xFFFFFFFF
        folded = (rotl32(gval, 11) ^ mul32((salt + group_idx * 4099 + self.step_count) & 0xFFFFFFFF, ckpt_mult)) & 0xFFFFFFFF
        self.groups[gi] = folded
        self.absorb_observation(group_idx, folded, (salt ^ ckpt_xor) & 0xFFFFFFFF)

    def squeeze_witness(self) -> int:
        acc = (self.lanes[0] ^ rotl32(self.lanes[1], 7) ^ rotl32(self.lanes[2], 13) ^ rotl32(self.lanes[3], 21)) & 0xFFFFFFFF
        for li in range(4, self.lane_count):
            acc = (rotl32(acc, 5) ^ self.lanes[li]) & 0xFFFFFFFF
        sqz_mult = ((self.digest_params[-1] ^ 0x369CF147) | 1) & 0xFFFFFFFF
        if self.digest_family == DigestEngineFamily.MERKLE_TREE_CASCADE:
            cur = list(self.groups)
            lvl = 1
            while len(cur) > 1:
                nxt: list[int] = []
                i = 0
                while i < len(cur):
                    if i + 1 < len(cur):
                        comb = mul32((rotl32(cur[i], 9) ^ cur[i + 1] ^ (lvl * 0x10401)) & 0xFFFFFFFF, sqz_mult)
                        nxt.append(comb)
                    else:
                        nxt.append(rotl32(cur[i], 5))
                    i += 2
                cur = nxt
                lvl += 1
            acc = (acc ^ cur[0]) & 0xFFFFFFFF
        else:
            for gi, gv in enumerate(self.groups):
                acc = (rotl32(acc, 9) ^ mul32((gv + (gi + 1) * 7919) & 0xFFFFFFFF, sqz_mult)) & 0xFFFFFFFF
        acc = (acc ^ mul32((self.step_count * 257 + 1) & 0xFFFFFFFF, 0x165667B1) ^ self.failure_acc) & 0xFFFFFFFF
        return acc | 1
