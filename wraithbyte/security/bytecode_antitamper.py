from dataclasses import dataclass, replace

from wraithbyte.compiler.ir import IRFunctionProto, IROp, WraithIRGenerator
from wraithbyte.compiler.ir.optimizer import IROptimizer
from wraithbyte.compiler.parser import LuauParser
from wraithbyte.compiler.semantic import LuauSemanticAnalyzer
from wraithbyte.diversification import BuildDiversificationConfig, WraithDRBG
from wraithbyte.security.antitamper_gen.models import GuardianCombinatorMode
from wraithbyte.security.crypto import WraithCipherSpec, encode_proto_capability, rotl32, rotr32
from wraithbyte.virtualization.vm_a.bytecode import VMAPrototype
from wraithbyte.virtualization.vm_a.compiler import VMACompilerBackend
from wraithbyte.virtualization.vm_b.bytecode import VMBPrototype
from wraithbyte.virtualization.vm_b.compiler import VMBCompilerBackend


GUARDIAN_PROTO_A0 = 0xF000
GUARDIAN_PROTO_B1 = 0xF001
GUARDIAN_PROTO_A2 = 0xF002
GUARDIAN_PROTO_B3 = 0xF003
ALL_GUARDIAN_PROTO_IDS: frozenset[int] = frozenset({
    GUARDIAN_PROTO_A0,
    GUARDIAN_PROTO_B1,
    GUARDIAN_PROTO_A2,
    GUARDIAN_PROTO_B3,
})

_GUARDIAN_SMALL_PRIMES: tuple[int, ...] = (
    131, 149, 173, 197, 229, 257, 293, 337,
    389, 433, 487, 521, 577, 641, 709, 769,
    829, 887, 947, 1031, 1103, 1217, 1327, 1543,
)


@dataclass(frozen=True)
class GuardianWitnessParams:
    combinator_mode: GuardianCombinatorMode
    t1: int
    t2: int
    t3: int
    t4: int
    t5: int
    t6: int
    t7: int
    t8: int
    t9: int
    p1: int
    p2: int
    p3: int
    p4: int
    p5: int
    p6: int
    p7: int
    r0: int
    r1: int
    r2: int
    r3: int
    r4: int
    m_hi: int
    c_hi: int
    m_lo: int
    c_lo: int
    guard_salt_a0: int
    guard_salt_b1: int
    guard_salt_a2: int
    guard_salt_b3: int
    expected_k_lo: int
    expected_k_hi: int


@dataclass(frozen=True)
class CompiledGuardianSuite:
    params: GuardianWitnessParams
    vma_guardians: tuple
    vmb_guardians: tuple
    cap_a0: int
    cap_b1: int
    cap_a2: int
    cap_b3: int


def _compute_guardian_keys(
    mode: GuardianCombinatorMode,
    t1: int, t2: int, t3: int, t4: int,
    t5: int, t6: int, t7: int, t8: int, t9: int,
    p1: int, p2: int, p3: int, p4: int, p5: int, p6: int, p7: int,
    r0: int, r1: int, r2: int, r3: int, r4: int,
    m_hi: int, c_hi: int, m_lo: int, c_lo: int,
) -> tuple[int, int]:
    lin_a = (t1 * p1 + t2 * p2) & 0xFFFFFFFF
    lin_b = (t3 * p3 + t4 * p4) & 0xFFFFFFFF
    lin_c = (t5 * p5 + t6 * p6 + t7 * p7) & 0xFFFFFFFF
    term_hi = (t8 * m_hi + c_hi) & 0xFFFFFFFF
    term_lo = (t9 * m_lo + c_lo) & 0xFFFFFFFF

    if mode == GuardianCombinatorMode.XOR_MUL_ROT:
        w0 = (lin_a ^ lin_b) & 0xFFFFFFFF
        w1 = (rotl32(w0, r0) ^ lin_c) & 0xFFFFFFFF
        k_hi = ((rotl32(w1, r1) ^ rotr32(w0, r2) ^ term_hi) | 1) & 0xFFFFFFFF
        k_lo = ((rotl32(w0, r3) ^ rotr32(w1, r4) ^ k_hi ^ term_lo) | 1) & 0xFFFFFFFF
        return k_lo, k_hi

    if mode == GuardianCombinatorMode.ADD_FEISTEL_MIX:
        w0 = (rotl32(lin_a, r0) ^ rotr32(lin_b, r1)) & 0xFFFFFFFF
        w1 = ((w0 + lin_c) & 0xFFFFFFFF) ^ rotl32(lin_c, r2)
        w1 &= 0xFFFFFFFF
        k_hi = (((rotl32(w1, r1) + term_hi) & 0xFFFFFFFF) ^ rotr32(w0, r3)) | 1
        k_hi &= 0xFFFFFFFF
        k_lo = (((rotr32(w1, r4) ^ rotl32(k_hi, r0)) + term_lo) & 0xFFFFFFFF) | 1
        return k_lo & 0xFFFFFFFF, k_hi & 0xFFFFFFFF

    if mode == GuardianCombinatorMode.SPONGE_CASCADE:
        s0 = (lin_a + lin_b) & 0xFFFFFFFF
        w0 = (rotl32(s0, r0) ^ lin_b) & 0xFFFFFFFF
        s1 = (w0 ^ lin_c) & 0xFFFFFFFF
        w1 = (rotl32(s1, r1) ^ rotr32(w0, r2)) & 0xFFFFFFFF
        k_hi = ((rotl32((w1 ^ term_hi) & 0xFFFFFFFF, r3) ^ w0) | 1) & 0xFFFFFFFF
        k_lo = ((rotr32((k_hi ^ term_lo) & 0xFFFFFFFF, r4) ^ w1) | 1) & 0xFFFFFFFF
        return k_lo, k_hi

    w0 = (((lin_a ^ rotl32(lin_b, r0)) + p1) & 0xFFFFFFFF)
    w1 = (((rotl32(w0, r1) + lin_c) & 0xFFFFFFFF) ^ p5) & 0xFFFFFFFF
    k_hi = ((rotr32(w1, r2) ^ ((w0 + term_hi) & 0xFFFFFFFF)) | 1) & 0xFFFFFFFF
    k_lo = ((rotl32(k_hi, r3) ^ rotr32(w0, r4) ^ term_lo) | 1) & 0xFFFFFFFF
    return k_lo, k_hi


def derive_guardian_params(
    master_seed: bytes,
    spec: WraithCipherSpec | None = None,
    combinator_mode: GuardianCombinatorMode | None = None,
) -> GuardianWitnessParams:
    drbg = WraithDRBG(master_seed or b"WRAITH_DEFAULT_GUARDIAN_SEED", "WRAITH_BYTECODE_GUARDIANS_V4")
    modes = tuple(GuardianCombinatorMode)
    chosen_mode = combinator_mode if combinator_mode is not None else modes[drbg.rand_range(0, len(modes))]
    if combinator_mode is not None:
        _ = drbg.rand_range(0, len(modes))

    t1 = drbg.rand_range(1001, 14000)
    t2 = drbg.rand_range(1001, 14000)
    t3 = drbg.rand_range(1001, 14000)
    t4 = drbg.rand_range(1001, 14000)
    t5 = drbg.rand_range(1001, 14000)
    t6 = drbg.rand_range(1001, 14000)
    t7 = drbg.rand_range(1001, 14000)
    t8 = drbg.rand_range(1001, 14000)
    t9 = drbg.rand_range(1001, 14000)

    primes = drbg.shuffle(list(_GUARDIAN_SMALL_PRIMES))
    p1, p2, p3, p4, p5, p6, p7 = primes[:7]

    r0 = drbg.rand_range(3, 15)
    r1 = drbg.rand_range(5, 19)
    r2 = drbg.rand_range(4, 17)
    r3 = drbg.rand_range(7, 23)
    r4 = drbg.rand_range(6, 21)

    m_hi = drbg.rand_range(103, 991) | 1
    c_hi = drbg.rand_range(10001, 850000)
    m_lo = drbg.rand_range(103, 991) | 1
    c_lo = drbg.rand_range(10001, 850000)
    gs0 = drbg.rand_range(1, 65530)
    gs1 = drbg.rand_range(1, 65530)
    gs2 = drbg.rand_range(1, 65530)
    gs3 = drbg.rand_range(1, 65530)

    k_lo, k_hi = _compute_guardian_keys(
        chosen_mode,
        t1, t2, t3, t4, t5, t6, t7, t8, t9,
        p1, p2, p3, p4, p5, p6, p7,
        r0, r1, r2, r3, r4,
        m_hi, c_hi, m_lo, c_lo,
    )

    return GuardianWitnessParams(
        combinator_mode=chosen_mode,
        t1=t1, t2=t2, t3=t3, t4=t4,
        t5=t5, t6=t6, t7=t7, t8=t8, t9=t9,
        p1=p1, p2=p2, p3=p3, p4=p4, p5=p5, p6=p6, p7=p7,
        r0=r0, r1=r1, r2=r2, r3=r3, r4=r4,
        m_hi=m_hi, c_hi=c_hi, m_lo=m_lo, c_lo=c_lo,
        guard_salt_a0=gs0,
        guard_salt_b1=gs1,
        guard_salt_a2=gs2,
        guard_salt_b3=gs3,
        expected_k_lo=k_lo,
        expected_k_hi=k_hi,
    )


def derive_build_env_witness(
    master_seed: bytes,
    spec: WraithCipherSpec | None = None,
    combinator_mode: GuardianCombinatorMode | None = None,
) -> tuple[int, int]:
    p = derive_guardian_params(master_seed, spec, combinator_mode=combinator_mode)
    return p.expected_k_lo, p.expected_k_hi


class WraithBytecodeGuardianBuilder:
    @classmethod
    def build_suite(
        cls,
        build_config: BuildDiversificationConfig,
        cipher_spec: WraithCipherSpec,
        combinator_mode: GuardianCombinatorMode | None = None,
        vma_enabled: bool = True,
    ) -> CompiledGuardianSuite:
        params = derive_guardian_params(build_config.master_seed, cipher_spec, combinator_mode=combinator_mode)

        vmb_backend = VMBCompilerBackend(
            enable_superinstructions=True,
            enable_type_specialization=True,
            master_seed=build_config.master_seed,
        )

        if not vma_enabled:
            ir_b1s = cls._compile_guardian_ir(cls._src_vmb_guard_b1_solo(params), GUARDIAN_PROTO_B1, params.guard_salt_a0)
            ir_b3s = cls._compile_guardian_ir(cls._src_vmb_guard_b3_solo(params), GUARDIAN_PROTO_B3, params.guard_salt_b3)
            proto_b1s = vmb_backend.compile_prototype(ir_b1s, is_guardian=True)
            proto_b3s = vmb_backend.compile_prototype(ir_b3s, is_guardian=True)
            return CompiledGuardianSuite(
                params=params,
                vma_guardians=(),
                vmb_guardians=(proto_b1s, proto_b3s),
                cap_a0=0,
                cap_b1=encode_proto_capability(GUARDIAN_PROTO_B1, cipher_spec.cap_k0, cipher_spec.cap_k1),
                cap_a2=0,
                cap_b3=encode_proto_capability(GUARDIAN_PROTO_B3, cipher_spec.cap_k0, cipher_spec.cap_k1),
            )

        ir_a0 = cls._compile_guardian_ir(cls._src_guardian_a0(params), GUARDIAN_PROTO_A0, params.guard_salt_a0)
        ir_b1 = cls._compile_guardian_ir(cls._src_guardian_b1(params), GUARDIAN_PROTO_B1, params.guard_salt_b1)
        ir_a2 = cls._compile_guardian_ir(cls._src_guardian_a2(params), GUARDIAN_PROTO_A2, params.guard_salt_a2)
        ir_b3 = cls._compile_guardian_ir(cls._src_guardian_b3(params), GUARDIAN_PROTO_B3, params.guard_salt_b3)

        vma_backend = VMACompilerBackend(
            enable_superinstructions=True,
            enable_type_specialization=True,
            master_seed=build_config.master_seed,
            cfg_ratchet_rot=build_config.vm_a_profile.cfg_ratchet_rot,
            cfg_ratchet_add=build_config.vm_a_profile.cfg_ratchet_add,
        )

        proto_a0 = vma_backend.compile_prototype(ir_a0, is_guardian=True)
        proto_a2 = vma_backend.compile_prototype(ir_a2, is_guardian=True)
        proto_b1 = vmb_backend.compile_prototype(ir_b1, is_guardian=True)
        proto_b3 = vmb_backend.compile_prototype(ir_b3, is_guardian=True)

        return CompiledGuardianSuite(
            params=params,
            vma_guardians=(proto_a0, proto_a2),
            vmb_guardians=(proto_b1, proto_b3),
            cap_a0=encode_proto_capability(GUARDIAN_PROTO_A0, cipher_spec.cap_k0, cipher_spec.cap_k1),
            cap_b1=encode_proto_capability(GUARDIAN_PROTO_B1, cipher_spec.cap_k0, cipher_spec.cap_k1),
            cap_a2=encode_proto_capability(GUARDIAN_PROTO_A2, cipher_spec.cap_k0, cipher_spec.cap_k1),
            cap_b3=encode_proto_capability(GUARDIAN_PROTO_B3, cipher_spec.cap_k0, cipher_spec.cap_k1),
        )

    @classmethod
    def _compile_guardian_ir(cls, luau_src: str, target_proto_id: int, guard_salt: int) -> IRFunctionProto:
        ast_chunk = LuauParser.parse_source(luau_src, file_name="<guardian>")
        sem = LuauSemanticAnalyzer().analyze(ast_chunk)
        ir_mod = WraithIRGenerator(sem).generate()
        ir_mod = IROptimizer().optimize(ir_mod)

        fn_protos = [f for f in ir_mod.functions if f.func_id != ir_mod.entry_func_id]
        chosen = fn_protos[0] if fn_protos else ir_mod.functions[0]
        if chosen.blocks and chosen.blocks[0].instructions:
            from wraithbyte.compiler.ir.nodes import IRInstruction
            chosen.blocks[0].instructions.insert(
                0,
                IRInstruction(op=IROp.ENV_GUARD, dst=None, args=(guard_salt & 0xFFFF,), span=chosen.span),
            )
        return replace(
            chosen,
            func_id=target_proto_id,
            debug_name=f"__wb_g_{target_proto_id:x}",
            is_guardian=True,
        )

    @staticmethod
    def _src_guardian_a0(p: GuardianWitnessParams) -> str:
        if p.combinator_mode == GuardianCombinatorMode.XOR_MUL_ROT:
            ret_expr = "bit32.bxor(la, lb)"
        elif p.combinator_mode == GuardianCombinatorMode.ADD_FEISTEL_MIX:
            ret_expr = f"bit32.bxor(bit32.lrotate(la, {p.r0}), bit32.rrotate(lb, {p.r1}))"
        elif p.combinator_mode == GuardianCombinatorMode.SPONGE_CASCADE:
            ret_expr = f"bit32.bxor(bit32.lrotate(bit32.band(la + lb, 4294967295), {p.r0}), lb)"
        else:
            ret_expr = f"bit32.band(bit32.bxor(la, bit32.lrotate(lb, {p.r0})) + {p.p1}, 4294967295)"

        return f"""
local function g_a0()
    local v1 = {p.t1 + 7919}
    if table and table.freeze then
        local ro = table.freeze({{ k = 1 }})
        local ok_r, err_r = pcall(rawset, ro, "k", 2)
        if (not ok_r) and type(err_r) == "string" and string.find(err_r, "readonly", 1, true) ~= nil then
            v1 = {p.t1}
        end
    else
        v1 = {p.t1}
    end

    local v2 = {p.t2 + 6151}
    if debug and debug.info and bit32 and string and table then
        local ok_d = pcall(debug.info, 1, "ss")
        local s_pc = debug.info(pcall, "s")
        local s_ts = debug.info(tostring, "s")
        local s_bx = debug.info(bit32.bxor, "s")
        local s_ch = debug.info(string.char, "s")
        local s_cc = debug.info(table.concat, "s")
        if (not ok_d) and s_pc == "[C]" and s_ts == "[C]" and s_bx == "[C]" and s_ch == "[C]" and s_cc == "[C]" then
            v2 = {p.t2}
        end
    end

    local v3 = {p.t3 + 4999}
    local nz = -0.0
    if (1 / nz) < 0 and rawequal(0.0, nz) and (not rawequal({{}}, {{}})) then
        v3 = {p.t3}
    end

    local v4 = {p.t4 + 3571}
    local mt = {{ __index = {{ x = 77 }} }}
    local proxy = setmetatable({{}}, mt)
    if proxy.x == 77 and rawget(proxy, "x") == nil then
        v4 = {p.t4}
    end

    local la = bit32.band(v1 * {p.p1} + v2 * {p.p2}, 4294967295)
    local lb = bit32.band(v3 * {p.p3} + v4 * {p.p4}, 4294967295)
    return {ret_expr}
end
return g_a0
"""

    @staticmethod
    def _src_guardian_b1(p: GuardianWitnessParams) -> str:
        if p.combinator_mode == GuardianCombinatorMode.XOR_MUL_ROT:
            ret_expr = f"bit32.bxor(bit32.lrotate(w0, {p.r0}), lc)"
        elif p.combinator_mode == GuardianCombinatorMode.ADD_FEISTEL_MIX:
            ret_expr = f"bit32.bxor(bit32.band(w0 + lc, 4294967295), bit32.lrotate(lc, {p.r2}))"
        elif p.combinator_mode == GuardianCombinatorMode.SPONGE_CASCADE:
            ret_expr = f"bit32.bxor(bit32.lrotate(bit32.bxor(w0, lc), {p.r1}), bit32.rrotate(w0, {p.r2}))"
        else:
            ret_expr = f"bit32.bxor(bit32.band(bit32.lrotate(w0, {p.r1}) + lc, 4294967295), {p.p5})"

        return f"""
local function g_b1(w0: number): number
    local v5 = {p.t5 + 8191}
    if not setfenv then
        v5 = {p.t5}
    else
        local ok_s = pcall(setfenv, pcall, {{}})
        if not ok_s then
            v5 = {p.t5}
        end
    end

    local v6 = {p.t6 + 5003}
    local arr = {{ 11, 23, 37 }}
    local ks = 0
    local vs = 0
    for k, v in arr do
        ks = ks + k
        vs = vs + v
    end
    if ks == 6 and vs == 71 and #arr == 3 then
        v6 = {p.t6}
    end

    local v7 = {p.t7 + 9001}
    local s_ref = type(0)
    local lib_ok = (getmetatable(bit32) == nil) and (getmetatable(string) == nil) and (getmetatable(table) == nil) and rawequal(s_ref.char, string.char) and rawequal(s_ref.byte, string.byte)
    if ((-17) // 5 == -4) and ((-17) % 5 == 3) and bit32.lrotate(305419896, 8) == 878082066 and lib_ok then
        v7 = {p.t7}
    end

    local lc = bit32.band(v5 * {p.p5} + v6 * {p.p6} + v7 * {p.p7}, 4294967295)
    return {ret_expr}
end
return g_b1
"""

    @staticmethod
    def _src_guardian_b3(p: GuardianWitnessParams) -> str:
        if p.combinator_mode == GuardianCombinatorMode.XOR_MUL_ROT:
            mix_expr = f"bit32.bxor(bit32.lrotate(w1, {p.r1}), bit32.rrotate(w0, {p.r2}), th)"
        elif p.combinator_mode == GuardianCombinatorMode.ADD_FEISTEL_MIX:
            mix_expr = f"bit32.bxor(bit32.band(bit32.lrotate(w1, {p.r1}) + th, 4294967295), bit32.rrotate(w0, {p.r3}))"
        elif p.combinator_mode == GuardianCombinatorMode.SPONGE_CASCADE:
            mix_expr = f"bit32.bxor(bit32.lrotate(bit32.bxor(w1, th), {p.r3}), w0)"
        else:
            mix_expr = f"bit32.bxor(bit32.rrotate(w1, {p.r2}), bit32.band(w0 + th, 4294967295))"

        return f"""
local function g_b3(w0: number, w1: number): number
    local v8 = {p.t8 + 11113}
    local bf4 = buffer.create(4)
    buffer.writeu32(bf4, 0, 2018915346)
    local raw4 = buffer.readstring(bf4, 0, 4)
    buffer.writeu32(bf4, 0, 0)
    local u32 = string.unpack(">I4", raw4)
    local vec_ok = true
    if vector and vector.create then
        if type(vector.create(1, 2, 3)) == "table" then
            vec_ok = false
        end
    end
    local fz_ok = true
    if table and table.isfrozen then
        local fb = table.isfrozen(bit32)
        if table.isfrozen(string) ~= fb or table.isfrozen(table) ~= fb then
            fz_ok = false
        end
    end
    if u32 == 305419896 and vec_ok and fz_ok then
        v8 = {p.t8}
    end
    local th = bit32.band(v8 * {p.m_hi} + {p.c_hi}, 4294967295)
    local mix = {mix_expr}
    return bit32.bor(mix, 1)
end
return g_b3
"""

    @staticmethod
    def _src_guardian_a2(p: GuardianWitnessParams) -> str:
        term_lo = (p.t9 * p.m_lo + p.c_lo) & 0xFFFFFFFF
        if p.combinator_mode == GuardianCombinatorMode.XOR_MUL_ROT:
            klo_expr = f"bit32.bor(bit32.bxor(bit32.lrotate(w0, {p.r3}), bit32.rrotate(w1, {p.r4}), khi, {term_lo}), 1)"
        elif p.combinator_mode == GuardianCombinatorMode.ADD_FEISTEL_MIX:
            klo_expr = f"bit32.bor(bit32.band(bit32.bxor(bit32.rrotate(w1, {p.r4}), bit32.lrotate(khi, {p.r0})) + {term_lo}, 4294967295), 1)"
        elif p.combinator_mode == GuardianCombinatorMode.SPONGE_CASCADE:
            klo_expr = f"bit32.bor(bit32.bxor(bit32.rrotate(bit32.bxor(khi, {term_lo}), {p.r4}), w1), 1)"
        else:
            klo_expr = f"bit32.bor(bit32.bxor(bit32.lrotate(khi, {p.r3}), bit32.rrotate(w0, {p.r4}), {term_lo}), 1)"

        return f"""
local function g_a2(fn_a0, fn_b1, fn_b3)
    local w0 = fn_a0()
    local w1 = fn_b1(w0)
    local khi = fn_b3(w0, w1)
    local klo = {klo_expr}
    return klo, khi
end
return g_a2
"""

    @staticmethod
    def _src_vmb_guard_b1_solo(p: GuardianWitnessParams) -> str:
        if p.combinator_mode == GuardianCombinatorMode.XOR_MUL_ROT:
            ret_expr = "bit32.bxor(la, lb)"
        elif p.combinator_mode == GuardianCombinatorMode.ADD_FEISTEL_MIX:
            ret_expr = f"bit32.bxor(bit32.lrotate(la, {p.r0}), bit32.rrotate(lb, {p.r1}))"
        elif p.combinator_mode == GuardianCombinatorMode.SPONGE_CASCADE:
            ret_expr = f"bit32.bxor(bit32.lrotate(bit32.band(la + lb, 4294967295), {p.r0}), lb)"
        else:
            ret_expr = f"bit32.band(bit32.bxor(la, bit32.lrotate(lb, {p.r0})) + {p.p1}, 4294967295)"

        return f"""
local function g_b1_solo()
    local v1 = {p.t1 + 7919}
    if table and table.freeze then
        local ro = table.freeze({{ k = 1 }})
        local ok_r, err_r = pcall(rawset, ro, "k", 2)
        if (not ok_r) and type(err_r) == "string" and string.find(err_r, "readonly", 1, true) ~= nil then
            v1 = {p.t1}
        end
    else
        v1 = {p.t1}
    end

    local v2 = {p.t2 + 6151}
    if debug and debug.info and bit32 and string and table then
        local ok_d = pcall(debug.info, 1, "ss")
        local s_pc = debug.info(pcall, "s")
        local s_ts = debug.info(tostring, "s")
        local s_bx = debug.info(bit32.bxor, "s")
        local s_ch = debug.info(string.char, "s")
        local s_cc = debug.info(table.concat, "s")
        if (not ok_d) and s_pc == "[C]" and s_ts == "[C]" and s_bx == "[C]" and s_ch == "[C]" and s_cc == "[C]" then
            v2 = {p.t2}
        end
    end

    local v3 = {p.t3 + 4999}
    local nz = -0.0
    if (1 / nz) < 0 and rawequal(0.0, nz) and (not rawequal({{}}, {{}})) then
        v3 = {p.t3}
    end

    local v4 = {p.t4 + 3571}
    local mt = {{ __index = {{ x = 77 }} }}
    local proxy = setmetatable({{}}, mt)
    if proxy.x == 77 and rawget(proxy, "x") == nil then
        v4 = {p.t4}
    end

    local la = bit32.band(v1 * {p.p1} + v2 * {p.p2}, 4294967295)
    local lb = bit32.band(v3 * {p.p3} + v4 * {p.p4}, 4294967295)
    return {ret_expr}
end
return g_b1_solo
"""

    @staticmethod
    def _src_vmb_guard_b3_solo(p: GuardianWitnessParams) -> str:
        term_lo = (p.t9 * p.m_lo + p.c_lo) & 0xFFFFFFFF

        if p.combinator_mode == GuardianCombinatorMode.XOR_MUL_ROT:
            w1_expr = f"bit32.bxor(bit32.lrotate(w0, {p.r0}), lc)"
            mix_expr = f"bit32.bxor(bit32.lrotate(w1, {p.r1}), bit32.rrotate(w0, {p.r2}), th)"
            klo_expr = f"bit32.bor(bit32.bxor(bit32.lrotate(w0, {p.r3}), bit32.rrotate(w1, {p.r4}), khi, {term_lo}), 1)"
        elif p.combinator_mode == GuardianCombinatorMode.ADD_FEISTEL_MIX:
            w1_expr = f"bit32.bxor(bit32.band(w0 + lc, 4294967295), bit32.lrotate(lc, {p.r2}))"
            mix_expr = f"bit32.bxor(bit32.band(bit32.lrotate(w1, {p.r1}) + th, 4294967295), bit32.rrotate(w0, {p.r3}))"
            klo_expr = f"bit32.bor(bit32.band(bit32.bxor(bit32.rrotate(w1, {p.r4}), bit32.lrotate(khi, {p.r0})) + {term_lo}, 4294967295), 1)"
        elif p.combinator_mode == GuardianCombinatorMode.SPONGE_CASCADE:
            w1_expr = f"bit32.bxor(bit32.lrotate(bit32.bxor(w0, lc), {p.r1}), bit32.rrotate(w0, {p.r2}))"
            mix_expr = f"bit32.bxor(bit32.lrotate(bit32.bxor(w1, th), {p.r3}), w0)"
            klo_expr = f"bit32.bor(bit32.bxor(bit32.rrotate(bit32.bxor(khi, {term_lo}), {p.r4}), w1), 1)"
        else:
            w1_expr = f"bit32.bxor(bit32.band(bit32.lrotate(w0, {p.r1}) + lc, 4294967295), {p.p5})"
            mix_expr = f"bit32.bxor(bit32.rrotate(w1, {p.r2}), bit32.band(w0 + th, 4294967295))"
            klo_expr = f"bit32.bor(bit32.bxor(bit32.lrotate(khi, {p.r3}), bit32.rrotate(w0, {p.r4}), {term_lo}), 1)"

        return f"""
local function g_b3_solo(fn_b1)
    local w0 = fn_b1()

    local v5 = {p.t5 + 8191}
    if not setfenv then
        v5 = {p.t5}
    else
        local ok_s = pcall(setfenv, pcall, {{}})
        if not ok_s then
            v5 = {p.t5}
        end
    end

    local v6 = {p.t6 + 5003}
    local arr = {{ 11, 23, 37 }}
    local ks = 0
    local vs = 0
    for k, v in arr do
        ks = ks + k
        vs = vs + v
    end
    if ks == 6 and vs == 71 and #arr == 3 then
        v6 = {p.t6}
    end

    local v7 = {p.t7 + 9001}
    local s_ref = type(0)
    local lib_ok = (getmetatable(bit32) == nil) and (getmetatable(string) == nil) and (getmetatable(table) == nil) and rawequal(s_ref.char, string.char) and rawequal(s_ref.byte, string.byte)
    if ((-17) // 5 == -4) and ((-17) % 5 == 3) and bit32.lrotate(305419896, 8) == 878082066 and lib_ok then
        v7 = {p.t7}
    end

    local lc = bit32.band(v5 * {p.p5} + v6 * {p.p6} + v7 * {p.p7}, 4294967295)
    local w1 = {w1_expr}

    local v8 = {p.t8 + 11113}
    local bf4 = buffer.create(4)
    buffer.writeu32(bf4, 0, 2018915346)
    local raw4 = buffer.readstring(bf4, 0, 4)
    buffer.writeu32(bf4, 0, 0)
    local u32 = string.unpack(">I4", raw4)
    local vec_ok = true
    if vector and vector.create then
        if type(vector.create(1, 2, 3)) == "table" then
            vec_ok = false
        end
    end
    local fz_ok = true
    if table and table.isfrozen then
        local fb = table.isfrozen(bit32)
        if table.isfrozen(string) ~= fb or table.isfrozen(table) ~= fb then
            fz_ok = false
        end
    end
    if u32 == 305419896 and vec_ok and fz_ok then
        v8 = {p.t8}
    end
    local th = bit32.band(v8 * {p.m_hi} + {p.c_hi}, 4294967295)
    local khi = bit32.bor({mix_expr}, 1)
    local klo = {klo_expr}
    return klo, khi
end
return g_b3_solo
"""
