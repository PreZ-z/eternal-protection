from dataclasses import asdict, dataclass
import math
import re

from wraithbyte.compiler.pipeline import WraithByteCompiler, WraithCompilationArtifact
from wraithbyte.virtualization.assignment import AssignmentPolicy


@dataclass(frozen=True)
class StaticAnalysisReport:
    source_identifier_leak_ratio: float
    string_literal_plaintext_leak_ratio: float
    wb1a_shannon_entropy_bits_per_byte: float
    wb1b_shannon_entropy_bits_per_byte: float
    cross_build_wb1a_byte_similarity: float
    cross_build_wb1b_byte_similarity: float
    cross_build_opcode_overlap_ratio: float
    dual_vm_architectural_separation_verified: bool
    function_count_total: int
    function_count_vm_a: int
    function_count_vm_b: int

    def to_dict(self) -> dict:
        return asdict(self)


class StaticAnalysisEvaluator:
    @staticmethod
    def shannon_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        n = len(data)
        ent = 0.0
        for c in counts:
            if c > 0:
                p = c / n
                ent -= p * math.log2(p)
        return ent

    @staticmethod
    def byte_position_similarity(a: bytes, b: bytes) -> float:
        if not a or not b:
            return 0.0
        header_skip = 5
        a_body = a[header_skip:]
        b_body = b[header_skip:]
        min_len = min(len(a_body), len(b_body))
        if min_len <= 0:
            return 0.0
        matches = sum(1 for x, y in zip(a_body[:min_len], b_body[:min_len]) if x == y)
        return matches / min_len

    @classmethod
    def evaluate(
        cls,
        source_code: str,
        sensitive_identifiers: list[str],
        sensitive_strings: list[str],
        seed_1: int = 1001,
        seed_2: int = 2002,
    ) -> StaticAnalysisReport:
        c1 = WraithByteCompiler(policy=AssignmentPolicy.HEURISTIC_DUAL, deterministic=True, seed=seed_1)
        art1 = c1.compile(source_code)

        c2 = WraithByteCompiler(policy=AssignmentPolicy.HEURISTIC_DUAL, deterministic=True, seed=seed_2)
        art2 = c2.compile(source_code)

        leaked_idents = 0
        for ident in sensitive_identifiers:
            pattern = rf"\b{re.escape(ident)}\b"
            if re.search(pattern, art1.luau_code):
                leaked_idents += 1
        ident_leak_ratio = leaked_idents / max(1, len(sensitive_identifiers))

        leaked_strs = 0
        for s in sensitive_strings:
            if s in art1.luau_code or s.encode("utf-8") in art1.wb1a_blob or s.encode("utf-8") in art1.wb1b_blob:
                leaked_strs += 1
        str_leak_ratio = leaked_strs / max(1, len(sensitive_strings))

        ent_a = cls.shannon_entropy(art1.wb1a_blob)
        ent_b = cls.shannon_entropy(art1.wb1b_blob)

        sim_a = cls.byte_position_similarity(art1.wb1a_blob, art2.wb1a_blob)
        sim_b = cls.byte_position_similarity(art1.wb1b_blob, art2.wb1b_blob)

        op_matches_a = sum(
            1
            for k, v in art1.build_config.vm_a_profile.opcode_map.items()
            if art2.build_config.vm_a_profile.opcode_map.get(k) == v
        )
        op_matches_b = sum(
            1
            for k, v in art1.build_config.vm_b_profile.opcode_map.items()
            if art2.build_config.vm_b_profile.opcode_map.get(k) == v
        )
        total_ops = len(art1.build_config.vm_a_profile.opcode_map) + len(art1.build_config.vm_b_profile.opcode_map)
        opcode_overlap = (op_matches_a + op_matches_b) / max(1, total_ops)

        from wraithbyte.serialization import OpaqueRuntimeLayout
        spec1 = OpaqueRuntimeLayout.from_seed(art1.build_config.master_seed).cipher_spec
        spec2 = OpaqueRuntimeLayout.from_seed(art2.build_config.master_seed).cipher_spec

        dual_sep = (
            spec1 is not None
            and spec2 is not None
            and art1.wb1a_blob[:4] == spec1.magic_a
            and art1.wb1b_blob[:4] == spec1.magic_b
            and art1.wb1a_blob[:4] != art2.wb1a_blob[:4]
            and art1.wb1b_blob[:4] != art2.wb1b_blob[:4]
            and art1.manifest.vm_a_function_count >= 1
            and art1.manifest.vm_b_function_count >= 1
            and len(art1.vma_prototypes) >= 1
            and len(art1.vmb_prototypes) >= 1
            and "vma_execute" not in art1.luau_code
            and "vmb_execute" not in art1.luau_code
            and "vma_decode_blob" not in art1.luau_code
            and "vmb_decode_blob" not in art1.luau_code
            and ".op" not in art1.luau_code
        )

        return StaticAnalysisReport(
            source_identifier_leak_ratio=ident_leak_ratio,
            string_literal_plaintext_leak_ratio=str_leak_ratio,
            wb1a_shannon_entropy_bits_per_byte=round(ent_a, 4),
            wb1b_shannon_entropy_bits_per_byte=round(ent_b, 4),
            cross_build_wb1a_byte_similarity=round(sim_a, 4),
            cross_build_wb1b_byte_similarity=round(sim_b, 4),
            cross_build_opcode_overlap_ratio=round(opcode_overlap, 4),
            dual_vm_architectural_separation_verified=dual_sep,
            function_count_total=len(art1.ir_module.functions),
            function_count_vm_a=art1.manifest.vm_a_function_count,
            function_count_vm_b=art1.manifest.vm_b_function_count,
        )
