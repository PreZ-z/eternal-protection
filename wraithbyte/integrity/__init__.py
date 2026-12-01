from dataclasses import asdict, dataclass
import hashlib
import hmac
import json

from wraithbyte.diversification import BuildDiversificationConfig
from wraithbyte.virtualization.assignment import ModuleAssignmentPlan, VMTarget
from wraithbyte.virtualization.vm_a.validator import VMABytecodeValidationError, VMABytecodeValidator
from wraithbyte.virtualization.vm_b.validator import VMBBytecodeValidationError, VMBBytecodeValidator


class ArtifactIntegrityError(Exception):
    pass


@dataclass(frozen=True)
class ArtifactIntegrityManifest:
    format_version: str
    compiler_version: str
    build_id: str
    deterministic_mode: bool
    source_sha256: str
    wb1a_sha256: str
    wb1b_sha256: str
    bridge_routes_sha256: str
    merkle_root_sha256: str
    vm_a_function_count: int
    vm_b_function_count: int
    hmac_sha256_signature: str

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, sort_keys=True)


class IntegrityManager:
    FORMAT_VERSION = "1.0"
    COMPILER_VERSION = "1.0.0"

    @classmethod
    def _canonical_routes_bytes(cls, plan: ModuleAssignmentPlan) -> bytes:
        entries = [
            {"func_id": fid, "target_vm": dec.target_vm.value}
            for fid, dec in sorted(plan.decisions.items())
        ]
        return json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def _compute_merkle_root(
        cls,
        source_sha256: str,
        wb1a_sha256: str,
        wb1b_sha256: str,
        routes_sha256: str,
    ) -> str:
        left = hashlib.sha256(f"{source_sha256}:{wb1a_sha256}".encode("utf-8")).hexdigest()
        right = hashlib.sha256(f"{wb1b_sha256}:{routes_sha256}".encode("utf-8")).hexdigest()
        return hashlib.sha256(f"{left}:{right}".encode("utf-8")).hexdigest()

    @classmethod
    def create_and_verify_manifest(
        cls,
        source_sha256: str,
        wb1a_blob: bytes,
        wb1b_blob: bytes,
        plan: ModuleAssignmentPlan,
        build_config: BuildDiversificationConfig,
    ) -> ArtifactIntegrityManifest:
        known_protos = set(plan.decisions.keys())

        from wraithbyte.serialization import OpaqueRuntimeLayout
        layout = OpaqueRuntimeLayout.from_seed(build_config.master_seed)

        try:
            a = build_config.vm_a_profile
            vma_count = VMABytecodeValidator().validate_blob(
                blob=wb1a_blob,
                inverse_opcode_map=a.inverse_opcode_map,
                const_xor_key=a.const_xor_key,
                master_seed=build_config.master_seed,
                header_order_a=layout.header_order_a,
                known_proto_ids=known_protos,
                const_stride=a.const_stride,
                inst_pmix_lo=a.inst_pmix_lo,
                inst_pmix_hi=a.inst_pmix_hi,
                inst_imix_lo=a.inst_imix_lo,
                inst_imix_hi=a.inst_imix_hi,
                str_iv_lo=a.str_iv_lo,
                str_iv_hi=a.str_iv_hi,
            )
        except VMABytecodeValidationError as exc:
            raise ArtifactIntegrityError(f"VM-A structural validation failed: {exc}") from exc

        try:
            bp = build_config.vm_b_profile
            vmb_count = VMBBytecodeValidator().validate_blob(
                blob=wb1b_blob,
                inverse_opcode_map=bp.inverse_opcode_map,
                const_add_key=bp.const_add_key,
                master_seed=build_config.master_seed,
                header_order_b=layout.header_order_b,
                known_proto_ids=known_protos,
                const_stride=bp.const_stride,
                stream_step=bp.stream_step,
                stream_add=bp.stream_add,
                str_iv_lo=bp.str_iv_lo,
                str_iv_hi=bp.str_iv_hi,
            )
        except VMBBytecodeValidationError as exc:
            raise ArtifactIntegrityError(f"VM-B structural validation failed: {exc}") from exc

        expected_a = len(plan.vm_a_func_ids())
        expected_b = len(plan.vm_b_func_ids())
        if vma_count != expected_a or vmb_count != expected_b:
            raise ArtifactIntegrityError(
                f"Cross-VM prototype count mismatch (VM-A: {vma_count}!={expected_a}, VM-B: {vmb_count}!={expected_b})"
            )

        wb1a_sha = hashlib.sha256(wb1a_blob).hexdigest()
        wb1b_sha = hashlib.sha256(wb1b_blob).hexdigest()
        routes_sha = hashlib.sha256(cls._canonical_routes_bytes(plan)).hexdigest()
        merkle_root = cls._compute_merkle_root(source_sha256, wb1a_sha, wb1b_sha, routes_sha)

        signing_payload = json.dumps(
            {
                "format_version": cls.FORMAT_VERSION,
                "compiler_version": cls.COMPILER_VERSION,
                "build_id": build_config.build_id,
                "deterministic_mode": build_config.deterministic,
                "source_sha256": source_sha256,
                "wb1a_sha256": wb1a_sha,
                "wb1b_sha256": wb1b_sha,
                "bridge_routes_sha256": routes_sha,
                "merkle_root_sha256": merkle_root,
                "vm_a_function_count": vma_count,
                "vm_b_function_count": vmb_count,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        signature = hmac.new(build_config.auth_key, signing_payload, hashlib.sha256).hexdigest()

        return ArtifactIntegrityManifest(
            format_version=cls.FORMAT_VERSION,
            compiler_version=cls.COMPILER_VERSION,
            build_id=build_config.build_id,
            deterministic_mode=build_config.deterministic,
            source_sha256=source_sha256,
            wb1a_sha256=wb1a_sha,
            wb1b_sha256=wb1b_sha,
            bridge_routes_sha256=routes_sha,
            merkle_root_sha256=merkle_root,
            vm_a_function_count=vma_count,
            vm_b_function_count=vmb_count,
            hmac_sha256_signature=signature,
        )

    @classmethod
    def verify_artifact(
        cls,
        manifest: ArtifactIntegrityManifest,
        wb1a_blob: bytes,
        wb1b_blob: bytes,
        plan: ModuleAssignmentPlan,
        build_config: BuildDiversificationConfig,
    ) -> bool:
        recomputed = cls.create_and_verify_manifest(
            source_sha256=manifest.source_sha256,
            wb1a_blob=wb1a_blob,
            wb1b_blob=wb1b_blob,
            plan=plan,
            build_config=build_config,
        )
        if not hmac.compare_digest(manifest.hmac_sha256_signature, recomputed.hmac_sha256_signature):
            raise ArtifactIntegrityError("Cryptographic HMAC-SHA256 artifact signature verification failed")
        if manifest.merkle_root_sha256 != recomputed.merkle_root_sha256:
            raise ArtifactIntegrityError("Merkle root SHA-256 mismatch")
        return True
