from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from wraithbyte.security.antitamper_gen import (
    AntiTamperBuildReport,
    AntiTamperDiversityRegistry,
    PolymorphicAntiTamperGenerator,
)

if TYPE_CHECKING:
    from wraithbyte.diversification import WraithDRBG
    from wraithbyte.serialization import OpaqueRuntimeLayout


@dataclass(frozen=True)
class RuntimeEnvIntegritySpec:
    poison_mask_a: int
    poison_mask_b: int
    seed_material: bytes = b""

    @classmethod
    def derive(cls, drbg: "WraithDRBG", master_seed: bytes = b"") -> "RuntimeEnvIntegritySpec":
        pm_a = drbg.rand_range(0x11, 0xEF) | 1
        pm_b = drbg.rand_range(0x11, 0xEF) | 1
        if pm_b == pm_a:
            pm_b = ((pm_b + 2) & 0xFF) | 1
        seed_mat = master_seed if master_seed else drbg.randbytes(32)
        return cls(
            poison_mask_a=pm_a,
            poison_mask_b=pm_b,
            seed_material=seed_mat,
        )


def emit_env_integrity_prelude_with_report(
    master_seed: bytes,
    deterministic: bool = True,
    registry: AntiTamperDiversityRegistry | None = None,
    strict_reject: bool = False,
) -> AntiTamperBuildReport:
    return PolymorphicAntiTamperGenerator.generate_verified(
        master_seed=master_seed,
        deterministic=deterministic,
        registry=registry,
        strict_reject=strict_reject,
    )


def emit_env_integrity_prelude(
    spec: RuntimeEnvIntegritySpec,
    layout: "OpaqueRuntimeLayout | None" = None,
    drbg: "WraithDRBG | None" = None,
    expected_hash_a: int = 0,
    expected_hash_b: int = 0,
    outer_key_a: int = 0,
    outer_key_b: int = 0,
    deterministic: bool = True,
    registry: AntiTamperDiversityRegistry | None = None,
) -> tuple[str, str, str]:
    seed_bytes = spec.seed_material
    if not seed_bytes and drbg is not None:
        seed_bytes = drbg.randbytes(32)
    report = PolymorphicAntiTamperGenerator.generate_verified(
        master_seed=seed_bytes or b"WRAITH_POLY_AT_FALLBACK",
        deterministic=deterministic,
        registry=registry,
    )
    return report.raw_antitamper_luau, report.guard_var_name, report.delta_var_name
