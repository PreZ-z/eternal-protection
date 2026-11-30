from dataclasses import dataclass
import os
import subprocess
import tempfile

from wraithbyte.compiler.pipeline import WraithByteCompiler, WraithCompilationArtifact
from wraithbyte.runtime.host import ROBLOX_COMPAT_PRELUDE
from wraithbyte.virtualization.assignment import AssignmentPolicy, VMTarget


LUAU_BIN = "/home/user/.local/bin/luau"


@dataclass(frozen=True)
class LuauExecutionResult:
    exit_code: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class DifferentialCheckResult:
    passed: bool
    reference: LuauExecutionResult
    virtualized: LuauExecutionResult
    artifact: WraithCompilationArtifact


def execute_luau_code(
    code: str,
    with_roblox_harness: bool = False,
    timeout_sec: float = 10.0,
) -> LuauExecutionResult:
    full_code = f"{ROBLOX_COMPAT_PRELUDE}\n{code}" if with_roblox_harness else code
    with tempfile.NamedTemporaryFile("w", suffix=".luau", delete=False, encoding="utf-8") as tmp:
        tmp.write(full_code)
        tmp_path = tmp.name

    try:
        proc = subprocess.run(
            [LUAU_BIN, tmp_path],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
        return LuauExecutionResult(
            exit_code=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def run_differential_test(
    source_code: str,
    policy: AssignmentPolicy = AssignmentPolicy.HEURISTIC_DUAL,
    deterministic: bool = True,
    seed: int | str | bytes | None = 42,
    explicit_overrides: dict[str | int, VMTarget | str] | None = None,
    with_roblox_harness: bool = False,
) -> DifferentialCheckResult:
    ref = execute_luau_code(source_code, with_roblox_harness=with_roblox_harness)
    compiler = WraithByteCompiler(
        policy=policy,
        deterministic=deterministic,
        seed=seed,
        explicit_overrides=explicit_overrides,
    )
    artifact = compiler.compile(source_code)
    virt = execute_luau_code(artifact.luau_code, with_roblox_harness=with_roblox_harness)
    passed = (ref.exit_code == 0) and (virt.exit_code == 0) and (ref.stdout == virt.stdout)
    return DifferentialCheckResult(
        passed=passed,
        reference=ref,
        virtualized=virt,
        artifact=artifact,
    )
