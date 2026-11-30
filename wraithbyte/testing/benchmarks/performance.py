from dataclasses import asdict, dataclass
import time
import tracemalloc

from wraithbyte.compiler.pipeline import WraithByteCompiler
from wraithbyte.testing.differential import execute_luau_code
from wraithbyte.virtualization.assignment import AssignmentPolicy


@dataclass(frozen=True)
class PerformanceBenchmarkReport:
    compilation_time_ms: float
    peak_compile_memory_kb: float
    source_size_bytes: int
    protected_output_size_bytes: int
    wb1a_bytecode_bytes: int
    wb1b_bytecode_bytes: int
    size_expansion_ratio: float
    native_execution_time_ms: float
    vm_a_execution_time_ms: float
    vm_b_execution_time_ms: float
    dual_vm_execution_time_ms: float
    vm_a_overhead_ratio: float
    vm_b_overhead_ratio: float
    dual_vm_overhead_ratio: float

    def to_dict(self) -> dict:
        return asdict(self)


class PerformanceBenchmarker:
    @classmethod
    def run_benchmark(cls, source_code: str, seed: int = 777) -> PerformanceBenchmarkReport:
        t0 = time.perf_counter()
        ref_res = execute_luau_code(source_code)
        native_ms = (time.perf_counter() - t0) * 1000.0
        if ref_res.exit_code != 0:
            raise RuntimeError(f"Benchmark reference program failed: {ref_res.stderr}")

        tracemalloc.start()
        c_start = time.perf_counter()
        dual_compiler = WraithByteCompiler(policy=AssignmentPolicy.HEURISTIC_DUAL, deterministic=True, seed=seed)
        dual_art = dual_compiler.compile(source_code)
        compile_ms = (time.perf_counter() - c_start) * 1000.0
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        vma_art = WraithByteCompiler(policy=AssignmentPolicy.VM_A_ONLY, deterministic=True, seed=seed).compile(source_code)
        vmb_art = WraithByteCompiler(policy=AssignmentPolicy.VM_B_ONLY, deterministic=True, seed=seed).compile(source_code)

        t_a0 = time.perf_counter()
        res_a = execute_luau_code(vma_art.luau_code)
        vma_ms = (time.perf_counter() - t_a0) * 1000.0

        t_b0 = time.perf_counter()
        res_b = execute_luau_code(vmb_art.luau_code)
        vmb_ms = (time.perf_counter() - t_b0) * 1000.0

        t_d0 = time.perf_counter()
        res_d = execute_luau_code(dual_art.luau_code)
        dual_ms = (time.perf_counter() - t_d0) * 1000.0

        assert res_a.stdout == ref_res.stdout
        assert res_b.stdout == ref_res.stdout
        assert res_d.stdout == ref_res.stdout

        src_bytes = len(source_code.encode("utf-8"))
        out_bytes = len(dual_art.luau_code.encode("utf-8"))
        base_native = max(0.1, native_ms)

        return PerformanceBenchmarkReport(
            compilation_time_ms=round(compile_ms, 3),
            peak_compile_memory_kb=round(peak_bytes / 1024.0, 2),
            source_size_bytes=src_bytes,
            protected_output_size_bytes=out_bytes,
            wb1a_bytecode_bytes=len(dual_art.wb1a_blob),
            wb1b_bytecode_bytes=len(dual_art.wb1b_blob),
            size_expansion_ratio=round(out_bytes / max(1, src_bytes), 2),
            native_execution_time_ms=round(native_ms, 3),
            vm_a_execution_time_ms=round(vma_ms, 3),
            vm_b_execution_time_ms=round(vmb_ms, 3),
            dual_vm_execution_time_ms=round(dual_ms, 3),
            vm_a_overhead_ratio=round(vma_ms / base_native, 2),
            vm_b_overhead_ratio=round(vmb_ms / base_native, 2),
            dual_vm_overhead_ratio=round(dual_ms / base_native, 2),
        )
