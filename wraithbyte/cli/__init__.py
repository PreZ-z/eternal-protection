import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys

from wraithbyte.compiler.diagnostics import WraithCompilerError
from wraithbyte.compiler.parser import LuauParser
from wraithbyte.compiler.pipeline import WraithByteCompiler
from wraithbyte.compiler.renamer import LuauASTCodegen, RenamingStyle, ScopeAwareRenamer
from wraithbyte.compiler.transforms import ASTObfuscationConfig, ASTObfuscationPipeline
from wraithbyte.testing.benchmarks import PerformanceBenchmarker, StaticAnalysisEvaluator
from wraithbyte.testing.differential import run_differential_test
from wraithbyte.virtualization.assignment import AssignmentPolicy


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wraithbyte",
        description="WraithByte — Advanced Luau Dual-Virtualization Compiler Platform",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_compile = sub.add_parser("compile", help="Compile a Luau script into a dual-virtualized artifact")
    p_compile.add_argument("input", type=str, help="Path to input .luau source file")
    p_compile.add_argument("-o", "--output", type=str, required=True, help="Path to output protected .luau file")
    p_compile.add_argument("--manifest", type=str, default=None, help="Optional path to output JSON integrity manifest")
    p_compile.add_argument(
        "--policy",
        type=str,
        default=AssignmentPolicy.HEURISTIC_DUAL.value,
        choices=[p.value for p in AssignmentPolicy],
        help="Function-level VM assignment policy",
    )
    p_compile.add_argument(
        "--rename-style",
        type=str,
        default=RenamingStyle.MANGLED_COMPACT.value,
        choices=[s.value for s in RenamingStyle],
        help="Scope-aware identifier renaming style",
    )
    p_compile.add_argument(
        "--no-rename-runtime",
        action="store_true",
        help="Disable scope-aware AST renaming on the generated Dual-VM runtime script",
    )
    p_compile.add_argument(
        "--no-minify",
        action="store_true",
        help="Disable single-line minification of the generated Luau runtime",
    )
    p_compile.add_argument("--ast-mba", action="store_true", help="Apply polymorphic MBA constant rewriting before VM lowering")
    p_compile.add_argument("--ast-cff", action="store_true", help="Apply affine-masked BST control-flow flattening before VM lowering")
    p_compile.add_argument("--ast-predicates", action="store_true", help="Inject number-theoretic opaque predicates before VM lowering")
    p_compile.add_argument("--ast-dead-code", action="store_true", help="Weave contextual dead code before VM lowering")
    p_compile.add_argument("--runtime-string-vault", action="store_true", help="Encrypt runtime string literals into a calibrated sharded vault")
    p_compile.add_argument(
        "--no-anti-tamper",
        action="store_true",
        help="Disable runtime anti-env-logger and integrity poisoning checks",
    )
    p_compile.add_argument(
        "--anti-tamper",
        action="store_true",
        help="Explicitly enable runtime anti-env-logger and integrity poisoning checks (enabled by default)",
    )
    p_compile.add_argument("--no-optimize", action="store_true", help="Disable IR optimizer (constant folding, DCE, slot compaction)")
    p_compile.add_argument("--seed", type=str, default="0x9F86D081884C7D65", help="Build diversification seed")
    p_compile.add_argument(
        "--non-deterministic",
        action="store_true",
        help="Use non-deterministic cryptographic randomness for build diversification",
    )

    p_ast = sub.add_parser(
        "ast-obfuscate",
        help="Run non-VM AST obfuscation (Affine CFF, Number-Theoretic Predicates, Polymorphic MBA, Sharded String Vault, Scope Renamer)",
    )
    p_ast.add_argument("input", type=str, help="Path to input .luau source file")
    p_ast.add_argument("-o", "--output", type=str, required=True, help="Path to output obfuscated .luau file")
    p_ast.add_argument("--seed", type=str, default="0x9F86D081884C7D65")
    p_ast.add_argument("--no-cff", action="store_true", help="Disable affine-masked control-flow flattening")
    p_ast.add_argument("--no-predicates", action="store_true", help="Disable number-theoretic opaque predicates")
    p_ast.add_argument("--no-dead-code", action="store_true", help="Disable contextual dead-code weaving")
    p_ast.add_argument("--no-mba", action="store_true", help="Disable polymorphic MBA constant rewriting")
    p_ast.add_argument("--no-string-vault", action="store_true", help="Disable sharded string vault encryption")
    p_ast.add_argument("--no-minify", action="store_true", help="Emit formatted multi-line output instead of single-line")

    p_rename = sub.add_parser("rename", help="Run standalone scope-aware identifier renaming on a Luau script")
    p_rename.add_argument("input", type=str, help="Path to input .luau source file")
    p_rename.add_argument("-o", "--output", type=str, required=True, help="Path to output renamed .luau file")
    p_rename.add_argument(
        "--style",
        type=str,
        default=RenamingStyle.MANGLED_COMPACT.value,
        choices=[s.value for s in RenamingStyle],
    )
    p_rename.add_argument("--seed", type=str, default="0x9F86D081884C7D65")
    p_rename.add_argument("--no-reuse", action="store_true", help="Disable disjoint lexical scope slot reuse")
    p_rename.add_argument("--minify", action="store_true", help="Emit single-line minified Luau output")
    p_rename.add_argument("--symbol-map", type=str, default=None, help="Optional JSON output path for symbol map")

    p_verify = sub.add_parser("verify", help="Compile and differentially verify execution against the Luau runtime")
    p_verify.add_argument("input", type=str, help="Path to input .luau source file")
    p_verify.add_argument(
        "--policy",
        type=str,
        default=AssignmentPolicy.HEURISTIC_DUAL.value,
        choices=[p.value for p in AssignmentPolicy],
    )
    p_verify.add_argument("--seed", type=str, default="0x9F86D081884C7D65")
    p_verify.add_argument("--roblox-harness", action="store_true", help="Enable Roblox compatibility test prelude")

    p_eval = sub.add_parser("evaluate", help="Run quantitative static-analysis and performance evaluation on a script")
    p_eval.add_argument("input", type=str, help="Path to input .luau source file")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "compile":
            src_path = Path(args.input)
            code = src_path.read_text(encoding="utf-8")
            compiler = WraithByteCompiler(
                policy=AssignmentPolicy(args.policy),
                deterministic=not args.non_deterministic,
                seed=args.seed,
                enable_renamer=True,
                renaming_style=RenamingStyle(args.rename_style),
                rename_runtime_vm=not args.no_rename_runtime,
                minify_runtime=not args.no_minify,
                enable_ast_mba=args.ast_mba,
                enable_ast_cff=args.ast_cff,
                enable_ast_predicates=args.ast_predicates,
                enable_ast_dead_code=args.ast_dead_code,
                enable_runtime_string_vault=args.runtime_string_vault,
                enable_anti_tamper=not args.no_anti_tamper,
                enable_ir_optimizer=not args.no_optimize,
            )
            artifact = compiler.compile(code, file_name=src_path.name)
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(artifact.luau_code, encoding="utf-8")

            if args.manifest:
                man_path = Path(args.manifest)
                man_path.parent.mkdir(parents=True, exist_ok=True)
                man_path.write_text(artifact.manifest.to_json(), encoding="utf-8")

            summary = {
                "status": "OK",
                "build_id": artifact.manifest.build_id,
                "epoch_token": artifact.manifest.epoch_token,
                "feature_mask": artifact.manifest.feature_mask,
                "vm_a_functions": artifact.manifest.vm_a_function_count,
                "vm_b_functions": artifact.manifest.vm_b_function_count,
                "wb1a_bytes": len(artifact.wb1a_blob),
                "wb1b_bytes": len(artifact.wb1b_blob),
                "source_bindings_renamed": (
                    artifact.source_renamer_result.total_bindings_renamed
                    if artifact.source_renamer_result
                    else 0
                ),
                "metadata_sha256": artifact.manifest.metadata_sha256,
                "merkle_root_sha256": artifact.manifest.merkle_root_sha256,
            }
            print(json.dumps(summary, indent=2))
            return 0

        if args.command == "ast-obfuscate":
            src_path = Path(args.input)
            code = src_path.read_text(encoding="utf-8")
            cfg = ASTObfuscationConfig(
                enable_cff=not args.no_cff,
                enable_opaque_predicates=not args.no_predicates,
                enable_dead_code=not args.no_dead_code,
                enable_mba_numbers=not args.no_mba,
                enable_string_vault=not args.no_string_vault,
                enable_renamer=True,
                minify=not args.no_minify,
            )
            pipe = ASTObfuscationPipeline(config=cfg, seed=args.seed.encode("utf-8"))
            res = pipe.obfuscate(code, file_name=src_path.name)
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(res.luau_code, encoding="utf-8")
            print(
                json.dumps(
                    {
                        "status": "AST_OBFUSCATED",
                        "total_bindings_renamed": (
                            res.renamer_result.total_bindings_renamed if res.renamer_result else 0
                        ),
                        "unique_names_emitted": (
                            res.renamer_result.unique_names_emitted if res.renamer_result else 0
                        ),
                        "output_bytes": len(res.luau_code.encode("utf-8")),
                    },
                    indent=2,
                )
            )
            return 0

        if args.command == "rename":
            src_path = Path(args.input)
            code = src_path.read_text(encoding="utf-8")
            prog = LuauParser.parse_source(code, file_name=src_path.name)
            renamer = ScopeAwareRenamer(
                style=RenamingStyle(args.style),
                seed=args.seed,
                enable_slot_reuse=not args.no_reuse,
            )
            res = renamer.rename_program(prog)
            out_luau = LuauASTCodegen.emit(res.renamed_program, minify=args.minify) + "\n"
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(out_luau, encoding="utf-8")

            if args.symbol_map:
                sm_path = Path(args.symbol_map)
                sm_path.parent.mkdir(parents=True, exist_ok=True)
                sm_path.write_text(
                    json.dumps([asdict(e) for e in res.symbol_map], indent=2),
                    encoding="utf-8",
                )

            print(
                json.dumps(
                    {
                        "status": "RENAMED",
                        "style": args.style,
                        "total_bindings_renamed": res.total_bindings_renamed,
                        "unique_names_emitted": res.unique_names_emitted,
                        "reuse_ratio": res.reuse_ratio,
                        "observed_globals": list(res.observed_globals),
                    },
                    indent=2,
                )
            )
            return 0

        if args.command == "verify":
            src_path = Path(args.input)
            code = src_path.read_text(encoding="utf-8")
            res = run_differential_test(
                source_code=code,
                policy=AssignmentPolicy(args.policy),
                deterministic=True,
                seed=args.seed,
                with_roblox_harness=args.roblox_harness,
            )
            if not res.passed:
                print("DIFFERENTIAL VERIFICATION FAILED", file=sys.stderr)
                print(f"Reference stdout:\n{res.reference.stdout}", file=sys.stderr)
                print(f"Virtualized stdout:\n{res.virtualized.stdout}", file=sys.stderr)
                print(f"Virtualized stderr:\n{res.virtualized.stderr}", file=sys.stderr)
                return 1
            print(
                json.dumps(
                    {
                        "status": "VERIFIED",
                        "stdout": res.virtualized.stdout,
                        "vm_a_functions": res.artifact.manifest.vm_a_function_count,
                        "vm_b_functions": res.artifact.manifest.vm_b_function_count,
                    },
                    indent=2,
                )
            )
            return 0

        if args.command == "evaluate":
            src_path = Path(args.input)
            code = src_path.read_text(encoding="utf-8")
            static_rep = StaticAnalysisEvaluator.evaluate(code, [], [])
            perf_rep = PerformanceBenchmarker.run_benchmark(code)
            print(
                json.dumps(
                    {
                        "static_analysis": static_rep.to_dict(),
                        "performance": perf_rep.to_dict(),
                    },
                    indent=2,
                )
            )
            return 0

    except WraithCompilerError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    return 0
