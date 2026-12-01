from dataclasses import dataclass

from wraithbyte.compiler.ir import IRModule, WraithIRGenerator, WraithIRValidator
from wraithbyte.compiler.parser import LuauParser
from wraithbyte.compiler.renamer import (
    LuauASTCodegen,
    RenamerResult,
    RenamingStyle,
    ScopeAwareRenamer,
)
from wraithbyte.compiler.transforms import (
    AffineControlFlowFlattener,
    ContextualDeadCodeWeaver,
    NumberTheoreticOpaquePredicates,
    PolymorphicMBARewriter,
)
from wraithbyte.compiler.semantic import LuauSemanticAnalyzer
from wraithbyte.diversification import BuildDiversificationConfig
from wraithbyte.integrity import ArtifactIntegrityManifest, IntegrityManager
from wraithbyte.serialization import OpaqueRuntimeLayout, apply_outer_xor, compute_blob_hash
from wraithbyte.virtualization.assignment import (
    AssignmentPolicy,
    ModuleAssignmentPlan,
    VMAssignmentEngine,
    VMTarget,
)
from wraithbyte.virtualization.bridge import CrossVMBridgeGenerator
from wraithbyte.virtualization.vm_a.bytecode import (
    VMAPrototype,
    VMA_ALL_MNEMONICS,
    WB1ASerializer,
)
from wraithbyte.virtualization.vm_a.compiler import VMACompilerBackend
from wraithbyte.virtualization.vm_a.runtime import VMARuntimeGenerator
from wraithbyte.virtualization.vm_b.bytecode import (
    VMBPrototype,
    VMB_ALL_MNEMONICS,
    WB1BSerializer,
)
from wraithbyte.virtualization.vm_b.compiler import VMBCompilerBackend
from wraithbyte.virtualization.vm_b.runtime import VMBRuntimeGenerator


@dataclass(frozen=True)
class WraithCompilationArtifact:
    luau_code: str
    wb1a_blob: bytes
    wb1b_blob: bytes
    ir_module: IRModule
    assignment_plan: ModuleAssignmentPlan
    build_config: BuildDiversificationConfig
    manifest: ArtifactIntegrityManifest
    vma_prototypes: tuple[VMAPrototype, ...]
    vmb_prototypes: tuple[VMBPrototype, ...]
    source_renamer_result: RenamerResult | None = None
    runtime_renamer_result: RenamerResult | None = None


class WraithByteCompiler:
    def __init__(
        self,
        policy: AssignmentPolicy = AssignmentPolicy.HEURISTIC_DUAL,
        deterministic: bool = True,
        seed: int | str | bytes | None = None,
        explicit_overrides: dict[str | int, VMTarget | str] | None = None,
        enable_renamer: bool = True,
        renaming_style: RenamingStyle = RenamingStyle.MANGLED_COMPACT,
        rename_runtime_vm: bool = True,
        minify_runtime: bool = True,
        enable_ast_mba: bool = False,
        enable_ast_cff: bool = False,
        enable_ast_predicates: bool = False,
        enable_ast_dead_code: bool = False,
        enable_anti_tamper: bool = False,
        enable_ir_optimizer: bool = True,
    ) -> None:
        self.policy = policy
        self.deterministic = deterministic
        self.seed = seed
        self.explicit_overrides = explicit_overrides
        self.enable_renamer = enable_renamer
        self.renaming_style = renaming_style
        self.rename_runtime_vm = rename_runtime_vm
        self.minify_runtime = minify_runtime
        self.enable_ast_mba = enable_ast_mba
        self.enable_ast_cff = enable_ast_cff
        self.enable_ast_predicates = enable_ast_predicates
        self.enable_ast_dead_code = enable_ast_dead_code
        self.enable_anti_tamper = enable_anti_tamper
        self.enable_ir_optimizer = enable_ir_optimizer

    def compile(self, source_code: str, file_name: str = "<input.luau>") -> WraithCompilationArtifact:
        raw_program = LuauParser.parse_source(source_code, file_name=file_name)

        build_config = BuildDiversificationConfig.create(
            deterministic=self.deterministic,
            seed=self.seed,
            vma_mnemonics=VMA_ALL_MNEMONICS,
            vmb_mnemonics=VMB_ALL_MNEMONICS,
        )

        at_cfg = None
        if self.enable_anti_tamper:
            from wraithbyte.security import AntiTamperInjector
            at_cfg = AntiTamperInjector.derive_config(build_config.master_seed)
            at_source = AntiTamperInjector.generate_luau_source(at_cfg)
            source_code = at_source + "\n" + source_code
            raw_program = LuauParser.parse_source(source_code, file_name=file_name)

        remapped_overrides: dict[str | int, VMTarget | str] | None = (
            dict(self.explicit_overrides) if self.explicit_overrides else None
        )
        source_renamer_res: RenamerResult | None = None

        if self.enable_ast_cff:
            raw_program = AffineControlFlowFlattener(seed=build_config.master_seed + b"_PRE_CFF").transform_program(raw_program)
        if self.enable_ast_predicates:
            raw_program = NumberTheoreticOpaquePredicates(seed=build_config.master_seed + b"_PRE_OPRED").transform_program(raw_program)
        if self.enable_ast_dead_code:
            raw_program = ContextualDeadCodeWeaver(seed=build_config.master_seed + b"_PRE_DCODE", decoy_functions=1).transform_program(raw_program)
        if self.enable_ast_mba:
            raw_program = PolymorphicMBARewriter(seed=build_config.master_seed + b"_PRE_MBA", depth=2).transform_program(raw_program)

        if self.enable_renamer:
            renamer = ScopeAwareRenamer(
                style=self.renaming_style,
                seed=build_config.master_seed + b"_SRC_RENAMER",
                enable_slot_reuse=True,
            )
            source_renamer_res = renamer.rename_program(raw_program)
            program = source_renamer_res.renamed_program
            if remapped_overrides is not None:
                for entry in source_renamer_res.symbol_map:
                    if entry.original_name in remapped_overrides:
                        remapped_overrides[entry.obfuscated_name] = remapped_overrides[entry.original_name]
        else:
            program = raw_program

        semantic_result = LuauSemanticAnalyzer().analyze(program)
        ir_module = WraithIRGenerator(semantic_result).generate()
        WraithIRValidator().validate(ir_module)

        if self.enable_ir_optimizer:
            from wraithbyte.compiler.ir.optimizer import IROptimizer
            ir_module = IROptimizer().optimize(ir_module)

        assignment_engine = VMAssignmentEngine(
            policy=self.policy,
            explicit_overrides=remapped_overrides,
            master_seed=build_config.master_seed,
        )
        plan = assignment_engine.assign(ir_module)

        vma_backend = VMACompilerBackend()
        vmb_backend = VMBCompilerBackend()

        vma_protos: list[VMAPrototype] = []
        vmb_protos: list[VMBPrototype] = []

        for ir_proto in ir_module.functions:
            target = plan.target_for(ir_proto.func_id)
            if target == VMTarget.VM_A:
                vma_protos.append(vma_backend.compile_prototype(ir_proto))
            else:
                vmb_protos.append(vmb_backend.compile_prototype(ir_proto))

        opaque_layout = OpaqueRuntimeLayout.from_seed(build_config.master_seed)

        a = build_config.vm_a_profile
        wb1a_blob = WB1ASerializer.serialize(
            prototypes=vma_protos,
            opcode_map=a.opcode_map,
            layout_id=a.layout_permutation_id,
            key_seed_salt=a.key_seed_salt,
            const_xor_key=a.const_xor_key,
            master_seed=build_config.master_seed,
            header_order_a=opaque_layout.header_order_a,
            opcode_aliases=a.opcode_aliases,
            handler_shuffle=a.handler_shuffle,
            const_stride=a.const_stride,
            inst_pmix_lo=a.inst_pmix_lo,
            inst_pmix_hi=a.inst_pmix_hi,
            inst_imix_lo=a.inst_imix_lo,
            inst_imix_hi=a.inst_imix_hi,
            str_iv_lo=a.str_iv_lo,
            str_iv_hi=a.str_iv_hi,
        )

        b = build_config.vm_b_profile
        wb1b_blob = WB1BSerializer.serialize(
            prototypes=vmb_protos,
            opcode_map=b.opcode_map,
            stream_iv=b.stream_iv,
            const_add_key=b.const_add_key,
            master_seed=build_config.master_seed,
            header_order_b=opaque_layout.header_order_b,
            opcode_aliases=b.opcode_aliases,
            handler_shuffle=b.handler_shuffle,
            const_stride=b.const_stride,
            stream_step=b.stream_step,
            stream_add=b.stream_add,
            str_iv_lo=b.str_iv_lo,
            str_iv_hi=b.str_iv_hi,
        )

        wb1a_full = build_config.build_metadata_bytes + wb1a_blob
        wb1a_hash = compute_blob_hash(wb1a_full)
        wb1a_for_b85 = apply_outer_xor(wb1a_full, opaque_layout.outer_xor_iv_a, opaque_layout.outer_xor_mult_a, opaque_layout.outer_xor_add_a)

        wb1b_full = build_config.build_metadata_bytes + wb1b_blob
        wb1b_hash = compute_blob_hash(wb1b_full)
        wb1b_for_b85 = apply_outer_xor(wb1b_full, opaque_layout.outer_xor_iv_b, opaque_layout.outer_xor_mult_b, opaque_layout.outer_xor_add_b)

        manifest = IntegrityManager.create_and_verify_manifest(
            source_sha256=ir_module.source_sha256,
            wb1a_blob=wb1a_blob,
            wb1b_blob=wb1b_blob,
            plan=plan,
            build_config=build_config,
        )

        prelude_luau = CrossVMBridgeGenerator.generate_luau_prelude(opaque_layout)
        vma_runtime_luau = VMARuntimeGenerator.generate_luau_runtime(
            profile=build_config.vm_a_profile,
            wb1a_blob=wb1a_for_b85,
            layout=opaque_layout,
            blob_hash=wb1a_hash,
        )
        vmb_runtime_luau = VMBRuntimeGenerator.generate_luau_runtime(
            profile=build_config.vm_b_profile,
            wb1b_blob=wb1b_for_b85,
            layout=opaque_layout,
            blob_hash=wb1b_hash,
        )
        bridge_luau = CrossVMBridgeGenerator.generate_luau_bridge(
            plan=plan,
            entry_func_id=ir_module.entry_func_id,
            layout=opaque_layout,
            at_cfg=at_cfg,
        )

        raw_runtime_luau = (
            "return (function("
            "_wb_floor, _wb_byte, _wb_char, _wb_unpack_f, _wb_concat, "
            "_wb_pack, _wb_unpack, _wb_type, _wb_getmt, _wb_setmt, _wb_next, _wb_getfenv, "
            "_wb_bxor, _wb_band, _wb_bor, _wb_lshift, _wb_rshift, ...)\n"
            f"{prelude_luau}\n"
            f"{vma_runtime_luau}\n"
            f"{vmb_runtime_luau}\n"
            f"{bridge_luau}\n"
            "end)("
            "math.floor, string.byte, string.char, string.unpack, table.concat, "
            "table.pack, table.unpack, type, getmetatable, setmetatable, next, (getfenv or false), "
            "bit32.bxor, bit32.band, bit32.bor, bit32.lshift, bit32.rshift, ...)\n"
        )

        if self.enable_ast_mba or self.enable_ast_predicates:
            rt_prog_pre = LuauParser.parse_source(raw_runtime_luau, file_name="<wraith_runtime_pre.luau>")
            if self.enable_ast_predicates:
                rt_prog_pre = NumberTheoreticOpaquePredicates(seed=build_config.master_seed + b"_RT_OPRED").transform_program(rt_prog_pre)
            if self.enable_ast_mba:
                rt_prog_pre = PolymorphicMBARewriter(seed=build_config.master_seed + b"_RT_MBA", depth=2).transform_program(rt_prog_pre)
            raw_runtime_luau = LuauASTCodegen.emit(rt_prog_pre, minify=False)

        runtime_renamer_res: RenamerResult | None = None

        if self.rename_runtime_vm:
            rt_prog = LuauParser.parse_source(raw_runtime_luau, file_name="<wraith_runtime.luau>")
            rt_renamer = ScopeAwareRenamer(
                style=self.renaming_style,
                seed=build_config.master_seed + b"_RT_RENAMER",
                enable_slot_reuse=True,
            )
            runtime_renamer_res = rt_renamer.rename_program(rt_prog)
            emitted_body = LuauASTCodegen.emit(
                runtime_renamer_res.renamed_program,
                minify=self.minify_runtime,
            )
            full_luau_output = emitted_body + "\n"
        else:
            full_luau_output = raw_runtime_luau

        return WraithCompilationArtifact(
            luau_code=full_luau_output,
            wb1a_blob=wb1a_blob,
            wb1b_blob=wb1b_blob,
            ir_module=ir_module,
            assignment_plan=plan,
            build_config=build_config,
            manifest=manifest,
            vma_prototypes=tuple(vma_protos),
            vmb_prototypes=tuple(vmb_protos),
            source_renamer_result=source_renamer_res,
            runtime_renamer_result=runtime_renamer_res,
        )
