from dataclasses import dataclass
import uuid

from wraithbyte.compiler.ir import IRFunctionProto, IRModule, WraithIRGenerator, WraithIRValidator
from wraithbyte.compiler.ir.optimizer import IROptimizer
from wraithbyte.compiler.analysis.types import WraithTypeInferencePass
from wraithbyte.compiler.native_emitter import WraithNativeFunctionEmitter
from wraithbyte.compiler.parser import LuauParser
from wraithbyte.compiler.renamer import (
    LuauASTCodegen,
    RenamerResult,
    RenamingStyle,
    ScopeAwareRenamer,
)
from wraithbyte.compiler.semantic import LuauSemanticAnalyzer
from wraithbyte.compiler.transforms import (
    AffineControlFlowFlattener,
    ContextualDeadCodeWeaver,
    NumberTheoreticOpaquePredicates,
    PolymorphicMBARewriter,
    ShardedStringVaultTransform,
)
from wraithbyte.diversification import BuildDiversificationConfig
from wraithbyte.integrity import ArtifactIntegrityManifest, IntegrityManager
from wraithbyte.security.antitamper_gen import (
    AntiTamperBuildReport,
    AntiTamperDiversityRegistry,
    PolymorphicAntiTamperGenerator,
)
from wraithbyte.security.bytecode_antitamper import WraithBytecodeGuardianBuilder
from wraithbyte.security.crypto import BuildMetadataBlock, WraithCipherSpec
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
    metadata_block: BuildMetadataBlock | None = None
    native_prototypes: tuple[IRFunctionProto, ...] = ()
    anti_tamper_report: AntiTamperBuildReport | None = None


class WraithByteCompiler:
    def __init__(
        self,
        policy: AssignmentPolicy = AssignmentPolicy.HEURISTIC_DUAL,
        deterministic: bool = False,
        seed: int | str | bytes | None = None,
        explicit_overrides: dict[str | int, VMTarget | str] | None = None,
        enable_renamer: bool = True,
        renaming_style: RenamingStyle = RenamingStyle.MANGLED_COMPACT,
        rename_runtime_vm: bool = True,
        minify_runtime: bool = True,
        enable_ast_mba: bool = True,
        enable_ast_cff: bool = True,
        enable_ast_predicates: bool = True,
        enable_ast_dead_code: bool = True,
        enable_runtime_string_vault: bool = True,
        enable_anti_tamper: bool = True,
        enable_ir_optimizer: bool = True,
        diversity_registry: AntiTamperDiversityRegistry | None = None,
        strict_anti_tamper_diversity: bool = False,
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
        self.enable_runtime_string_vault = enable_runtime_string_vault
        self.enable_anti_tamper = enable_anti_tamper
        self.enable_ir_optimizer = enable_ir_optimizer
        self.diversity_registry = diversity_registry
        self.strict_anti_tamper_diversity = strict_anti_tamper_diversity

    def compile(self, source_code: str, file_name: str = "<input.luau>") -> WraithCompilationArtifact:
        raw_program = LuauParser.parse_source(source_code, file_name=file_name)

        build_config = BuildDiversificationConfig.create(
            deterministic=self.deterministic,
            seed=self.seed,
            vma_mnemonics=VMA_ALL_MNEMONICS,
            vmb_mnemonics=VMB_ALL_MNEMONICS,
        )

        remapped_overrides: dict[str | int, VMTarget | str] | None = (
            dict(self.explicit_overrides) if self.explicit_overrides else None
        )
        source_renamer_res: RenamerResult | None = None

        if self.enable_ast_dead_code:
            raw_program = ContextualDeadCodeWeaver(seed=build_config.master_seed + b"_PRE_DCODE", decoy_functions=3).transform_program(raw_program)
        if self.enable_ast_cff:
            raw_program = AffineControlFlowFlattener(seed=build_config.master_seed + b"_PRE_CFF").transform_program(raw_program)
        if self.enable_ast_predicates:
            raw_program = NumberTheoreticOpaquePredicates(seed=build_config.master_seed + b"_PRE_OPRED", density=0.5).transform_program(raw_program)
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
            ir_module = IROptimizer().optimize(ir_module)
        else:
            WraithTypeInferencePass().run_module(ir_module)

        assignment_engine = VMAssignmentEngine(
            policy=self.policy,
            explicit_overrides=remapped_overrides,
            master_seed=build_config.master_seed,
        )
        plan = assignment_engine.assign(ir_module)

        a = build_config.vm_a_profile
        b = build_config.vm_b_profile

        vma_backend = VMACompilerBackend(
            master_seed=build_config.master_seed,
            cfg_ratchet_rot=a.cfg_ratchet_rot,
            cfg_ratchet_add=a.cfg_ratchet_add,
        )
        vmb_backend = VMBCompilerBackend(
            master_seed=build_config.master_seed,
        )

        user_vma_protos: list[VMAPrototype] = []
        user_vmb_protos: list[VMBPrototype] = []
        native_protos: list[IRFunctionProto] = []

        for ir_proto in ir_module.functions:
            target = plan.target_for(ir_proto.func_id)
            if target == VMTarget.VM_A:
                user_vma_protos.append(vma_backend.compile_prototype(ir_proto))
            elif target == VMTarget.VM_B:
                user_vmb_protos.append(vmb_backend.compile_prototype(ir_proto))
            else:
                native_protos.append(ir_proto)

        opaque_layout = OpaqueRuntimeLayout.from_seed(build_config.master_seed)
        cspec = opaque_layout.cipher_spec or WraithCipherSpec.from_seed(build_config.master_seed)

        anti_tamper_report: AntiTamperBuildReport | None = None
        if self.enable_anti_tamper:
            anti_tamper_report = PolymorphicAntiTamperGenerator.generate_verified(
                master_seed=build_config.master_seed,
                deterministic=self.deterministic,
                registry=self.diversity_registry,
                strict_reject=self.strict_anti_tamper_diversity,
                embed_delta=False,
            )
            guardian_suite = WraithBytecodeGuardianBuilder.build_suite(
                build_config,
                cspec,
                combinator_mode=anti_tamper_report.plan.guardian_mode,
            )
            serialized_vma_protos = list(guardian_suite.vma_guardians) + user_vma_protos
            serialized_vmb_protos = list(guardian_suite.vmb_guardians) + user_vmb_protos
            env_keys = (guardian_suite.params.expected_k_lo, guardian_suite.params.expected_k_hi)
        else:
            serialized_vma_protos = list(user_vma_protos)
            serialized_vmb_protos = list(user_vmb_protos)
            env_keys = (0, 0)

        wb1a_blob = WB1ASerializer.serialize(
            prototypes=serialized_vma_protos,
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
            word_slice_id=a.word_slice_id,
            section_order_id=a.section_order_id,
            const_tags=a.const_tags,
            pool_secret_lo=a.pool_secret_lo,
            pool_secret_hi=a.pool_secret_hi,
            proto_secret_root=a.proto_secret_root,
            decoder_guard_seed=a.decoder_guard_seed,
            cipher_spec=cspec,
            cfg_ratchet_rot=a.cfg_ratchet_rot,
            cfg_ratchet_add=a.cfg_ratchet_add,
            pad_rot_hi=a.pad_rot_hi,
            env_keys=env_keys,
        )

        wb1b_blob = WB1BSerializer.serialize(
            prototypes=serialized_vmb_protos,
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
            varint_radix_bits=b.varint_radix_bits,
            section_order_id=b.section_order_id,
            const_tags=b.const_tags,
            pool_secret_lo=b.pool_secret_lo,
            pool_secret_hi=b.pool_secret_hi,
            proto_secret_root=b.proto_secret_root,
            decoder_guard_seed=b.decoder_guard_seed,
            cipher_spec=cspec,
            autokey_rot=b.autokey_rot,
            autokey_add=b.autokey_add,
            dispatch_xor_mask=b.dispatch_xor_mask,
            env_keys=env_keys,
        )

        meta_block = BuildMetadataBlock.create(
            spec=cspec,
            build_uuid_bytes=uuid.UUID(build_config.build_id).bytes,
            epoch_token=build_config.epoch_token,
            feature_mask=build_config.feature_mask,
            vma_count=len(user_vma_protos),
            vmb_count=len(user_vmb_protos),
            layout_id_a=a.layout_permutation_id,
            header_order_b=opaque_layout.header_order_b,
        )

        wb1a_full = meta_block.raw_bytes + wb1a_blob
        wb1a_hash = compute_blob_hash(wb1a_full, cspec.blob_hash_init, cspec.blob_hash_rot)
        wb1a_for_b85 = apply_outer_xor(
            wb1a_full,
            opaque_layout.outer_xor_iv_a,
            opaque_layout.outer_xor_mult_a,
            opaque_layout.outer_xor_add_a,
        )

        wb1b_full = meta_block.raw_bytes + wb1b_blob
        wb1b_hash = compute_blob_hash(wb1b_full, cspec.blob_hash_init, cspec.blob_hash_rot)
        wb1b_for_b85 = apply_outer_xor(
            wb1b_full,
            opaque_layout.outer_xor_iv_b,
            opaque_layout.outer_xor_mult_b,
            opaque_layout.outer_xor_add_b,
        )

        manifest = IntegrityManager.create_and_verify_manifest(
            source_sha256=ir_module.source_sha256,
            wb1a_blob=wb1a_blob,
            wb1b_blob=wb1b_blob,
            plan=plan,
            build_config=build_config,
            metadata_bytes=meta_block.raw_bytes,
        )

        prelude_luau = CrossVMBridgeGenerator.generate_luau_prelude(
            opaque_layout,
            master_seed=build_config.master_seed,
            expect_guardians=self.enable_anti_tamper,
            anti_tamper_report=anti_tamper_report,
        )
        vma_runtime_luau = VMARuntimeGenerator.generate_luau_runtime(
            profile=build_config.vm_a_profile,
            wb1a_blob=wb1a_for_b85,
            layout=opaque_layout,
            blob_hash=wb1a_hash,
            meta_block=meta_block,
        )
        vmb_runtime_luau = VMBRuntimeGenerator.generate_luau_runtime(
            profile=build_config.vm_b_profile,
            wb1b_blob=wb1b_for_b85,
            layout=opaque_layout,
            blob_hash=wb1b_hash,
            meta_block=meta_block,
        )
        native_runtime_luau = WraithNativeFunctionEmitter(
            master_seed=build_config.master_seed
        ).emit_native_table(native_protos, opaque_layout, env_keys=env_keys)
        bridge_luau = CrossVMBridgeGenerator.generate_luau_bridge(
            plan=plan,
            entry_func_id=ir_module.entry_func_id,
            layout=opaque_layout,
            expect_guardians=self.enable_anti_tamper,
        )

        native_section = f"{native_runtime_luau}\n" if native_runtime_luau else ""
        raw_runtime_luau = (
            "return (function(...)\n"
            f"{prelude_luau}\n"
            f"{vma_runtime_luau}\n"
            f"{vmb_runtime_luau}\n"
            f"{native_section}"
            f"{bridge_luau}\n"
            "end)(...)\n"
        )

        if self.enable_ast_mba or self.enable_ast_predicates or self.enable_runtime_string_vault or self.enable_ast_dead_code or self.enable_ast_cff:
            rt_prog_pre = LuauParser.parse_source(raw_runtime_luau, file_name="<wraith_runtime_pre.luau>")
            if self.enable_ast_cff:
                rt_prog_pre = AffineControlFlowFlattener(seed=build_config.master_seed + b"_RT_CFF").transform_program(rt_prog_pre)
            if self.enable_ast_predicates:
                rt_prog_pre = NumberTheoreticOpaquePredicates(seed=build_config.master_seed + b"_RT_OPRED", density=0.35).transform_program(rt_prog_pre)
            if self.enable_ast_mba:
                rt_prog_pre = PolymorphicMBARewriter(seed=build_config.master_seed + b"_RT_MBA", depth=2).transform_program(rt_prog_pre)
            if self.enable_ast_dead_code:
                rt_prog_pre = ContextualDeadCodeWeaver(seed=build_config.master_seed + b"_RT_DCODE", decoy_functions=2).transform_program(rt_prog_pre)
            if self.enable_runtime_string_vault:
                rt_prog_pre = ShardedStringVaultTransform(seed=build_config.master_seed + b"_RT_SVAULT", max_string_len=128).transform_program(rt_prog_pre)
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
                obfuscate_numerals=self.minify_runtime,
                seed=build_config.master_seed + b"_RT_NUMS",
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
            vma_prototypes=tuple(user_vma_protos),
            vmb_prototypes=tuple(user_vmb_protos),
            source_renamer_result=source_renamer_res,
            runtime_renamer_result=runtime_renamer_res,
            metadata_block=meta_block,
            native_prototypes=tuple(native_protos),
            anti_tamper_report=anti_tamper_report,
        )
