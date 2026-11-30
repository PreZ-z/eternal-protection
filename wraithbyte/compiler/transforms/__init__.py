from dataclasses import dataclass

from wraithbyte.compiler.ast import Program
from wraithbyte.compiler.parser import LuauParser
from wraithbyte.compiler.renamer import (
    LuauASTCodegen,
    RenamerResult,
    RenamingStyle,
    ScopeAwareRenamer,
)
from wraithbyte.compiler.transforms.cff import AffineControlFlowFlattener
from wraithbyte.compiler.transforms.mba import PolymorphicMBARewriter
from wraithbyte.compiler.transforms.predicates_deadcode import (
    ContextualDeadCodeWeaver,
    NumberTheoreticOpaquePredicates,
)
from wraithbyte.compiler.transforms.strings import ShardedStringVaultTransform


@dataclass(frozen=True)
class ASTObfuscationConfig:
    enable_cff: bool = True
    enable_opaque_predicates: bool = True
    enable_dead_code: bool = True
    enable_mba_numbers: bool = True
    enable_string_vault: bool = True
    enable_renamer: bool = True
    renaming_style: RenamingStyle = RenamingStyle.MANGLED_COMPACT
    minify: bool = True
    mba_depth: int = 2
    predicate_density: float = 0.25
    dead_code_density: float = 0.20


@dataclass(frozen=True)
class ASTObfuscationArtifact:
    luau_code: str
    transformed_program: Program
    renamer_result: RenamerResult | None


class ASTObfuscationPipeline:
    def __init__(
        self,
        config: ASTObfuscationConfig | None = None,
        seed: bytes = b"\x8c\x41\xf2\x19\x7a\x0e\x53\xb4\xd9\x22\x61\xef\x38\x95\xc7\x04",
    ) -> None:
        self.config = config or ASTObfuscationConfig()
        self.seed = seed

    def obfuscate(self, source_code: str, file_name: str = "<ast_input.luau>") -> ASTObfuscationArtifact:
        prog = LuauParser.parse_source(source_code, file_name=file_name)
        prog = self.transform_ast(prog)

        renamer_res: RenamerResult | None = None
        if self.config.enable_renamer:
            renamer = ScopeAwareRenamer(
                style=self.config.renaming_style,
                seed=self.seed + b"_AST_RENAMER",
                enable_slot_reuse=True,
            )
            renamer_res = renamer.rename_program(prog)
            prog = renamer_res.renamed_program

        code_body = LuauASTCodegen.emit(prog, minify=self.config.minify)
        full_code = f"-- this file was protected using WraithByte\n{code_body}\n"
        return ASTObfuscationArtifact(
            luau_code=full_code,
            transformed_program=prog,
            renamer_result=renamer_res,
        )

    def transform_ast(self, program: Program) -> Program:
        prog = program
        if self.config.enable_cff:
            prog = AffineControlFlowFlattener(seed=self.seed + b"_CFF").transform_program(prog)
        if self.config.enable_opaque_predicates:
            prog = NumberTheoreticOpaquePredicates(
                seed=self.seed + b"_OPRED",
                density=self.config.predicate_density,
            ).transform_program(prog)
        if self.config.enable_dead_code:
            prog = ContextualDeadCodeWeaver(
                seed=self.seed + b"_DCODE",
                density=self.config.dead_code_density,
            ).transform_program(prog)
        if self.config.enable_mba_numbers:
            prog = PolymorphicMBARewriter(
                seed=self.seed + b"_MBA",
                depth=self.config.mba_depth,
            ).transform_program(prog)
        if self.config.enable_string_vault:
            prog = ShardedStringVaultTransform(
                seed=self.seed + b"_SVAULT",
            ).transform_program(prog)
        return prog


__all__ = [
    "ASTObfuscationArtifact",
    "ASTObfuscationConfig",
    "ASTObfuscationPipeline",
    "AffineControlFlowFlattener",
    "ContextualDeadCodeWeaver",
    "NumberTheoreticOpaquePredicates",
    "PolymorphicMBARewriter",
    "ShardedStringVaultTransform",
]
