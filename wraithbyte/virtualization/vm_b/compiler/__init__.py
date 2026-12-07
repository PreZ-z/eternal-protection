from wraithbyte.compiler.ir import IRFunctionProto
from wraithbyte.virtualization.vm_b.bytecode import VMBPrototype
from wraithbyte.virtualization.vm_b.ir import WraithStackIRBuilder


class VMBCompilerBackend:
    def __init__(
        self,
        enable_superinstructions: bool = True,
        enable_type_specialization: bool = True,
        master_seed: bytes | None = None,
    ) -> None:
        self.enable_superinstructions = enable_superinstructions
        self.enable_type_specialization = enable_type_specialization
        self.master_seed = master_seed

    def compile_prototype(self, ir_proto: IRFunctionProto, is_guardian: bool = False) -> VMBPrototype:
        builder = WraithStackIRBuilder(
            enable_superinstructions=self.enable_superinstructions,
            enable_type_specialization=self.enable_type_specialization,
            master_seed=self.master_seed,
        )
        return builder.lower_prototype(ir_proto, is_guardian=is_guardian)
