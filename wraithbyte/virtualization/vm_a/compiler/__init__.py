from wraithbyte.compiler.ir import IRFunctionProto
from wraithbyte.virtualization.vm_a.bytecode import VMAPrototype
from wraithbyte.virtualization.vm_a.ir import WraithRegIRBuilder


class VMACompilerBackend:
    def __init__(
        self,
        enable_superinstructions: bool = True,
        enable_type_specialization: bool = True,
        master_seed: bytes | None = None,
        cfg_ratchet_rot: int = 7,
        cfg_ratchet_add: int = 0x9E3779B9,
    ) -> None:
        self.enable_superinstructions = enable_superinstructions
        self.enable_type_specialization = enable_type_specialization
        self.master_seed = master_seed
        self.cfg_ratchet_rot = cfg_ratchet_rot
        self.cfg_ratchet_add = cfg_ratchet_add

    def compile_prototype(self, ir_proto: IRFunctionProto, is_guardian: bool = False) -> VMAPrototype:
        builder = WraithRegIRBuilder(
            enable_superinstructions=self.enable_superinstructions,
            enable_type_specialization=self.enable_type_specialization,
            master_seed=self.master_seed,
            cfg_ratchet_rot=self.cfg_ratchet_rot,
            cfg_ratchet_add=self.cfg_ratchet_add,
        )
        return builder.lower_prototype(ir_proto, is_guardian=is_guardian)
