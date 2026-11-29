using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpUnpackTable : VOpcode
    {
        public override string OverrideString { get; set; } = "return Unpack(Stk[Inst[OP_A]]);";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.UnpackTable;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;
    }
}