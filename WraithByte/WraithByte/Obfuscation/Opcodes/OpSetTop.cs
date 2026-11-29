using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpSetTop : VOpcode
    {
        public override string OverrideString { get; set; } = "Top=Inst[OP_A];";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.SetTop;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;
    }
}