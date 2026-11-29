using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpPushXorKey : VOpcode
    {
        public override string OverrideString { get; set; } = "";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.PushXorKey;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;
    }
}