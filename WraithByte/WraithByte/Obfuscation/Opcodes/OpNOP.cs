using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes;

public class OpNOP : VOpcode
{
    public override string OverrideString { get; set; } = "";

    public override bool IsInstruction(Instruction instruction)
    {
        return instruction.OpCode == Opcode.NOP;
    }

    public override string GetObfuscated(ObfuscationContext context)
    {
        return OverrideString;
    }

    public override void Mutate(Instruction instruction)
    {
    }
}