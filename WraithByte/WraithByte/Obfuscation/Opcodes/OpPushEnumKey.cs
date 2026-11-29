using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes;

public class OpPushEnumKey : VOpcode
{
    public override string OverrideString { get; set; } = "Stk[Inst[OP_A]] = OP_ENUM;";

    public override bool IsInstruction(Instruction instruction)
    {
        return instruction.OpCode == Opcode.PushEnumKey;
    }

    public override string GetObfuscated(ObfuscationContext context)
    {
        return OverrideString;
    }
}