using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes;

public class OpPushXor : VOpcode
{
    public override string OverrideString { get; set; } = "Stk[Inst[OP_A]] = BitXOR;";

    public override bool IsInstruction(Instruction instruction)
    {
        return instruction.OpCode == Opcode.PushXor;
    }

    public override string GetObfuscated(ObfuscationContext context)
    {
        return OverrideString;
    }
}