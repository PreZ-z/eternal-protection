using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes;

public class OpPushInsts : VOpcode
{
    public override string OverrideString { get; set; } = "Stk[Inst[OP_A]] = _instrTableProxy();";

    public override bool IsInstruction(Instruction instruction)
    {
        return instruction.OpCode == Opcode.PushInsts;
    }

    public override string GetObfuscated(ObfuscationContext context)
    {
        return OverrideString;
    }
}