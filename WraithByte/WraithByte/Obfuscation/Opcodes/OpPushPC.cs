using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes;

public class OpPushPC : VOpcode
{
    public override string OverrideString { get; set; } = "Stk[Inst[OP_A]] = InstrPoint;";

    public override bool IsInstruction(Instruction instruction)
    {
        return instruction.OpCode == Opcode.NOP;
    }

    public override string GetObfuscated(ObfuscationContext context)
    {
        return OverrideString;
    }
}