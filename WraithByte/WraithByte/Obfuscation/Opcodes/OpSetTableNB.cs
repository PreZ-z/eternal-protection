using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes.Custom;

internal class OpSetTableNB : VOpcode
{
    public override string OverrideString { get; set; } = "Stk[Inst[OP_A]][Inst[OP_B]]=Stk[Inst[OP_C]];";

    public override bool IsInstruction(Instruction instruction)
    {
        return instruction.OpCode == Opcode.SetTableNB;
    }

    public override string GetObfuscated(ObfuscationContext context)
    {
        return OverrideString;
    }
}