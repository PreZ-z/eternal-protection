using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes.Custom;

internal class OpSetTableNBC : VOpcode
{
    public override string OverrideString { get; set; } = "Stk[Inst[OP_A]][Inst[OP_B]]=Inst[OP_C];";

    public override bool IsInstruction(Instruction instruction)
    {
        return instruction.OpCode == Opcode.SetTableNBC;
    }

    public override string GetObfuscated(ObfuscationContext context)
    {
        return OverrideString;
    }
}