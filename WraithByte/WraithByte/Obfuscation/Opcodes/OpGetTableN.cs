using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes;

public class OpGetTableN : VOpcode
{
    public override string OverrideString { get; set; } = "Stk[Inst[OP_A]]=Stk[Inst[OP_B]][Inst[OP_C]];";

    public override bool IsInstruction(Instruction instruction)
    {
        return instruction.OpCode == Opcode.GetTableN;
    }

    public override string GetObfuscated(ObfuscationContext context)
    {
        return OverrideString;
    }
}