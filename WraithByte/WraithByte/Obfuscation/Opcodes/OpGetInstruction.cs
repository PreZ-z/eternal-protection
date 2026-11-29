using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes;

public class OpGetInstruction : VOpcode
{
    public override string OverrideString { get; set; } = "Stk[Inst[OP_A]]=_getInstr(InstrPoint + Inst[OP_B]);";

    public override bool IsInstruction(Instruction instruction)
    {
        return instruction.OpCode == Opcode.GetInstruction;
    }

    public override string GetObfuscated(ObfuscationContext context)
    {
        return OverrideString;
    }

}