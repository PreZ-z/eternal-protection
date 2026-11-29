using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes;

public class OpReplayJmp : VOpcode
{
    public override string OverrideString { get; set; } = @"
if Inst[OP_A] == 0 then
    local _curPc = InstrPoint;
    InstrPoint = InstrPoint + Inst[OP_B];
    Col_A[InstrPoint + Inst[OP_C]] = 1;
    Col_A[_curPc] = 1;
end
";

    public override bool IsInstruction(Instruction instruction)
    {
        return instruction.OpCode == Opcode.ReplayJmp;
    }

    public override string GetObfuscated(ObfuscationContext context)
    {
        return OverrideString;
    }

    public override void Mutate(Instruction instruction)
    {
    }
}