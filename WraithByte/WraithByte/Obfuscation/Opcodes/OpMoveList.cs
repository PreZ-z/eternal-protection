using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpMoveList : VOpcode
    {
        public override string OverrideString { get; set; } = @"
        local A = Inst[OP_A];
        local B = Inst[OP_B];
        local diff = Inst[OP_C];
        for i = A, B do
            Stk[i] = Stk[i - diff];
        end;
        ";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.MoveList;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;

        public override void Mutate(Instruction instruction) =>
            instruction.B++;
    }
}