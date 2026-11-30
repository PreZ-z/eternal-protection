using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpConcatMulti : VOpcode
    {
        public override string OverrideString { get; set; } = "local C=Inst[OP_C];local K=Stk[C];for Idx=C-1,Inst[OP_B],-1 do K=Stk[Idx]..K;end;Stk[Inst[OP_A]]=K;";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Concat && instruction.B != instruction.C - 1;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;
    }

    public class OpConcatSingle : VOpcode
    {
        public override string OverrideString { get; set; } = "local B=Inst[OP_B];Stk[Inst[OP_A]] = Stk[B] .. Stk[B+1];";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Concat && instruction.B == instruction.C - 1;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;
    }
}