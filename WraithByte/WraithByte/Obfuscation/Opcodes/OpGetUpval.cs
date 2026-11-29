using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpGetUpval : VOpcode
    {
        public override string OverrideString { get; set; } = "local UV = Upvalues[Inst[OP_B] + UvBase];Stk[Inst[OP_A]]=UV[1][UV[2]];";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.GetUpval;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;
    }
}