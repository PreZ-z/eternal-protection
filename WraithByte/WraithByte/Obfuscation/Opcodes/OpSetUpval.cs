using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpSetUpval : VOpcode
    {
        public override string OverrideString { get; set; } = "local UV = Upvalues[Inst[OP_B] + UvBase];UV[1][UV[2]]=Stk[Inst[OP_A]];";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.SetUpval;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;
    }
}