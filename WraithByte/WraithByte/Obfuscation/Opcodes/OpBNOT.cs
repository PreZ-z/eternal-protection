using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpBNOT : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]]=BitNOT(Stk[Inst[OP_B]]);\n";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.BNOT;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;
    }
}