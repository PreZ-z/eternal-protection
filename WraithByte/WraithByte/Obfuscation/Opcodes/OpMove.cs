using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpMove : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]]=Stk[Inst[OP_B]];";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Move;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;
    }
}