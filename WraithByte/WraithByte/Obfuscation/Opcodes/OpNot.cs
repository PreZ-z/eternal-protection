using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpNot : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]]=(not Stk[Inst[OP_B]]);";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Not;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;
    }
}