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

        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "Stk[Inst[OP_A]]=Stk[Inst[OP_B]];",
            "do local _a=Inst[OP_A];Stk[_a]=Stk[Inst[OP_B]];end;",
            "local _t=Stk[Inst[OP_B]];Stk[Inst[OP_A]]=_t;",
            "local _a=Inst[OP_A];local _b=Inst[OP_B];Stk[_a]=Stk[_b];",
        };
    }
}