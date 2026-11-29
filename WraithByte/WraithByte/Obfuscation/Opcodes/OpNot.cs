using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpNot : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]]=(not Stk[Inst[OP_B]]);";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Not;

        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "Stk[Inst[OP_A]]=(not Stk[Inst[OP_B]]);",
            "local _v=Stk[Inst[OP_B]];Stk[Inst[OP_A]]=(not _v);",
            "local _a=Inst[OP_A];Stk[_a]=(not Stk[Inst[OP_B]]);",
            "do local _a=Inst[OP_A];local _v=(not Stk[Inst[OP_B]]);Stk[_a]=_v;end;",
        };
    }
}