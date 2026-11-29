using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpGetTable : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]]=Stk[Inst[OP_B]][Stk[Inst[OP_C]]];";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.GetTable && instruction.C <= 255;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "Stk[Inst[OP_A]]=Stk[Inst[OP_B]][Stk[Inst[OP_C]]];",
            "local _t=Stk[Inst[OP_B]];Stk[Inst[OP_A]]=_t[Stk[Inst[OP_C]]];",
            "local _k=Stk[Inst[OP_C]];Stk[Inst[OP_A]]=Stk[Inst[OP_B]][_k];",
            "do local _a=Inst[OP_A];local _t=Stk[Inst[OP_B]];Stk[_a]=_t[Stk[Inst[OP_C]]];end;",
        };
    }

    public class OpGetTableConst : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]]=Stk[Inst[OP_B]][Const[Inst[OP_C]]];";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.GetTable && instruction.C > 255;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "Stk[Inst[OP_A]]=Stk[Inst[OP_B]][Const[Inst[OP_C]]];",
            "local _t=Stk[Inst[OP_B]];Stk[Inst[OP_A]]=_t[Const[Inst[OP_C]]];",
            "local _k=Const[Inst[OP_C]];Stk[Inst[OP_A]]=Stk[Inst[OP_B]][_k];",
            "do local _a=Inst[OP_A];local _t=Stk[Inst[OP_B]];Stk[_a]=_t[Const[Inst[OP_C]]];end;",
        };
        public override void Mutate(Instruction instruction) => instruction.C -= 255;
    }
}