using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpLoadK : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]]=Const[Inst[OP_B]];";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.LoadConst;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "Stk[Inst[OP_A]]=Const[Inst[OP_B]];",
            "local _v=Const[Inst[OP_B]];Stk[Inst[OP_A]]=_v;",
            "local _a=Inst[OP_A];Stk[_a]=Const[Inst[OP_B]];",
            "do local _a=Inst[OP_A];local _v=Const[Inst[OP_B]];Stk[_a]=_v;end;",
        };
        public override void Mutate(Instruction instruction) => instruction.B++;
    }

    public class OpLoadB : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]]=Inst[OP_B];";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.LoadN;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "Stk[Inst[OP_A]]=Inst[OP_B];",
            "local _v=Inst[OP_B];Stk[Inst[OP_A]]=_v;",
            "local _a=Inst[OP_A];Stk[_a]=Inst[OP_B];",
        };
        public override void Mutate(Instruction instruction) => instruction.B++;
    }
}