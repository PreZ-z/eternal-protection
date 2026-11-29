using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpDiv : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]]=Stk[Inst[OP_B]]/Stk[Inst[OP_C]];";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Div && instruction.B <= 255 && instruction.C <= 255;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "Stk[Inst[OP_A]]=Stk[Inst[OP_B]]/Stk[Inst[OP_C]];",
            "local _x=Stk[Inst[OP_B]];Stk[Inst[OP_A]]=_x/Stk[Inst[OP_C]];",
            "local _a=Inst[OP_A];local _r=Stk[Inst[OP_B]]/Stk[Inst[OP_C]];Stk[_a]=_r;",
            "do local _b=Inst[OP_B];local _c=Inst[OP_C];Stk[Inst[OP_A]]=Stk[_b]/Stk[_c];end;",
        };
    }

    public class OpDivB : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]]=Const[Inst[OP_B]]/Stk[Inst[OP_C]];";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Div && instruction.B > 255 && instruction.C <= 255;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "Stk[Inst[OP_A]]=Const[Inst[OP_B]]/Stk[Inst[OP_C]];",
            "local _x=Const[Inst[OP_B]];Stk[Inst[OP_A]]=_x/Stk[Inst[OP_C]];",
            "local _a=Inst[OP_A];Stk[_a]=Const[Inst[OP_B]]/Stk[Inst[OP_C]];",
        };
        public override void Mutate(Instruction instruction) => instruction.B -= 255;
    }

    public class OpDivC : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]]=Stk[Inst[OP_B]]/Const[Inst[OP_C]];";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Div && instruction.B <= 255 && instruction.C > 255;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "Stk[Inst[OP_A]]=Stk[Inst[OP_B]]/Const[Inst[OP_C]];",
            "local _x=Stk[Inst[OP_B]];Stk[Inst[OP_A]]=_x/Const[Inst[OP_C]];",
            "local _a=Inst[OP_A];Stk[_a]=Stk[Inst[OP_B]]/Const[Inst[OP_C]];",
        };
        public override void Mutate(Instruction instruction) => instruction.C -= 255;
    }

    public class OpDivBC : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]]=Const[Inst[OP_B]]/Const[Inst[OP_C]];";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Div && instruction.B > 255 && instruction.C > 255;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "Stk[Inst[OP_A]]=Const[Inst[OP_B]]/Const[Inst[OP_C]];",
            "local _x=Const[Inst[OP_B]];Stk[Inst[OP_A]]=_x/Const[Inst[OP_C]];",
            "local _a=Inst[OP_A];Stk[_a]=Const[Inst[OP_B]]/Const[Inst[OP_C]];",
        };
        public override void Mutate(Instruction instruction) { instruction.B -= 255; instruction.C -= 255; }
    }
}