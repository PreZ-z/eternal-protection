using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpSetTable : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]][Stk[Inst[OP_B]]]=Stk[Inst[OP_C]];";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.SetTable && instruction.B <= 255 && instruction.C <= 255;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "Stk[Inst[OP_A]][Stk[Inst[OP_B]]]=Stk[Inst[OP_C]];",
            "local _t=Stk[Inst[OP_A]];_t[Stk[Inst[OP_B]]]=Stk[Inst[OP_C]];",
            "local _k=Stk[Inst[OP_B]];Stk[Inst[OP_A]][_k]=Stk[Inst[OP_C]];",
            "do local _t=Stk[Inst[OP_A]];local _k=Stk[Inst[OP_B]];_t[_k]=Stk[Inst[OP_C]];end;",
        };
    }

    public class OpSetTableB : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]][Const[Inst[OP_B]]]=Stk[Inst[OP_C]];";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.SetTable && instruction.B > 255 && instruction.C <= 255;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "Stk[Inst[OP_A]][Const[Inst[OP_B]]]=Stk[Inst[OP_C]];",
            "local _t=Stk[Inst[OP_A]];_t[Const[Inst[OP_B]]]=Stk[Inst[OP_C]];",
            "local _k=Const[Inst[OP_B]];Stk[Inst[OP_A]][_k]=Stk[Inst[OP_C]];",
        };
        public override void Mutate(Instruction instruction) => instruction.B -= 255;
    }

    public class OpSetTableC : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]][Stk[Inst[OP_B]]]=Const[Inst[OP_C]];";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.SetTable && instruction.B <= 255 && instruction.C > 255;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "Stk[Inst[OP_A]][Stk[Inst[OP_B]]]=Const[Inst[OP_C]];",
            "local _t=Stk[Inst[OP_A]];_t[Stk[Inst[OP_B]]]=Const[Inst[OP_C]];",
            "local _v=Const[Inst[OP_C]];Stk[Inst[OP_A]][Stk[Inst[OP_B]]]=_v;",
        };
        public override void Mutate(Instruction instruction) => instruction.C -= 255;
    }

    public class OpSetTableBC : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]][Const[Inst[OP_B]]]=Const[Inst[OP_C]];";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.SetTable && instruction.B > 255 && instruction.C > 255;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "Stk[Inst[OP_A]][Const[Inst[OP_B]]]=Const[Inst[OP_C]];",
            "local _t=Stk[Inst[OP_A]];_t[Const[Inst[OP_B]]]=Const[Inst[OP_C]];",
            "local _k=Const[Inst[OP_B]];local _v=Const[Inst[OP_C]];Stk[Inst[OP_A]][_k]=_v;",
        };
        public override void Mutate(Instruction instruction) { instruction.B -= 255; instruction.C -= 255; }
    }
}