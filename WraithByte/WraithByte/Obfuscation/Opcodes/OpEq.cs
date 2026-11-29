using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpEq : VOpcode
    {
        public override string OverrideString { get; set; } = "if(Stk[Inst[OP_B]]==Stk[Inst[OP_C]])then InstrPoint=InstrPoint+1;end;";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Eq && instruction.A == 0 && instruction.B <= 255 && instruction.C <= 255;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "if(Stk[Inst[OP_B]]==Stk[Inst[OP_C]])then InstrPoint=InstrPoint+1;end;",
            "local _l=Stk[Inst[OP_B]];local _r=Stk[Inst[OP_C]];if _l==_r then InstrPoint=InstrPoint+1;end;",
            "do local _eq=(Stk[Inst[OP_B]]==Stk[Inst[OP_C]]);if _eq then InstrPoint=InstrPoint+1;end;end;",
        };
    }

    public class OpEqB : VOpcode
    {
        public override string OverrideString { get; set; } = "if(Const[Inst[OP_B]]==Stk[Inst[OP_C]])then InstrPoint=InstrPoint+1;end;";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Eq && instruction.A == 0 && instruction.B > 255 && instruction.C <= 255;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "if(Const[Inst[OP_B]]==Stk[Inst[OP_C]])then InstrPoint=InstrPoint+1;end;",
            "local _l=Const[Inst[OP_B]];local _r=Stk[Inst[OP_C]];if _l==_r then InstrPoint=InstrPoint+1;end;",
        };
        public override void Mutate(Instruction instruction) => instruction.B -= 255;
    }

    public class OpEqC : VOpcode
    {
        public override string OverrideString { get; set; } = "if(Stk[Inst[OP_B]]==Const[Inst[OP_C]])then InstrPoint=InstrPoint+1;end;";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Eq && instruction.A == 0 && instruction.B <= 255 && instruction.C > 255;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "if(Stk[Inst[OP_B]]==Const[Inst[OP_C]])then InstrPoint=InstrPoint+1;end;",
            "local _l=Stk[Inst[OP_B]];local _r=Const[Inst[OP_C]];if _l==_r then InstrPoint=InstrPoint+1;end;",
        };
        public override void Mutate(Instruction instruction) => instruction.C -= 255;
    }

    public class OpEqBC : VOpcode
    {
        public override string OverrideString { get; set; } = "if(Const[Inst[OP_B]]==Const[Inst[OP_C]])then InstrPoint=InstrPoint+1;end;";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Eq && instruction.A == 0 && instruction.B > 255 && instruction.C > 255;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "if(Const[Inst[OP_B]]==Const[Inst[OP_C]])then InstrPoint=InstrPoint+1;end;",
            "local _l=Const[Inst[OP_B]];local _r=Const[Inst[OP_C]];if _l==_r then InstrPoint=InstrPoint+1;end;",
        };
        public override void Mutate(Instruction instruction) { instruction.B -= 255; instruction.C -= 255; }
    }
}