using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpLe : VOpcode
    {
        public override string OverrideString { get; set; } = "if(Stk[Inst[OP_A]]<=Stk[Inst[OP_C]])then InstrPoint=InstrPoint+1;else InstrPoint=Inst[OP_B];end;";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Le && instruction.A == 0 && instruction.B <= 255 && instruction.C <= 255;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "if(Stk[Inst[OP_A]]<=Stk[Inst[OP_C]])then InstrPoint=InstrPoint+1;else InstrPoint=Inst[OP_B];end;",
            "local _l=Stk[Inst[OP_A]];local _r=Stk[Inst[OP_C]];if _l<=_r then InstrPoint=InstrPoint+1;else InstrPoint=Inst[OP_B];end;",
            "do local _cmp=Stk[Inst[OP_A]]<=Stk[Inst[OP_C]];if _cmp then InstrPoint=InstrPoint+1;else InstrPoint=Inst[OP_B];end;end;",
        };

        public override void Mutate(Instruction instruction)
        {
            instruction.A = instruction.B;

            instruction.B = instruction.PC + instruction.Chunk.Instructions[instruction.PC + 1].B + 2;
            instruction.InstructionType = InstructionType.AsBxC;
        }
    }

    public class OpLeB : VOpcode
    {
        public override string OverrideString { get; set; } = "if(Const[Inst[OP_A]]<=Stk[Inst[OP_C]])then InstrPoint=InstrPoint+1;else InstrPoint=Inst[OP_B];end;";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Le && instruction.A == 0 && instruction.B > 255 && instruction.C <= 255;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "if(Const[Inst[OP_A]]<=Stk[Inst[OP_C]])then InstrPoint=InstrPoint+1;else InstrPoint=Inst[OP_B];end;",
            "local _l=Const[Inst[OP_A]];local _r=Stk[Inst[OP_C]];if _l<=_r then InstrPoint=InstrPoint+1;else InstrPoint=Inst[OP_B];end;",
        };

        public override void Mutate(Instruction instruction)
        {
            instruction.A = instruction.B - 255;

            instruction.B = instruction.PC + instruction.Chunk.Instructions[instruction.PC + 1].B + 2;
            instruction.InstructionType = InstructionType.AsBxC;
        }
    }

    public class OpLeC : VOpcode
    {
        public override string OverrideString { get; set; } = "if(Stk[Inst[OP_A]]<=Const[Inst[OP_C]])then InstrPoint=InstrPoint+1;else InstrPoint=Inst[OP_B];end;";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Le && instruction.A == 0 && instruction.B <= 255 && instruction.C > 255;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "if(Stk[Inst[OP_A]]<=Const[Inst[OP_C]])then InstrPoint=InstrPoint+1;else InstrPoint=Inst[OP_B];end;",
            "local _l=Stk[Inst[OP_A]];local _r=Const[Inst[OP_C]];if _l<=_r then InstrPoint=InstrPoint+1;else InstrPoint=Inst[OP_B];end;",
        };

        public override void Mutate(Instruction instruction)
        {
            instruction.A = instruction.B;
            instruction.C -= 255;

            instruction.B = instruction.PC + instruction.Chunk.Instructions[instruction.PC + 1].B + 2;
            instruction.InstructionType = InstructionType.AsBxC;
        }
    }

    public class OpLeBC : VOpcode
    {
        public override string OverrideString { get; set; } = "if(Const[Inst[OP_A]]<=Const[Inst[OP_C]])then InstrPoint=InstrPoint+1;else InstrPoint=Inst[OP_B];end;";
        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Le && instruction.A == 0 && instruction.B > 255 && instruction.C > 255;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "if(Const[Inst[OP_A]]<=Const[Inst[OP_C]])then InstrPoint=InstrPoint+1;else InstrPoint=Inst[OP_B];end;",
            "local _l=Const[Inst[OP_A]];local _r=Const[Inst[OP_C]];if _l<=_r then InstrPoint=InstrPoint+1;else InstrPoint=Inst[OP_B];end;",
        };

        public override void Mutate(Instruction instruction)
        {
            instruction.A = instruction.B - 255;
            instruction.C -= 255;

            instruction.B = instruction.PC + instruction.Chunk.Instructions[instruction.PC + 1].B + 2;
            instruction.InstructionType = InstructionType.AsBxC;
        }
    }
}