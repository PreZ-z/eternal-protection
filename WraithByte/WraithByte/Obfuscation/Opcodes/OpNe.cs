using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpNe : VOpcode
    {
        public override string OverrideString { get; set; } = @" if (Stk[Inst[OP_B]] ~= Stk[Inst[OP_C]]) then
            InstrPoint = InstrPoint + 1;
        end;";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Eq && instruction.A != 0 && instruction.B <= 255 && instruction.C <= 255;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;

    }

    public class OpNeB : VOpcode
    {
        public override string OverrideString { get; set; } = @"if (Const[Inst[OP_B]] ~= Stk[Inst[OP_C]]) then
            InstrPoint = InstrPoint + 1;
        end;";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Eq && instruction.A != 0 && instruction.B > 255 && instruction.C <= 255;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;

        public override void Mutate(Instruction instruction)
        {
            instruction.B -= 255;

        }
    }

    public class OpNeC : VOpcode
    {
        public override string OverrideString { get; set; } = @"if (Stk[Inst[OP_B]] ~= Const[Inst[OP_C]]) then
            InstrPoint = InstrPoint + 1;
        end;";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Eq && instruction.A != 0 && instruction.B <= 255 && instruction.C > 255;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;

        public override void Mutate(Instruction instruction)
        {
            instruction.C -= 255;

        }
    }

    public class OpNeBC : VOpcode
    {
        public override string OverrideString { get; set; } = @"  if (Const[Inst[OP_B]] ~= Const[Inst[OP_C]]) then
            InstrPoint = InstrPoint + 1;
        end;";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Eq && instruction.A != 0 && instruction.B > 255 && instruction.C > 255;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;

        public override void Mutate(Instruction instruction)
        {
            instruction.C -= 255;
            instruction.B -= 255;

        }
    }
}