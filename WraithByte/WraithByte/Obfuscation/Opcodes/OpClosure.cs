using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpClosure : VOpcode
    {
        public override string OverrideString { get; set; } = @"
local C = Inst[OP_C];
local ClosurePc = InstrPoint;
InstrPoint = InstrPoint + C;
Stk[Inst[OP_A]] = ClosureFactory(Inst[OP_B] + 1, ClosurePc, Inst[OP_ENUM], Stk, Upvalues, UvBase, Lupvals, Env);
";

        public override bool IsInstruction(Instruction instruction)
        {
            if (instruction.Junk)
                return false;

            return instruction.OpCode == Opcode.Closure && instruction.Chunk.Functions[instruction.B].UpvalueCount > 0;
        }

        public override string GetObfuscated(ObfuscationContext context)
        {
            context.InstructionMapping.TryGetValue(Opcode.Move, out var i1);
            return
           OverrideString.Replace("OP_MOVE", i1?.VIndex.ToString() ?? "-1");
        }

        public override void Mutate(Instruction instruction)
        {
            instruction.InstructionType = InstructionType.AsBxC;
            instruction.C = instruction.Chunk.Functions[instruction.B].UpvalueCount;
        }
    }

    public class OpClosureNU : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]]=ClosureFactory(Inst[OP_B]+1,InstrPoint,Inst[OP_ENUM],nil,nil,UvBase,nil,Env);";

        public override bool IsInstruction(Instruction instruction)
        {
            if (instruction.Junk)
                return false;

            return instruction.OpCode == Opcode.Closure && instruction.Chunk.Functions[instruction.B].UpvalueCount == 0;
        }

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;
    }
}