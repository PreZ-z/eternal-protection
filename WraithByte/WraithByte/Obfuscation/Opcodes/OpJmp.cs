using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpJmp : VOpcode
    {
        public override string OverrideString { get; set; } = "InstrPoint=Inst[OP_B];";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Jmp;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;

        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "InstrPoint=Inst[OP_B];",
            "do local _j=Inst[OP_B];InstrPoint=_j;end;",
            "local _t=Inst[OP_B];InstrPoint=_t;",
            "InstrPoint=Inst[OP_B];local _=InstrPoint;",
        };

        public override void Mutate(Instruction instruction)
        {
            instruction.B += instruction.PC + 1;
        }
    }
}