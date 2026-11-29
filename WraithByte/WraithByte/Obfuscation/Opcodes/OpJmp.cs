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
            // Direct assignment
            "InstrPoint=Inst[OP_B];",
            // Temp via do-block
            "do local _j=Inst[OP_B];InstrPoint=_j;end;",
            // Local temp then assign
            "local _t=Inst[OP_B];InstrPoint=_t;",
            // Dead read after
            "InstrPoint=Inst[OP_B];local _=InstrPoint;",
            // Arithmetic identity: add zero
            "InstrPoint=Inst[OP_B]+0;",
            // Arithmetic identity: double negate
            "InstrPoint=-(-Inst[OP_B]);",
            // Arithmetic identity: multiply one
            "InstrPoint=Inst[OP_B]*1;",
            // Offset cancel: +K then -K (K=17)
            "do local _o=Inst[OP_B]+17;InstrPoint=_o-17;end;",
            // Junk from self-subtract: (IP - IP) = 0 added to target
            "do local _z=InstrPoint-InstrPoint;InstrPoint=Inst[OP_B]+_z;end;",
            // Tautology guard
            "if 1==1 then InstrPoint=Inst[OP_B];end;",
            // Multi-step add-zero chain
            "do local _a=Inst[OP_B];local _b=_a+0;InstrPoint=_b;end;",
            // Dead multiply-zero noise before assign
            "do local _n=InstrPoint*0;InstrPoint=Inst[OP_B]+_n;end;",
        };

        public override void Mutate(Instruction instruction)
        {
            instruction.B += instruction.PC + 1;
        }
    }
}