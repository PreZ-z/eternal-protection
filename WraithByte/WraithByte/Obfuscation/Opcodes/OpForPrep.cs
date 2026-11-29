using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpForPrep : VOpcode
    {
        public override string OverrideString { get; set; } = "local A=Inst[OP_A];Stk[A]=(Stk[A] or 0)-(Stk[A+2] or 0);InstrPoint=Inst[OP_B];";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.ForPrep;

        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "local A=Inst[OP_A];Stk[A]=(Stk[A] or 0)-(Stk[A+2] or 0);InstrPoint=Inst[OP_B];",
            "do local A=Inst[OP_A];local _init=Stk[A] or 0;local _step=Stk[A+2] or 0;Stk[A]=_init-_step;InstrPoint=Inst[OP_B];end;",
            "local _a=Inst[OP_A];local _s=Stk[_a+2] or 0;Stk[_a]=(Stk[_a] or 0)-_s;InstrPoint=Inst[OP_B];",
        };
        public override void Mutate(Instruction instruction)
        {
            instruction.B += instruction.PC + 1;
        }
    }
}