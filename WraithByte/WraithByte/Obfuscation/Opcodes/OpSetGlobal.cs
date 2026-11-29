using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpSetGlobal : VOpcode
    {
        public override string OverrideString { get; set; } = "Env[Const[Inst[OP_B]]]=Stk[Inst[OP_A]];";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.SetGlobal;

        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "Env[Const[Inst[OP_B]]]=Stk[Inst[OP_A]];",
            "local _k=Const[Inst[OP_B]];Env[_k]=Stk[Inst[OP_A]];",
            "local _v=Stk[Inst[OP_A]];Env[Const[Inst[OP_B]]]=_v;",
            "do local _k=Const[Inst[OP_B]];local _v=Stk[Inst[OP_A]];Env[_k]=_v;end;",
        };
        public override void Mutate(Instruction instruction) =>
            instruction.B++;
    }
}