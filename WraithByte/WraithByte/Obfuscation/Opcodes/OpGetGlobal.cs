using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpGetGlobal : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]]=Env[Const[Inst[OP_B]]];";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.GetGlobal;

        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            "Stk[Inst[OP_A]]=Env[Const[Inst[OP_B]]];",
            "local _k=Const[Inst[OP_B]];Stk[Inst[OP_A]]=Env[_k];",
            "local _a=Inst[OP_A];Stk[_a]=Env[Const[Inst[OP_B]]];",
            "do local _a=Inst[OP_A];local _k=Const[Inst[OP_B]];Stk[_a]=Env[_k];end;",
        };
        public override void Mutate(Instruction instruction) =>
            instruction.B++;
    }
}