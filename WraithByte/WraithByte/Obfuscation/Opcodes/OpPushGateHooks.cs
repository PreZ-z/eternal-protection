using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpPushCodeAndPerm : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]]={Code,Perm};";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.PushCodeAndPerm;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;
    }

    public class OpPushVMInternal : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]]=VMInternal;";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.PushVMInternal;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;
    }

    public class OpPushDecryptor : VOpcode
    {
        public override string OverrideString { get; set; } = "Stk[Inst[OP_A]]=VMDecryptor;";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.PushDecryptor;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;
    }
}
