using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpClose : VOpcode
    {
        public override string OverrideString { get; set; } = "local A=Inst[OP_A];local Cls={};for Idx=1,#Lupvals do local List=Lupvals[Idx];for Idz=1,#List do local Upv=List[Idz];if Type_Fn(Upv)=='table' then local NStk=Upv[1];local Pos=Upv[2]; if NStk==Stk and Pos>=A then Cls[Pos]=NStk[Pos];Upv[1]=Cls;end;end;end;end;";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.Close;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;
    }
}