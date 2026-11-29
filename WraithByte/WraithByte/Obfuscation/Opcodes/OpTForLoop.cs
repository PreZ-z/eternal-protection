using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpTForLoop : VOpcode
    {
        public override string OverrideString { get; set; } = @"
local A = Inst[OP_A];
local C = Inst[OP_C];
local Offset = A + 2;
local Fn = Stk[A];
local Result;
local fnType = (Type_Fn or type)(Fn);
if fnType == 'table' or fnType == 'userdata' then
	local mt;
	if PCall_Fn or pcall then
		local s, m = (PCall_Fn or pcall)(getmetatable, Fn);
		if s then mt = m end;
	else
		mt = getmetatable(Fn);
	end;
	local call = (Type_Fn or type)(mt) == 'table' and mt.__call or nil;
	if call then
		Result = { Fn(Stk[A + 1], Stk[Offset]) };
	else
		local iter = (Type_Fn or type)(mt) == 'table' and mt.__iter or nil;
		if iter then
			if not Stk[A + 1] then
				local ifn, is, iv = iter(Fn);
				Stk[A] = ifn;
				Stk[A + 1] = is;
				Stk[Offset] = iv;
				Result = { ifn(is, iv) };
			else
				Result = { Stk[A](Stk[A + 1], Stk[Offset]) };
			end;
		else
			Result = { (Next or next)(Fn, Stk[Offset]) };
		end;
	end;
else
	Result = { Fn(Stk[A + 1], Stk[Offset]) };
end;
for Idx = 1, C do
	Stk[Offset + Idx] = Result[Idx];
end;
local R = Stk[A + 3];
if R ~= nil then
	Stk[Offset] = R;
else
	InstrPoint = InstrPoint + 1;
end;
";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.TForLoop;

        public override string GetObfuscated(ObfuscationContext context) =>
            OverrideString;

        public override void Mutate(Instruction instruction)
        {
            instruction.InstructionType = InstructionType.AsBxC;
        }
    }
}
