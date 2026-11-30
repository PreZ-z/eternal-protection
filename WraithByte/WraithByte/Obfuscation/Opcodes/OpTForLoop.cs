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
local fnType = type(Fn);
if fnType == 'table' or fnType == 'userdata' then
    local mt = getmetatable(Fn);
    if mt ~= nil and type(mt) ~= 'table' then
        error('VM: protected generalized iterator is unsupported; use an explicit iterator', 0);
    end;
    local iter = mt and rawget(mt, '__iter');
    local call = mt and rawget(mt, '__call');
    if iter then
        local ifn, state, control = iter(Fn);
        Stk[A], Stk[A + 1], Stk[Offset] = ifn, state, control;
        Result = { ifn(state, control) };
    elseif call then
        Result = { Fn(Stk[A + 1], Stk[Offset]) };
    else
        Result = { next(Fn, Stk[Offset]) };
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

        public override bool IsInstruction(Instruction instruction) => instruction.OpCode == Opcode.TForLoop;
        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override void Mutate(Instruction instruction) => instruction.InstructionType = InstructionType.AsBxC;
    }
}
