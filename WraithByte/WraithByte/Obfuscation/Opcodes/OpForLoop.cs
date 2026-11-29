using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;

namespace WraithByte.Obfuscation.Opcodes
{
    public class OpForLoop : VOpcode
    {
        public override string OverrideString { get; set; } = @"
local A = Inst[OP_A];
local step = Stk[A + 2];
local index = Stk[A] + step;
local limit = Stk[A + 1];
local loops;
if step == Abs(step) then
	loops = index <= limit;
else
	loops = index >= limit;
end;
if loops then
	Stk[A] = index;
	Stk[A + 3] = index;
	InstrPoint = Inst[OP_B];
end;
";

        public override bool IsInstruction(Instruction instruction) =>
            instruction.OpCode == Opcode.ForLoop;

        public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        public override string[] GetHandlerVariants(ObfuscationContext context) => new[]
        {
            @"
local A = Inst[OP_A];
local step = Stk[A + 2];
local index = Stk[A] + step;
local limit = Stk[A + 1];
local loops;
if step == Abs(step) then
	loops = index <= limit;
else
	loops = index >= limit;
end;
if loops then
	Stk[A] = index;
	Stk[A + 3] = index;
	InstrPoint = Inst[OP_B];
end;
",
            @"
local _a = Inst[OP_A];
local _step = Stk[_a + 2];
local _idx = Stk[_a] + _step;
local _lim = Stk[_a + 1];
local _go;
if _step >= 0 then
	_go = _idx <= _lim;
else
	_go = _idx >= _lim;
end;
if _go then
	Stk[_a] = _idx;
	Stk[_a + 3] = _idx;
	InstrPoint = Inst[OP_B];
end;
",
        };
        public override void Mutate(Instruction instruction)
        {
            instruction.B += instruction.PC + 1;
        }
    }
}