using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;
using WraithByte.Obfuscation.Opcodes;

namespace WraithByte.Obfuscation;

public class DynamicData
{
    public OpDynamic Virtual;

    public string OverrideString { get; set; } = "";

    public Instruction PreviousData;

    public Opcode PreviousOpcode;
}