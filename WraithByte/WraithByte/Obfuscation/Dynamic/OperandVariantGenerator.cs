using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace WraithByte.Obfuscation.Dynamic;

/// <summary>
/// A semantic handler with its own physical A/B/C/E/F layout and encoding.
/// Crucially, encoding happens AFTER reference relocation, base specialization,
/// closure descriptors and gate targets are computed. IR operands stay logical.
/// </summary>
public sealed class OperandVariantOpcode : VOpcode
{
    private readonly VOpcode _semantic;
    private readonly int[] _slots = { 0, 1, 2, 3, 4 };
    private readonly int[] _scale = new int[5], _offset = new int[5], _pcStep = new int[5], _mode = new int[5];
    private static readonly string[] Names = { "A", "B", "C", "E", "F" };
    private static readonly Regex Operand = new(@"Inst\[OP_(Bx|A|B|C|E|F)\]", RegexOptions.Compiled);
    public override string OverrideString { get; set; } = "";
    public OperandVariantOpcode(VOpcode semantic)
    {
        _semantic = semantic;
        do
        {
            for (int i = 4; i > 0; i--)
            {
                int j = RandomNumberGenerator.GetInt32(i + 1);
                (_slots[i], _slots[j]) = (_slots[j], _slots[i]);
            }
        } while (_slots.Select((value, index) => value == index).All(x => x));
        for (int i = 0; i < 5; i++)
        {
            _scale[i] = new[] { 1, 3, 5, 7 }[RandomNumberGenerator.GetInt32(4)];
            _offset[i] = RandomNumberGenerator.GetInt32(17, 8192);
            _pcStep[i] = RandomNumberGenerator.GetInt32(1, 32);
            _mode[i] = RandomNumberGenerator.GetInt32(3);
        }
    }
    private static int Logical(string name) => name == "Bx" ? 1 : Array.IndexOf(Names, name);
    public override bool IsInstruction(Instruction instruction) => false;
    public override void Mutate(Instruction instruction) => _semantic.Mutate(instruction);
    public int PhysicalSlot(int logical) => _slots[logical];
    public int PhysicalColumn(int logical) => new[] { 2, 3, 4, 6, 7 }[_slots[logical]];
    public int Encode(int logical, int value, int pc1)
    {
        int bias = checked(_offset[logical] + pc1 * _pcStep[logical]);
        int result = _mode[logical] switch
        {
            0 => checked(value * _scale[logical] + bias),
            1 => checked(bias - value * _scale[logical]),
            _ => unchecked((int)((uint)value ^ (uint)bias))
        };
        if (result == int.MinValue) throw new InvalidDataException("Operand encoding collided with a reserved marker.");
        return result;
    }
    public int[] EncodeRow(int[] values, int pc1)
    {
        var physical = new int[5];
        for (int i = 0; i < 5; i++) physical[_slots[i]] = Encode(i, values[i], pc1);
        return physical;
    }
    public override string GetObfuscated(ObfuscationContext context)
    {
        var body = _semantic.GetObfuscated(context);
        if (Regex.IsMatch(body, @"Col_(?:A|B|C|E|F|Enum)\["))
            throw new NotSupportedException("A legacy self-modifying handler requires a logical-column adapter: " + _semantic.GetType().Name);
        var needed = Operand.Matches(body).Select(m => Logical(m.Groups[1].Value)).Distinct().ToList();
        for (int i = needed.Count - 1; i > 0; i--)
        {
            int j = RandomNumberGenerator.GetInt32(i + 1);
            (needed[i], needed[j]) = (needed[j], needed[i]);
        }
        var result = new StringBuilder("do ");
        foreach (int logical in needed)
        {
            string column = "Col_" + Names[_slots[logical]] + "[_pc]";
            string local = "_wbop" + logical;
            string bias = $"({_offset[logical]}+_pc*{_pcStep[logical]})";
            string expression = _mode[logical] switch
            {
                0 => $"({column}-{bias})/{_scale[logical]}",
                1 => $"({bias}-{column})/{_scale[logical]}",
                _ => $"BitXOR({column},{bias})"
            };
            result.Append($"local {local}={expression};");
            if (_mode[logical] == 2) result.Append($"if {local}>=2147483648 then {local}={local}-4294967296;end;");
        }
        result.Append(Operand.Replace(body, m => "_wbop" + Logical(m.Groups[1].Value)));
        result.Append(" end;");
        return result.ToString();
    }
    public string Describe() => _semantic.GetType().Name + ":" + VIndex + ":" + string.Join(',', _slots) + ":" + string.Join(',', _mode)
        + ":" + string.Join(',', _scale) + ":" + string.Join(',', _offset) + ":" + string.Join(',', _pcStep);
}

public static class OperandVariantGenerator
{
    public static HashSet<Instruction> Metadata(Chunk chunk)
    {
        var metadata = new HashSet<Instruction>(chunk.Instructions.Where(i => i.InstructionType == InstructionType.Data));
        for (int i = 0; i < chunk.Instructions.Count; i++)
        {
            var instruction = chunk.Instructions[i];
            if (instruction.OpCode != Opcode.Closure) continue;
            var prototype = instruction.PrototypeReference ?? chunk.Functions[instruction.B];
            for (int n = 1; n <= prototype.UpvalueCount; n++)
            {
                if (i + n >= chunk.Instructions.Count || chunk.Instructions[i + n].OpCode is not (Opcode.Move or Opcode.GetUpval))
                    throw new InvalidDataException("Invalid closure capture metadata.");
                metadata.Add(chunk.Instructions[i + n]);
            }
        }
        return metadata;
    }
    public static List<VOpcode> Apply(IEnumerable<Chunk> prototypes, BuildStatistics statistics, int variantCount, bool enabled)
    {
        if (variantCount is < 2 or > 6) throw new ArgumentOutOfRangeException(nameof(variantCount), "Choose 2..6 variants.");
        var groups = new Dictionary<VOpcode, OperandVariantOpcode[]>();
        var counts = new Dictionary<VOpcode, int>();
        var generated = new List<VOpcode>();
        foreach (var chunk in prototypes)
        {
            var metadata = Metadata(chunk);
            statistics.MetadataInstructionCount += metadata.Count;
            foreach (var instruction in chunk.Instructions)
            {
                if (metadata.Contains(instruction)) continue;
                statistics.ExecutableInstructionCount++;
                if (instruction.IsUserCode) statistics.UserExecutableInstructionCount++;
                if (!enabled) continue;
                var original = instruction.CustomData?.Opcode ?? throw new InvalidDataException("Missing semantic opcode handler.");
                if (!groups.TryGetValue(original, out var variants))
                {
                    variants = Enumerable.Range(0, variantCount).Select(_ => new OperandVariantOpcode(original)).ToArray();
                    groups.Add(original, variants);
                    counts.Add(original, RandomNumberGenerator.GetInt32(variantCount));
                    generated.AddRange(variants);
                }
                instruction.CustomData!.Opcode = variants[counts[original]++ % variants.Length];
                instruction.HasDynamicData = true;
                statistics.OperandVariantSites++;
                statistics.PolymorphicInstructionCount++;
                if (instruction.IsUserCode) statistics.UserPolymorphicInstructionCount++;
                string form = original.GetType().Name;
                statistics.PolymorphicHandlerForms[form] = statistics.PolymorphicHandlerForms.GetValueOrDefault(form) + 1;
                string family = instruction.OpCode.ToString();
                statistics.PolymorphicOpcodeFamilies[family] = statistics.PolymorphicOpcodeFamilies.GetValueOrDefault(family) + 1;
            }
        }
        statistics.OperandVariantHandlers = generated.Count;
        if (enabled && statistics.PolymorphicInstructionCount != statistics.ExecutableInstructionCount)
            throw new InvalidDataException("Incomplete executable opcode coverage.");
        return generated;
    }
}
