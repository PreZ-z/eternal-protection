using System.Collections.Generic;
namespace WraithByte.Obfuscation;

/// <summary>Measured transformations, never inferred from enabled switches.</summary>
public sealed class BuildStatistics
{
    public int PooledStringCount { get; set; }
    public int PooledNumberCount { get; set; }
    public int InputPrototypeCount { get; set; }
    public int InputInstructionCount { get; set; }
    public int ReorderedBlockCount { get; set; }
    public int OutputPrototypeCount { get; set; }
    public int OutputInstructionCount { get; set; }
    public int VirtualHandlerCount { get; set; }
    public int OperandVariantHandlers { get; set; }
    public int OperandVariantSites { get; set; }
    public int ExecutableInstructionCount { get; set; }
    public int UserExecutableInstructionCount { get; set; }
    public int UserPolymorphicInstructionCount { get; set; }
    public int PolymorphicInstructionCount { get; set; }
    public int MetadataInstructionCount { get; set; }
    public double PolymorphicCoveragePercent => ExecutableInstructionCount == 0 ? 0 : 100.0 * PolymorphicInstructionCount / ExecutableInstructionCount;
    public int RawInstructionWordsDiscarded { get; set; }
    public int PrototypeOpcodeMaps { get; set; }
    public int EncryptedConstantCount { get; set; }
    public int EncryptedStringCount { get; set; }
    public int EncryptedNumberCount { get; set; }
    public int EncryptedBooleanCount { get; set; }
    public int EncryptedNilCount { get; set; }
    public long ConstantCiphertextBytes { get; set; }
    public int PlaintextConstantCount { get; set; }
    public bool PayloadAuthenticated { get; set; }
    public bool LazyConstantDecoding { get; set; } = true;
    public Dictionary<string, int> PolymorphicOpcodeFamilies { get; set; } = new();
    public Dictionary<string, int> PolymorphicHandlerForms { get; set; } = new();
    public string LayoutFingerprint { get; set; } = "";
}
