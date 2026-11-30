using System;
using System.Collections.Generic;
using System.IO;
using WraithByte.Obfuscation.Dynamic;

namespace WraithByte.Bytecode.IR;

/// <summary>Reject incomplete references rather than serialize a partly repaired IR.</summary>
public static class IrValidator
{
    public static void Validate(IEnumerable<Chunk> prototypes)
    {
        foreach (var chunk in prototypes)
        {
            chunk.UpdateMappings();
            if (chunk.Instructions.Count == 0) throw new InvalidDataException("Empty prototype.");
            var metadata = OperandVariantGenerator.Metadata(chunk);
            for (int pc = 0; pc < chunk.Instructions.Count; pc++)
            {
                var instruction = chunk.Instructions[pc];
                if (!ReferenceEquals(instruction.Chunk, chunk)) throw new InvalidDataException("Wrong instruction owner.");
                if (instruction.InstructionType == InstructionType.Data)
                {
                    if (pc == 0 || chunk.Instructions[pc - 1].OpCode != Opcode.SetList || chunk.Instructions[pc - 1].C != 0)
                        throw new InvalidDataException("Orphan SETLIST data word.");
                    continue;
                }
                if (metadata.Contains(instruction)) continue;
                switch (instruction.OpCode)
                {
                    case Opcode.Jmp: case Opcode.ForLoop: case Opcode.ForPrep:
                        var target = instruction.InstructionReference;
                        if (target == null) throw new InvalidDataException($"Unresolved branch at {pc}.");
                        target = target.ObfuscatedBy ?? target;
                        if (!chunk.InstructionMap.ContainsKey(target) || metadata.Contains(target))
                            throw new InvalidDataException($"Non-executable branch target at {pc}.");
                        break;
                    case Opcode.LoadConst: case Opcode.GetGlobal: case Opcode.SetGlobal:
                        if (instruction.ConstantReference == null || !chunk.ConstantMap.ContainsKey(instruction.ConstantReference))
                            throw new InvalidDataException($"Unresolved constant at {pc}.");
                        break;
                    case Opcode.Closure:
                        if (instruction.PrototypeReference == null || !chunk.FunctionMap.ContainsKey(instruction.PrototypeReference))
                            throw new InvalidDataException($"Unresolved closure at {pc}.");
                        break;
                    case Opcode.SetList:
                        if (instruction.C == 0 && (pc + 1 >= chunk.Instructions.Count || chunk.Instructions[pc + 1].InstructionType != InstructionType.Data))
                            throw new InvalidDataException("Missing SETLIST data word.");
                        break;
                }
                if (instruction.OpCode is Opcode.GetTable or Opcode.SetTable or Opcode.Add or Opcode.Sub or Opcode.Mul
                    or Opcode.Div or Opcode.Mod or Opcode.Pow or Opcode.Self or Opcode.Eq or Opcode.Lt or Opcode.Le)
                {
                    if (instruction.B > 255 && (instruction.KBReference == null || !chunk.ConstantMap.ContainsKey(instruction.KBReference)))
                        throw new InvalidDataException($"Unresolved RK operand B at {pc}.");
                    if (instruction.C > 255 && (instruction.KCReference == null || !chunk.ConstantMap.ContainsKey(instruction.KCReference)))
                        throw new InvalidDataException($"Unresolved RK operand C at {pc}.");
                }
            }
        }
    }
}
