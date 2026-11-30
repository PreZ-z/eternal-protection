using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;

namespace WraithByte.ControlFlow;

/// <summary>
/// Relocates executable basic blocks, never individual dependent instructions.
/// Skip-next instructions receive explicit edges. Closure capture records and
/// SETLIST extension words are atomic and cannot become branch destinations.
/// Runs on unmutated Lua 5.1 IR, before security headers and opcode specialization.
/// </summary>
public static class BasicBlockReorder
{
    private sealed record Unit(int Index, List<Instruction> Instructions)
    {
        public Instruction First => Instructions[0];
        public int Next => Index + Instructions.Count;
    }

    public static int Apply(IEnumerable<Chunk> chunks)
    {
        int total = 0;
        foreach (var chunk in chunks) total += Apply(chunk);
        return total;
    }

    private static bool IsSkip(Opcode op) => op is Opcode.Eq or Opcode.Lt or Opcode.Le
        or Opcode.Test or Opcode.TestSet or Opcode.TForLoop;
    private static bool IsBranch(Opcode op) => op is Opcode.Jmp or Opcode.ForPrep or Opcode.ForLoop;
    private static bool IsExit(Opcode op) => op is Opcode.Return or Opcode.TailCall;

    public static int Apply(Chunk chunk)
    {
        var original = chunk.Instructions.ToList();
        if (original.Count == 0) throw new InvalidDataException("Empty prototype.");
        var units = new List<Unit>();
        var starts = new Dictionary<Instruction, int>();
        for (int i = 0; i < original.Count;)
        {
            var instruction = original[i];
            if (instruction.InstructionType == InstructionType.Data)
                throw new InvalidDataException("Orphan SETLIST extension word.");
            int count = 1;
            if (instruction.OpCode == Opcode.Closure)
            {
                var proto = instruction.PrototypeReference ?? throw new InvalidDataException("Unresolved closure.");
                count += proto.UpvalueCount;
                if (i + count > original.Count) throw new InvalidDataException("Truncated closure captures.");
                for (int k = 1; k < count; k++)
                    if (original[i + k].OpCode is not (Opcode.Move or Opcode.GetUpval))
                        throw new InvalidDataException("Invalid closure capture record.");
            }
            if (instruction.OpCode == Opcode.SetList && instruction.C == 0)
            {
                count++;
                if (i + 1 >= original.Count || original[i + 1].InstructionType != InstructionType.Data)
                    throw new InvalidDataException("Missing SETLIST extension word.");
            }
            starts.Add(instruction, i);
            units.Add(new Unit(i, original.GetRange(i, count)));
            i += count;
        }
        var leaders = new HashSet<int> { 0 };
        void RequireEntry(int index)
        {
            if (index < 0 || index >= original.Count || !starts.ContainsKey(original[index]))
                throw new InvalidDataException($"Control-flow target {index} is not executable.");
            leaders.Add(index);
        }
        foreach (var unit in units)
        {
            var op = unit.First.OpCode;
            bool skip = IsSkip(op) || (op == Opcode.LoadBool && unit.First.C != 0);
            if (IsBranch(op))
            {
                if (unit.First.InstructionReference == null || !starts.TryGetValue(unit.First.InstructionReference, out var target))
                    throw new InvalidDataException("Unresolved or non-executable jump target.");
                RequireEntry(target);
            }
            if (skip)
            {
                RequireEntry(unit.Index + 1);
                RequireEntry(unit.Index + 2);
            }
            if ((IsBranch(op) || IsExit(op) || skip) && unit.Next < original.Count)
                RequireEntry(unit.Next);
        }

        Instruction JumpTo(int index)
        {
            RequireEntry(index);
            return new Instruction(chunk, Opcode.Jmp)
            {
                A = 0, B = 0, C = 0, Untouched = true,
                InstructionReference = original[index]
            };
        }

        var blocks = new List<List<Instruction>>();
        var block = new List<Instruction>();
        foreach (var unit in units)
        {
            block.AddRange(unit.Instructions);
            var op = unit.First.OpCode;
            bool terminated = false;
            if (IsSkip(op))
            {
                block.Add(JumpTo(unit.Index + 1));
                block.Add(JumpTo(unit.Index + 2));
                terminated = true;
            }
            else if (op == Opcode.LoadBool && unit.First.C != 0)
            {
                unit.First.C = 0;
                block.Add(JumpTo(unit.Index + 2));
                terminated = true;
            }
            else if (op is Opcode.Jmp or Opcode.ForPrep || IsExit(op)) terminated = true;
            else if (op == Opcode.ForLoop)
            {
                block.Add(JumpTo(unit.Next));
                terminated = true;
            }
            else if (unit.Next < original.Count && (leaders.Contains(unit.Next) || block.Count >= 12))
            {
                block.Add(JumpTo(unit.Next));
                terminated = true;
            }
            if (terminated)
            {
                blocks.Add(block);
                block = new List<Instruction>();
            }
        }
        if (block.Count != 0)
            throw new InvalidDataException("Prototype falls off its instruction stream.");
        // Keep the entry block first; all remaining ordering is per-build random.
        for (int i = blocks.Count - 1; i > 1; i--)
        {
            int j = RandomNumberGenerator.GetInt32(1, i + 1);
            (blocks[i], blocks[j]) = (blocks[j], blocks[i]);
        }
        chunk.Instructions = blocks.SelectMany(b => b).ToList();
        chunk.UpdateMappings();
        foreach (var instruction in chunk.Instructions)
        {
            if (IsBranch(instruction.OpCode) && (instruction.InstructionReference == null || !chunk.InstructionMap.ContainsKey(instruction.InstructionReference)))
                throw new InvalidDataException("Lost branch during block relocation.");
            instruction.UpdateReferences();
        }
        return blocks.Count;
    }
}
