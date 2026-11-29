using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;
using WraithByte.Obfuscation.Opcodes;
using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace WraithByte.Obfuscation.Dynamic
{
    public class DynamicOpcodeStructureGenerator
    {
        private int MutationsGenerated = 0;

        public List<VOpcode> GenerateDynamicOpcodeStructure(List<Instruction> instructions, Chunk chunk, ObfuscationSettings settings)
        {
            var virtuals = new List<VOpcode>();
            if (!settings.DynamicOpcodeStructure)
                return virtuals;

            var branchTargets = new HashSet<Instruction>();
            foreach (var inst in chunk.Instructions)
            {
                if (inst.InstructionReference != null)
                    branchTargets.Add(inst.InstructionReference);
            }

            int userStartIdx = chunk.UserCodeStartPc > 0 ? chunk.UserCodeStartPc - 1 : 0;
            int maxMutations = (instructions.FindAll(x => x.OpCode is Opcode.SetTable).Count +
                                instructions.FindAll(x => x.OpCode is Opcode.GetTable).Count) / 25;

            int slotFloor = Math.Max(
                100000,
                Math.Max(chunk.Constants.Count, Math.Max(chunk.StackSize, Math.Max((int)chunk.UpvalueCount, chunk.Functions.Count))) + 10000);
            var usedSlots = new HashSet<int>();

            int AllocSlot()
            {
                int slot;
                do
                {
                    slot = slotFloor + RandomNumberGenerator.GetInt32(0, 500000);
                } while (!usedSlots.Add(slot));
                return slot;
            }

            var tableNames = new List<string> { "Stk", "Const", "Upvalues", "Proto" };
            var opNames = new List<string> { "OP_E", "OP_F" };

            foreach (var instruction in new List<Instruction>(instructions))
            {
                if (MutationsGenerated >= maxMutations)
                    return virtuals;

                if (instruction.Chunk != chunk ||
                    instruction.Untouched ||
                    instruction.HasObfuscation ||
                    instruction.HasLinkedInstruction ||
                    instruction.ObfuscatedBy != null ||
                    branchTargets.Contains(instruction))
                {
                    continue;
                }

                int idx = chunk.Instructions.IndexOf(instruction);
                if (idx <= 2 || idx < userStartIdx)
                    continue;

                if (RandomNumberGenerator.GetInt32(0, 3) != 1)
                    continue;

                if (instruction.OpCode == Opcode.GetTable)
                {
                    var clonedVirtual = (VOpcode)Activator.CreateInstance(instruction.CustomData!.Opcode.GetType())!;
                    int whatChanged = RandomNumberGenerator.GetInt32(1, 3);
                    var newVirtual = new OpDynamic();
                    OpDynamic? newVirtualSecond = null;
                    var usedNames = new List<string>();

                    var name = Utils.GetName(tableNames, usedNames);
                    var nameOp = Utils.GetName(opNames, usedNames);

                    if (instruction.C <= 255)
                    {
                        if (whatChanged == 1)
                        {
                            switch (RandomNumberGenerator.GetInt32(1, 7))
                            {
                                case 1:
                                    clonedVirtual.OverrideString = $"{name}[Inst[{nameOp}]][Inst[OP_A]]=Stk[Inst[OP_B]][Stk[Inst[OP_C]]];";
                                    break;
                                case 2:
                                    clonedVirtual.OverrideString = $"Stk[Inst[OP_A]]={name}[Inst[{nameOp}]][Inst[OP_B]][Stk[Inst[OP_C]]];";
                                    break;
                                case 3:
                                    clonedVirtual.OverrideString = $"Stk[Inst[OP_A]]=Stk[Inst[OP_B]][{name}[Inst[{nameOp}]][Inst[OP_C]]];";
                                    break;
                                case 4:
                                    clonedVirtual.OverrideString = $"{name}[Inst[{nameOp}]][Inst[OP_A]]={name}[Inst[{nameOp}]][Inst[OP_B]][Stk[Inst[OP_C]]];";
                                    break;
                                case 5:
                                    clonedVirtual.OverrideString = $"{name}[Inst[{nameOp}]][Inst[OP_A]]=Stk[Inst[OP_B]][{name}[Inst[{nameOp}]][Inst[OP_C]]];";
                                    break;
                                default:
                                    clonedVirtual.OverrideString = $"Stk[Inst[OP_A]]={name}[Inst[{nameOp}]][Inst[OP_B]][{name}[Inst[{nameOp}]][Inst[OP_C]]];";
                                    break;
                            }
                            newVirtual.ObfuscatedOverride = $"{name}[Inst[{nameOp}]] = Stk;";
                        }
                        else
                        {
                            var name2 = Utils.GetName(tableNames, usedNames);
                            var nameOp2 = Utils.GetName(opNames, usedNames);
                            switch (RandomNumberGenerator.GetInt32(1, 9))
                            {
                                case 1:
                                    clonedVirtual.OverrideString = $"{name}[Inst[{nameOp}]][Inst[OP_A]]={name2}[Inst[{nameOp2}]][Inst[OP_B]][Stk[Inst[OP_C]]];";
                                    break;
                                case 2:
                                    clonedVirtual.OverrideString = $"{name2}[Inst[{nameOp2}]][Inst[OP_A]]=Stk[Inst[OP_B]][{name}[Inst[{nameOp}]][Inst[OP_C]]];";
                                    break;
                                case 3:
                                    clonedVirtual.OverrideString = $"{name2}[Inst[{nameOp2}]][Inst[OP_A]]={name}[Inst[{nameOp}]][Inst[OP_B]][Stk[Inst[OP_C]]];";
                                    break;
                                case 4:
                                    clonedVirtual.OverrideString = $"{name}[Inst[{nameOp}]][Inst[OP_A]]=Stk[Inst[OP_B]][{name2}[Inst[{nameOp2}]][Inst[OP_C]]];";
                                    break;
                                case 5:
                                    clonedVirtual.OverrideString = $"Stk[Inst[OP_A]]={name}[Inst[{nameOp}]][Inst[OP_B]][{name2}[Inst[{nameOp2}]][Inst[OP_C]]];";
                                    break;
                                case 6:
                                    clonedVirtual.OverrideString = $"Stk[Inst[OP_A]]=Stk[Inst[OP_B]][{name2}[Inst[{nameOp2}]][Inst[OP_C]]];";
                                    break;
                                case 7:
                                    clonedVirtual.OverrideString = $"Stk[Inst[OP_A]]={name2}[Inst[{nameOp2}]][Inst[OP_B]][{name2}[Inst[{nameOp2}]][Inst[OP_C]]];";
                                    break;
                                default:
                                    clonedVirtual.OverrideString = $"{name2}[Inst[{nameOp2}]][Inst[OP_A]]={name2}[Inst[{nameOp2}]][Inst[OP_B]][{name2}[Inst[{nameOp2}]][Inst[OP_C]]];";
                                    break;
                            }
                            newVirtual.ObfuscatedOverride = $"{name}[Inst[{nameOp}]] = Stk;";
                            newVirtualSecond = new OpDynamic
                            {
                                ObfuscatedOverride = $"{name2}[Inst[{nameOp2}]] = {name}[Inst[{nameOp}]];"
                            };
                        }
                    }
                    else
                    {
                        if (whatChanged == 1)
                        {
                            switch (RandomNumberGenerator.GetInt32(1, 5))
                            {
                                case 1:
                                    clonedVirtual.OverrideString = $"{name}[Inst[{nameOp}]][Inst[OP_A]]=Stk[Inst[OP_B]][Const[Inst[OP_C]]];";
                                    break;
                                case 2:
                                    clonedVirtual.OverrideString = $"Stk[Inst[OP_A]]={name}[Inst[{nameOp}]][Inst[OP_B]][Const[Inst[OP_C]]];";
                                    break;
                                case 3:
                                    clonedVirtual.OverrideString = $"{name}[Inst[{nameOp}]][Inst[OP_A]]={name}[Inst[{nameOp}]][Inst[OP_B]][Const[Inst[OP_C]]];";
                                    break;
                                default:
                                    clonedVirtual.OverrideString = $"Stk[Inst[OP_A]]=Stk[Inst[OP_B]][{name}[Inst[{nameOp}]][Inst[OP_C]]];";
                                    newVirtual.ObfuscatedOverride = $"{name}[Inst[{nameOp}]] = Const;";
                                    break;
                            }
                            if (string.IsNullOrEmpty(newVirtual.ObfuscatedOverride))
                                newVirtual.ObfuscatedOverride = $"{name}[Inst[{nameOp}]] = Stk;";
                        }
                        else
                        {
                            var name2 = Utils.GetName(tableNames, usedNames);
                            var nameOp2 = Utils.GetName(opNames, usedNames);
                            clonedVirtual.OverrideString = $"{name}[Inst[{nameOp}]][Inst[OP_A]]={name2}[Inst[{nameOp2}]][Inst[OP_B]][Const[Inst[OP_C]]];";
                            newVirtual.ObfuscatedOverride = $"{name}[Inst[{nameOp}]] = Stk;";
                            newVirtualSecond = new OpDynamic
                            {
                                ObfuscatedOverride = $"{name2}[Inst[{nameOp2}]] = {name}[Inst[{nameOp}]];"
                            };
                        }
                    }

                    SpliceDynamic(chunk, instruction, clonedVirtual, newVirtual, newVirtualSecond, virtuals, AllocSlot);
                    MutationsGenerated++;
                }
                else if (instruction.OpCode == Opcode.SetTable && instruction.C <= 255)
                {
                    var clonedVirtual = (VOpcode)Activator.CreateInstance(instruction.CustomData!.Opcode.GetType())!;
                    var newVirtual = new OpDynamic();
                    OpDynamic? newVirtualSecond = null;
                    var usedNames = new List<string>();

                    var name = Utils.GetName(tableNames, usedNames);
                    var nameOp = Utils.GetName(opNames, usedNames);

                    if (instruction.B <= 255)
                    {
                        switch (RandomNumberGenerator.GetInt32(1, 8))
                        {
                            case 1:
                                clonedVirtual.OverrideString = $"{name}[Inst[{nameOp}]][Inst[OP_A]][Stk[Inst[OP_B]]]=Stk[Inst[OP_C]];";
                                break;
                            case 2:
                                clonedVirtual.OverrideString = $"{name}[Inst[{nameOp}]][Inst[OP_A]][{name}[Inst[{nameOp}]][Inst[OP_B]]]=Stk[Inst[OP_C]];";
                                break;
                            case 3:
                                clonedVirtual.OverrideString = $"{name}[Inst[{nameOp}]][Inst[OP_A]][{name}[Inst[{nameOp}]][Inst[OP_B]]]={name}[Inst[{nameOp}]][Inst[OP_C]];";
                                break;
                            case 4:
                                clonedVirtual.OverrideString = $"Stk[Inst[OP_A]][{name}[Inst[{nameOp}]][Inst[OP_B]]]={name}[Inst[{nameOp}]][Inst[OP_C]];";
                                break;
                            case 5:
                                clonedVirtual.OverrideString = $"Stk[Inst[OP_A]][Stk[Inst[OP_B]]]={name}[Inst[{nameOp}]][Inst[OP_C]];";
                                break;
                            case 6:
                                clonedVirtual.OverrideString = $"Stk[Inst[OP_A]][{name}[Inst[{nameOp}]][Inst[OP_B]]]=Stk[Inst[OP_C]];";
                                break;
                            default:
                                clonedVirtual.OverrideString = $"Stk[Inst[OP_A]][{name}[Inst[{nameOp}]][Inst[OP_B]]]={name}[Inst[{nameOp}]][Inst[OP_C]];";
                                break;
                        }
                        newVirtual.ObfuscatedOverride = $"{name}[Inst[{nameOp}]] = Stk;";
                    }
                    else
                    {
                        var name2 = Utils.GetName(tableNames, usedNames);
                        var nameOp2 = Utils.GetName(opNames, usedNames);
                        switch (RandomNumberGenerator.GetInt32(1, 4))
                        {
                            case 1:
                                clonedVirtual.OverrideString = $"{name}[Inst[{nameOp}]][Inst[OP_A]][{name2}[Inst[{nameOp2}]][Inst[OP_B]]]=Stk[Inst[OP_C]];";
                                break;
                            case 2:
                                clonedVirtual.OverrideString = $"Stk[Inst[OP_A]][{name2}[Inst[{nameOp2}]][Inst[OP_B]]]={name}[Inst[{nameOp}]][Inst[OP_C]];";
                                break;
                            default:
                                clonedVirtual.OverrideString = $"{name}[Inst[{nameOp}]][Inst[OP_A]][{name2}[Inst[{nameOp2}]][Inst[OP_B]]]={name}[Inst[{nameOp}]][Inst[OP_C]];";
                                break;
                        }
                        newVirtual.ObfuscatedOverride = $"{name}[Inst[{nameOp}]] = Stk;";
                        newVirtualSecond = new OpDynamic
                        {
                            ObfuscatedOverride = $"{name2}[Inst[{nameOp2}]] = Const;"
                        };
                    }

                    SpliceDynamic(chunk, instruction, clonedVirtual, newVirtual, newVirtualSecond, virtuals, AllocSlot);
                    MutationsGenerated++;
                }
            }

            if (MutationsGenerated > 0)
            {
                chunk.UpdateMappings();
                foreach (var x in chunk.Instructions)
                    x.UpdateReferences();
            }

            return virtuals;
        }

        private static void SpliceDynamic(
            Chunk chunk,
            Instruction instruction,
            VOpcode clonedVirtual,
            OpDynamic newVirtual,
            OpDynamic? newVirtualSecond,
            List<VOpcode> virtuals,
            Func<int> allocSlot)
        {
            int e1 = allocSlot();
            int f1 = allocSlot();

            var newDynamic = new Instruction(chunk, Opcode.Dynamic)
            {
                A = instruction.A,
                B = instruction.B,
                C = instruction.C,
                E = e1,
                F = f1,
                Untouched = true,
                CustomData = new CustomInstructionData { Opcode = newVirtual }
            };

            instruction.E = e1;
            instruction.F = f1;
            instruction.CustomData!.Opcode = clonedVirtual;

            int indexOfInstruction = chunk.Instructions.IndexOf(instruction);
            chunk.Instructions.Insert(indexOfInstruction, newDynamic);
            virtuals.Add(newVirtual);

            if (newVirtualSecond != null)
            {
                var newDynamic2 = new Instruction(chunk, Opcode.Dynamic)
                {
                    A = instruction.A,
                    B = instruction.B,
                    C = instruction.C,
                    E = e1,
                    F = f1,
                    Untouched = true,
                    CustomData = new CustomInstructionData { Opcode = newVirtualSecond }
                };
                chunk.Instructions.Insert(indexOfInstruction + 1, newDynamic2);
                virtuals.Add(newVirtualSecond);
            }

            virtuals.Add(clonedVirtual);
        }
    }
}
