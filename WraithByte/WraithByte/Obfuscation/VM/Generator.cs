using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;
using WraithByte.Extensions;
using WraithByte.Obfuscation.Dynamic;
using WraithByte.Obfuscation.Opcodes;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace WraithByte.Obfuscation.VM
{
    public class Generator
    {
        private readonly ObfuscationContext _context;

        public Generator(ObfuscationContext context) =>
            _context = context;

        public bool IsOpcodeUsed(Chunk chunk, VOpcode virtualOpcode)
        {
            foreach (var inst in chunk.Instructions)
            {
                if (virtualOpcode.IsInstruction(inst))
                    return true;
            }

            foreach (var sub in chunk.Functions)
            {
                if (IsOpcodeUsed(sub, virtualOpcode))
                    return true;
            }

            return false;
        }

        private static string ConvertInstToColumns(string handler)
        {
            return handler
                .Replace("Inst[OP_ENUM]", "Enum")
                .Replace("Inst[OP_Data]", "Col_Data[_pc]")
                .Replace("Inst[OP_Bx]", "Col_Bx[_pc]")
                .Replace("Inst[OP_A]", "Col_A[_pc]")
                .Replace("Inst[OP_B]", "Col_B[_pc]")
                .Replace("Inst[OP_C]", "Col_C[_pc]")
                .Replace("Inst[OP_E]", "Col_E[_pc]")
                .Replace("Inst[OP_F]", "Col_F[_pc]");
        }

        private static string BuildDispatchTree(List<VOpcode> virtuals, int start, int end, ObfuscationContext context)
        {
            if (start > end)
                return string.Empty;

            if (start == end)
                return ConvertInstToColumns(virtuals[start].GetObfuscated(context));

            if (end - start == 1)
            {
                int v0 = virtuals[start].VIndex;
                string body0 = ConvertInstToColumns(virtuals[start].GetObfuscated(context));
                string body1 = ConvertInstToColumns(virtuals[end].GetObfuscated(context));
                return $"if Enum == {v0} then {body0} else {body1} end;";
            }

            int mid = (start + end) / 2;
            int pivot = virtuals[mid].VIndex;
            string left = BuildDispatchTree(virtuals, start, mid, context);
            string right = BuildDispatchTree(virtuals, mid + 1, end, context);
            return $"if Enum <= {pivot} then {left} else {right} end;";
        }

        public string GenerateVM(ObfuscationSettings settings)
        {
            var allInstructions = new List<Instruction>();
            var allPrototypes = new List<Chunk>();
            var stack = new Stack<Chunk>();
            stack.Push(_context.HeadChunk);
            while (stack.Count > 0)
            {
                var p = stack.Pop();
                allPrototypes.Add(p);
                allInstructions.AddRange(p.Instructions);
                foreach (var sub in p.Functions)
                    stack.Push(sub);
            }

            var baseVirtuals = typeof(Generator).Assembly.GetTypes()
                .Where(t => t.IsSubclassOf(typeof(VOpcode)) &&
                            !t.IsAbstract &&
                            t != typeof(OpPolymorphic) &&
                            t != typeof(OpDynamic) &&
                            t != typeof(OpDecoyVirtual))
                .Select(t => (VOpcode)Activator.CreateInstance(t)!)
                .ToList();

            var usedVirtuals = new List<VOpcode>();
            foreach (var v in baseVirtuals)
            {
                bool used = false;
                foreach (var chunk in allPrototypes)
                {
                    if (IsOpcodeUsed(chunk, v))
                    {
                        used = true;
                        break;
                    }
                }
                if (used)
                    usedVirtuals.Add(v);
            }

            foreach (var inst in allInstructions)
            {
                if (inst.CustomData?.Opcode != null)
                    continue;

                if (inst.InstructionType == InstructionType.Data)
                {
                    inst.CustomData = new CustomInstructionData
                    {
                        Opcode = usedVirtuals.First()
                    };
                    continue;
                }

                VOpcode? matched = usedVirtuals.FirstOrDefault(v => v.IsInstruction(inst));
                if (matched == null)
                {
                    matched = baseVirtuals.FirstOrDefault(v => v.IsInstruction(inst));
                    if (matched != null && !usedVirtuals.Contains(matched))
                        usedVirtuals.Add(matched);
                }

                if (matched != null)
                {
                    inst.CustomData = new CustomInstructionData { Opcode = matched };
                    _context.InstructionMapping[inst.OpCode] = matched;
                }
            }

            foreach (var v in usedVirtuals)
            {
                if (v is OpMove && !_context.InstructionMapping.ContainsKey(Opcode.Move))
                    _context.InstructionMapping[Opcode.Move] = v;
            }

            var virtuals = new List<VOpcode>(usedVirtuals);

            if (settings.DynamicOpcodeStructure)
            {
                virtuals.AddRange(new DynamicOpcodeStructureGenerator()
                    .GenerateDynamicOpcodeStructure(allInstructions, _context.HeadChunk, settings));
            }

            var polymorphicPairs = new List<(OpPolymorphic poly, Instruction inst)>();
            foreach (var inst in allInstructions)
            {
                if (inst.CustomData?.Opcode == null)
                    continue;

                if (inst.Untouched ||
                    inst.HasObfuscation ||
                    inst == _context.HeadChunk.GateSwitchInstruction ||
                    inst.InstructionType == InstructionType.Data ||
                    inst.OpCode is Opcode.Closure or Opcode.SetList or Opcode.Replay or Opcode.ReplayJmp or Opcode.Dynamic)
                    continue;

                if (RandomNumberGenerator.GetInt32(0, 2) != 0)
                    continue;

                var clonedTarget = (VOpcode)Activator.CreateInstance(inst.CustomData.Opcode.GetType())!;
                virtuals.Add(clonedTarget);
                inst.CustomData.Opcode = clonedTarget;

                var poly = new OpPolymorphic { Owner = inst };
                var pdata = new PolymorphicData
                {
                    Virtual = poly,
                    DontOffsetA = RandomNumberGenerator.GetInt32(0, 2) == 0,
                    DontOffsetB = RandomNumberGenerator.GetInt32(0, 2) == 0,
                    DontOffsetC = RandomNumberGenerator.GetInt32(0, 2) == 0,
                    DontOffsetE = true,
                    DontOffsetF = true,
                    IsASubtract = RandomNumberGenerator.GetInt32(0, 2) == 0,
                    IsBSubtract = RandomNumberGenerator.GetInt32(0, 2) == 0,
                    IsCSubtract = RandomNumberGenerator.GetInt32(0, 2) == 0,
                    OffsetA = RandomNumberGenerator.GetInt32(10, 400),
                    OffsetB = RandomNumberGenerator.GetInt32(10, 400),
                    OffsetC = RandomNumberGenerator.GetInt32(10, 400),
                };

                var sb = new StringBuilder();
                if (!pdata.DontOffsetA)
                    sb.Append($"Col_A[_pc]=Col_A[_pc]{(pdata.IsASubtract ? "-" : "+")}{pdata.OffsetA};");
                if (!pdata.DontOffsetB)
                    sb.Append($"Col_B[_pc]=Col_B[_pc]{(pdata.IsBSubtract ? "-" : "+")}{pdata.OffsetB};");
                if (!pdata.DontOffsetC)
                    sb.Append($"Col_C[_pc]=Col_C[_pc]{(pdata.IsCSubtract ? "-" : "+")}{pdata.OffsetC};");
                sb.Append("Col_Enum[_pc]=POLY_REPLACE_ENUM;InstrPoint=InstrPoint-1;");

                poly.ObfuscatedOverride = sb.ToString();
                inst.HasPolymorphicData = true;
                inst.HasObfuscation = true;
                inst.ObfuscationType = ObfuscationType.Polymorphic;
                inst.PolymorphicData = pdata;

                virtuals.Add(poly);
                polymorphicPairs.Add((poly, inst));
            }

            var decoyTemplates = new List<string>
            {
                "local A=Inst[OP_A];local Offset=(Inst[OP_C]-1)*100;local T=Stk[A];for Idx=1,Inst[OP_B] do T[Offset+Idx]=Stk[A+Idx] end;",
                "local A=Inst[OP_A];local Offset=(Inst[OP_C]-1)*100;local T=Stk[A];local X=Top-A;for Idx=1,X do T[Offset+Idx]=Stk[A+Idx] end;",
                "Stk[Inst[OP_A]]=ClosureFactory(Inst[OP_B]+1,InstrPoint,Enum,nil,nil,UvBase,nil,Env);",
                "local A=Inst[OP_A];Stk[A]=Stk[A](Stk[A+1],Stk[A+2]);",
                "local A=Inst[OP_A];Stk[A]=Stk[A](Unpack(Stk,A+1,Inst[OP_B]));",
                "local A=Inst[OP_A];local R={Stk[A](Stk[A+1])};local E=0;for Idx=A,Inst[OP_C] do E=E+1;Stk[Idx]=R[E];end;",
                "Stk[Inst[OP_A]]=Env[Const[Inst[OP_B]]];",
                "Env[Const[Inst[OP_B]]]=Stk[Inst[OP_A]];",
                "Stk[Inst[OP_A]]=Const[Inst[OP_B]];",
                "Stk[Inst[OP_A]]=Stk[Inst[OP_B]];",
                "Stk[Inst[OP_A]]=Stk[Inst[OP_B]]+Const[Inst[OP_C]];",
                "Stk[Inst[OP_A]]=Stk[Inst[OP_B]]-Stk[Inst[OP_C]];",
                "Stk[Inst[OP_A]]=Stk[Inst[OP_B]]*Const[Inst[OP_C]];",
                "Stk[Inst[OP_A]]=Stk[Inst[OP_B]]/Stk[Inst[OP_C]];",
                "Stk[Inst[OP_A]]=Stk[Inst[OP_B]]%Const[Inst[OP_C]];",
                "Stk[Inst[OP_A]]=Stk[Inst[OP_B]]^Const[Inst[OP_C]];",
                "Stk[Inst[OP_A]]=Stk[Inst[OP_B]][Const[Inst[OP_C]]];",
                "Stk[Inst[OP_A]]=Stk[Inst[OP_B]][Stk[Inst[OP_C]]];",
                "Stk[Inst[OP_B]][Const[Inst[OP_C]]]=Stk[Inst[OP_A]];",
                "Stk[Inst[OP_B]][Stk[Inst[OP_C]]]=Stk[Inst[OP_A]];",
                "if Stk[Inst[OP_A]]==Const[Inst[OP_C]] then InstrPoint=InstrPoint+1;else InstrPoint=Inst[OP_B];end;",
                "if Const[Inst[OP_A]]~=Stk[Inst[OP_C]] then InstrPoint=InstrPoint+1;else InstrPoint=Inst[OP_B];end;",
                "if Stk[Inst[OP_A]]<=Const[Inst[OP_C]] then InstrPoint=InstrPoint+1;else InstrPoint=Inst[OP_B];end;",
                "if Stk[Inst[OP_A]]<Stk[Inst[OP_C]] then InstrPoint=InstrPoint+1;else InstrPoint=Inst[OP_B];end;",
                "if Stk[Inst[OP_A]] then InstrPoint=InstrPoint+1;else InstrPoint=Inst[OP_B];end;",
                "if not Stk[Inst[OP_A]] then InstrPoint=InstrPoint+1;else InstrPoint=Inst[Inst[OP_B];end;",
                "Stk[Inst[OP_A]]=BitXOR(Stk[Inst[OP_B]],Const[Inst[OP_C]]);",
                "Stk[Inst[OP_A]]=BitBAND(Stk[Inst[OP_B]],Stk[Inst[OP_C]]);",
                "Stk[Inst[OP_A]]=BitBOR(Stk[Inst[OP_B]],Const[Inst[OP_C]]);",
                "Stk[Inst[OP_A]]=BitNOT(Stk[Inst[OP_B]]);",
                "Stk[Inst[OP_A]]=BitLSHIFT(Stk[Inst[OP_B]],Inst[OP_C]);",
                "Stk[Inst[OP_A]]=BitRSHIFT(Stk[Inst[OP_B]],Inst[OP_C]);",
                "Stk[Inst[OP_A]]=(not Stk[Inst[OP_B]]);",
                "Stk[Inst[OP_A]]=-Stk[Inst[OP_B]];",
                "Stk[Inst[OP_A]]=#Stk[Inst[OP_B]];",
                "local UV=Upvalues[Inst[OP_B]+UvBase];Stk[Inst[OP_A]]=UV[1][UV[2]];",
                "local UV=Upvalues[Inst[OP_B]+UvBase];UV[1][UV[2]]=Stk[Inst[OP_A]];",
                "Stk[Inst[OP_A]]={};",
                "do return Stk[Inst[OP_A]] end;",
            };

            decoyTemplates[25] = "if not Stk[Inst[OP_A]] then InstrPoint=InstrPoint+1;else InstrPoint=Inst[OP_B];end;";

            int targetTotalVirtuals = Math.Max(virtuals.Count + 24, 195);
            while (virtuals.Count < targetTotalVirtuals)
            {
                string tpl = decoyTemplates[RandomNumberGenerator.GetInt32(decoyTemplates.Count)];
                virtuals.Add(new OpDecoyVirtual(tpl));
            }

            virtuals.Shuffle();
            for (int i = 0; i < virtuals.Count; i++)
                virtuals[i].VIndex = i;

            foreach (var (poly, inst) in polymorphicPairs)
            {
                int targetIdx = inst.CustomData!.Opcode.VIndex;
                poly.ObfuscatedOverride = poly.ObfuscatedOverride.Replace("POLY_REPLACE_ENUM", targetIdx.ToString());
            }

            var opIndices = Enumerable.Range(1, 8).ToList();
            opIndices.Shuffle();
            int opEnum = opIndices[0];
            int opA = opIndices[1];
            int opB = opIndices[2];
            int opC = opIndices[3];
            int opBx = opIndices[4];
            int opE = opIndices[5];
            int opF = opIndices[6];
            int opData = opIndices[7];

            _context.PermMapping = new[] { opEnum, opA, opB, opC, opBx, opE, opF, opData };

            byte[] rawPayload = new Serializer(_context, settings, virtuals).SerializeLChunk(_context.HeadChunk);
            byte[] container = IBPContainer.Pack(rawPayload);
            byte[] rollingCipher = IBPContainer.ApplyRollingCipher(container, _context);
            string encodedBytecode = Base85.Encode(rollingCipher, 0, true);

            virtuals.Sort((x, y) => x.VIndex.CompareTo(y.VIndex));
            string dispatchTree = BuildDispatchTree(virtuals, 0, virtuals.Count - 1, _context);

            var opTokenMap = new Dictionary<string, string>(8, StringComparer.Ordinal)
            {
                ["OP_ENUM"] = opEnum.ToString(),
                ["OP_Data"] = opData.ToString(),
                ["OP_Bx"] = opBx.ToString(),
                ["OP_A"] = opA.ToString(),
                ["OP_B"] = opB.ToString(),
                ["OP_C"] = opC.ToString(),
                ["OP_E"] = opE.ToString(),
                ["OP_F"] = opF.ToString()
            };
            dispatchTree = OpTokenRegex.Replace(dispatchTree, m => opTokenMap[m.Value]);

            var tokenMap = new Dictionary<string, string>(24, StringComparer.Ordinal)
            {
                ["__IB1_BYTECODE__"] = encodedBytecode,
                ["__IB1_DISPATCH_TREE__"] = dispatchTree,
                ["__IB1_UNPACK_PATH__"] = "{ " + string.Join(", ", _context.UnpackPath) + " }",
                ["__IB1_TOKEN_PATH__"] = "{ " + string.Join(", ", _context.TokenPath) + " }",
                ["__IB1_BUILD_SEED__"] = _context.BuildSeed.ToString(),
                ["__IB1_LCG_PARAMS__"] = "{ " + string.Join(", ", _context.LcgParams) + " }",
                ["__IB1_WIDE_KIND__"] = _context.WideKind.ToString(),
                ["__IB1_MAIN_SALT__"] = _context.MainSalt.ToString(),
                ["__IB1_MAIN_BASE__"] = _context.MainBase.ToString(),
                ["__IB1_CONST_BOX_MAGIC__"] = ((_context.BuildSeed & 0x1FFFFFFFu) | 0x20000000u).ToString(),
                ["__IB1_FNV_OFFSET__"] = _context.FnvOffset.ToString(),
                ["__IB1_FNV_PRIME__"] = _context.FnvPrime.ToString(),
                ["__IB1_CX_MUL__"] = _context.CxMul.ToString(),
                ["__IB1_CX_ADD__"] = _context.CxAdd.ToString(),
                ["__IB1_CX_RESET__"] = _context.CxReset.ToString(),
                ["__IB1_PERM_TABLE__"] = "{ " + string.Join(", ", _context.PermMapping) + " }",
                ["OP_ENUM"] = opTokenMap["OP_ENUM"],
                ["OP_Data"] = opTokenMap["OP_Data"],
                ["OP_Bx"] = opTokenMap["OP_Bx"],
                ["OP_A"] = opTokenMap["OP_A"],
                ["OP_B"] = opTokenMap["OP_B"],
                ["OP_C"] = opTokenMap["OP_C"],
                ["OP_E"] = opTokenMap["OP_E"],
                ["OP_F"] = opTokenMap["OP_F"]
            };

            string template = string.Concat(VMTemplate.HeaderTemplate, VMTemplate.CoreDispatcherTemplate, VMTemplate.ExecutionTailTemplate);
            return TemplateTokenRegex.Replace(template, m => tokenMap[m.Value]);
        }

        private static readonly Regex OpTokenRegex = new(
            @"OP_(?:ENUM|Data|Bx|A|B|C|E|F)",
            RegexOptions.Compiled);

        private static readonly Regex TemplateTokenRegex = new(
            @"__IB1_(?:BYTECODE|DISPATCH_TREE|UNPACK_PATH|TOKEN_PATH|BUILD_SEED|LCG_PARAMS|WIDE_KIND|MAIN_SALT|MAIN_BASE|CONST_BOX_MAGIC|FNV_OFFSET|FNV_PRIME|CX_MUL|CX_ADD|CX_RESET|PERM_TABLE)__|OP_(?:ENUM|Data|Bx|A|B|C|E|F)",
            RegexOptions.Compiled);

        private sealed class OpDecoyVirtual : VOpcode
        {
            public override string OverrideString { get; set; }

            public OpDecoyVirtual(string overrideString) =>
                OverrideString = overrideString;

            public override bool IsInstruction(Instruction instruction) => false;

            public override string GetObfuscated(ObfuscationContext context) => OverrideString;
        }
    }
}
