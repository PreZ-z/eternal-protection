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

        // Processes a handler string: substitutes Inst[OP_X] column accessors
        // and renames all VM variables to their per-build random identifiers.
        private string ProcessHandler(string handler)
        {
            var n = _context.VmVarNames;
            // Replace instruction field accessors first
            handler = handler
                .Replace("Inst[OP_ENUM]", n["Enum"])
                .Replace("Inst[OP_Data]", $"{n["Col_Data"]}[{n["_pc"]}]")
                .Replace("Inst[OP_Bx]",  $"{n["Col_Bx"]}[{n["_pc"]}]")
                .Replace("Inst[OP_A]",   $"{n["Col_A"]}[{n["_pc"]}]")
                .Replace("Inst[OP_B]",   $"{n["Col_B"]}[{n["_pc"]}]")
                .Replace("Inst[OP_C]",   $"{n["Col_C"]}[{n["_pc"]}]")
                .Replace("Inst[OP_E]",   $"{n["Col_E"]}[{n["_pc"]}]")
                .Replace("Inst[OP_F]",   $"{n["Col_F"]}[{n["_pc"]}]");
            // Rename VM variables (word-boundary safe ordering: longest names first)
            handler = VarRx["InstrPoint"].Replace(handler, n["InstrPoint"]);
            handler = VarRx["Lupvals"].Replace(handler, n["Lupvals"]);
            handler = VarRx["Const"].Replace(handler, n["Const"]);
            handler = VarRx["Stk"].Replace(handler, n["Stk"]);
            handler = VarRx["Top"].Replace(handler, n["Top"]);
            return handler;
        }

        // Per-variable word-boundary regexes built once statically.
        private static readonly System.Collections.Generic.Dictionary<string, Regex> VarRx =
            new(System.StringComparer.Ordinal)
            {
                ["InstrPoint"] = new Regex(@"\bInstrPoint\b", RegexOptions.Compiled),
                ["Lupvals"]    = new Regex(@"\bLupvals\b",    RegexOptions.Compiled),
                ["Const"]      = new Regex(@"\bConst\b",      RegexOptions.Compiled),
                ["Stk"]        = new Regex(@"\bStk\b",        RegexOptions.Compiled),
                ["Top"]        = new Regex(@"\bTop\b",        RegexOptions.Compiled),
            };

        private string BuildDispatchTree(List<VOpcode> virtuals, int start, int end)
        {
            var n = _context.VmVarNames;
            string enumName = n["Enum"];

            if (start > end)
                return string.Empty;

            if (start == end)
                return ProcessHandler(virtuals[start].SelectVariant(_context));

            if (end - start == 1)
            {
                int v0 = virtuals[start].VIndex;
                string body0 = ProcessHandler(virtuals[start].SelectVariant(_context));
                string body1 = ProcessHandler(virtuals[end].SelectVariant(_context));
                return $"if {enumName} == {v0} then {body0} else {body1} end;";
            }

            int mid = (start + end) / 2;
            int pivot = virtuals[mid].VIndex;
            string left  = BuildDispatchTree(virtuals, start, mid);
            string right = BuildDispatchTree(virtuals, mid + 1, end);
            return $"if {enumName} <= {pivot} then {left} else {right} end;";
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

                // All eligible instructions get a polymorphic wrapper (100% polymorphic).
                // Only skip a small fraction to vary output slightly (~10% stay direct).
                if (RandomNumberGenerator.GetInt32(0, 10) == 0)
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

                var n = _context.VmVarNames;
                var sb = new StringBuilder();
                if (!pdata.DontOffsetA)
                    sb.Append($"{n["Col_A"]}[{n["_pc"]}]={n["Col_A"]}[{n["_pc"]}]{(pdata.IsASubtract ? "-" : "+")}{pdata.OffsetA};");
                if (!pdata.DontOffsetB)
                    sb.Append($"{n["Col_B"]}[{n["_pc"]}]={n["Col_B"]}[{n["_pc"]}]{(pdata.IsBSubtract ? "-" : "+")}{pdata.OffsetB};");
                if (!pdata.DontOffsetC)
                    sb.Append($"{n["Col_C"]}[{n["_pc"]}]={n["Col_C"]}[{n["_pc"]}]{(pdata.IsCSubtract ? "-" : "+")}{pdata.OffsetC};");
                sb.Append($"{n["Col_Enum"]}[{n["_pc"]}]=POLY_REPLACE_ENUM;{n["InstrPoint"]}={n["InstrPoint"]}-1;");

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
                "Stk[Inst[OP_A]]=ClosureFactory(Inst[OP_B]+1,InstrPoint,Inst[OP_ENUM],nil,nil,UvBase,nil,Env);",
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
            string dispatchTree = BuildDispatchTree(virtuals, 0, virtuals.Count - 1);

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

            var vm = _context.VmVarNames;
            var tokenMap = new Dictionary<string, string>(80, StringComparer.Ordinal)
            {
                ["__WB_BYTECODE__"] = encodedBytecode,
                ["__WB_DISPATCH_TREE__"] = dispatchTree,
                ["__WB_UNPACK_PATH__"] = "{ " + string.Join(", ", _context.UnpackPath) + " }",
                ["__WB_TOKEN_PATH__"] = "{ " + string.Join(", ", _context.TokenPath) + " }",
                ["__WB_BUILD_SEED__"] = _context.BuildSeed.ToString(),
                ["__WB_LCG_PARAMS__"] = "{ " + string.Join(", ", _context.LcgParams) + " }",
                ["__WB_WIDE_KIND__"] = _context.WideKind.ToString(),
                ["__WB_MAIN_SALT__"] = _context.MainSalt.ToString(),
                ["__WB_MAIN_BASE__"] = _context.MainBase.ToString(),
                ["__WB_CONST_BOX_MAGIC__"] = ((_context.BuildSeed & 0x1FFFFFFFu) | 0x20000000u).ToString(),
                ["__WB_FNV_OFFSET__"] = _context.FnvOffset.ToString(),
                ["__WB_FNV_PRIME__"] = _context.FnvPrime.ToString(),
                // Per-build XorShift32 LRL triplet
                ["__WB_XS_SH1__"]    = _context.XsShifts[0].ToString(),
                ["__WB_XS_SH2__"]    = _context.XsShifts[1].ToString(),
                ["__WB_XS_SH3__"]    = _context.XsShifts[2].ToString(),
                // Per-build LCG parameters
                ["__WB_LCG_A_MUL__"] = _context.LcgAMul.ToString(),
                ["__WB_LCG_A_INC__"] = _context.LcgAInc.ToString(),
                ["__WB_LCG_B_MUL__"] = _context.LcgBMul.ToString(),
                ["__WB_LCG_B_INC__"] = _context.LcgBInc.ToString(),
                // Per-build state init constants
                ["__WB_SI_A__"]      = _context.StateInitA.ToString(),
                ["__WB_SI_B__"]      = _context.StateInitB.ToString(),
                ["__WB_SI_C__"]      = _context.StateInitC.ToString(),
                // Per-build FNV secondary constant
                ["__WB_FNV2__"]      = _context.FnvSecondary.ToString(),
                // Per-build key byte divisors for modes 0-7
                ["__WB_KD0__"]       = _context.KeyByteDivs[0].ToString(),
                ["__WB_KD1__"]       = _context.KeyByteDivs[1].ToString(),
                ["__WB_KD2__"]       = _context.KeyByteDivs[2].ToString(),
                ["__WB_KD3__"]       = _context.KeyByteDivs[3].ToString(),
                ["__WB_KD4__"]       = _context.KeyByteDivs[4].ToString(),
                ["__WB_KD5__"]       = _context.KeyByteDivs[5].ToString(),
                ["__WB_KD6__"]       = _context.KeyByteDivs[6].ToString(),
                ["__WB_KD7__"]       = _context.KeyByteDivs[7].ToString(),
                ["__WB_CX_MUL__"] = _context.CxMul.ToString(),
                ["__WB_CX_ADD__"] = _context.CxAdd.ToString(),
                ["__WB_CX_RESET__"] = _context.CxReset.ToString(),
                ["__WB_PERM_TABLE__"] = "{ " + string.Join(", ", _context.PermMapping) + " }",
                ["OP_ENUM"] = opTokenMap["OP_ENUM"],
                ["OP_Data"] = opTokenMap["OP_Data"],
                ["OP_Bx"]   = opTokenMap["OP_Bx"],
                ["OP_A"]    = opTokenMap["OP_A"],
                ["OP_B"]    = opTokenMap["OP_B"],
                ["OP_C"]    = opTokenMap["OP_C"],
                ["OP_E"]    = opTokenMap["OP_E"],
                ["OP_F"]    = opTokenMap["OP_F"],
                // VM variable name randomization tokens
                ["__V_STK__"]     = vm["Stk"],
                ["__V_IP__"]      = vm["InstrPoint"],
                ["__V_TOP__"]     = vm["Top"],
                ["__V_PC__"]      = vm["_pc"],
                ["__V_ENUM__"]    = vm["Enum"],
                ["__V_CONST__"]   = vm["Const"],
                ["__V_LUVS__"]    = vm["Lupvals"],
                ["__V_CENUM__"]   = vm["Col_Enum"],
                ["__V_CA__"]      = vm["Col_A"],
                ["__V_CB__"]      = vm["Col_B"],
                ["__V_CC__"]      = vm["Col_C"],
                ["__V_CBX__"]     = vm["Col_Bx"],
                ["__V_CE__"]      = vm["Col_E"],
                ["__V_CF__"]      = vm["Col_F"],
                ["__V_CDATA__"]   = vm["Col_Data"],
            };

            string template = string.Concat(VMTemplate.HeaderTemplate, VMTemplate.CoreDispatcherTemplate, VMTemplate.ExecutionTailTemplate);
            return TemplateTokenRegex.Replace(template, m => tokenMap[m.Value]);
        }

        private static readonly Regex OpTokenRegex = new(
            @"OP_(?:ENUM|Data|Bx|A|B|C|E|F)",
            RegexOptions.Compiled);

        private static readonly Regex TemplateTokenRegex = new(
            @"__WB_(?:BYTECODE|DISPATCH_TREE|UNPACK_PATH|TOKEN_PATH|BUILD_SEED|LCG_PARAMS|WIDE_KIND|MAIN_SALT|MAIN_BASE|CONST_BOX_MAGIC|FNV_OFFSET|FNV_PRIME|XS_SH1|XS_SH2|XS_SH3|LCG_A_MUL|LCG_A_INC|LCG_B_MUL|LCG_B_INC|SI_A|SI_B|SI_C|FNV2|KD[0-7]|CX_MUL|CX_ADD|CX_RESET|PERM_TABLE)__|__V_(?:STK|IP|TOP|PC|ENUM|CONST|LUVS|CENUM|CA|CB|CC|CBX|CE|CF|CDATA)__|OP_(?:ENUM|Data|Bx|A|B|C|E|F)",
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
