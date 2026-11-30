using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;
using WraithByte.ControlFlow;
using WraithByte.Extensions;
using WraithByte.Compiler;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace WraithByte.Obfuscation.VM
{
    public class SecurityPipeline
    {
        public static readonly HashSet<Opcode> BlacklistedOpcodes = new()
    {
        Opcode.Jmp,
        Opcode.Eq,
        Opcode.Lt,
        Opcode.Le,
        Opcode.TForLoop,
        Opcode.ForLoop,
        Opcode.ForPrep,
        Opcode.Test,
        Opcode.TestSet,
        Opcode.LoadBool,
        Opcode.SetList,
        Opcode.Move,
        Opcode.Closure,
        Opcode.GetUpval,
        Opcode.SetUpval,
        Opcode.GetInstruction,
        Opcode.CallSpec,
        Opcode.SetTableNB,
        Opcode.SetTableNC,
        Opcode.PushAKey,
        Opcode.PushBKey,
        Opcode.Polymorphic,
        Opcode.FuncDecl1,
        Opcode.FuncDecl2,
        Opcode.FuncDecl3,
        Opcode.GetGlobal,
        Opcode.SetGlobal,
        Opcode.LoadConst,
        Opcode.PushCodeAndPerm,
        Opcode.PushVMInternal,
        Opcode.PushDecryptor,
        Opcode.PrepEnv,
        Opcode.PrepTop,
        Opcode.PrepLUpvals,
        Opcode.PrepVararg,
        Opcode.PrepPCount,
        Opcode.PrepStack,
        Opcode.PrepArgs,
        Opcode.PrepConsts,
        Opcode.PrepProtos,
        Opcode.PrepArgs,
        Opcode.PrepParams,
    };

        public HashSet<Chunk> EmbeddedChunks = new();

        public Chunk GetChunkRepresentation(string input)
        {

            var ATList = Lua51Compiler.CompileToChunk(input);

            ATList.Instructions.Remove(ATList.Instructions.Last());

            foreach (var instruction in ATList.Instructions)
                if (instruction.OpCode is Opcode.SetUpval or Opcode.GetUpval)
                    throw new Exception("Upvalues cannot be present in appended code");

            ATList.UpdateMappings();

            return ATList;
        }

        private int GetRegister(bool shift = false, List<int> usedRegisters = null)
        {
            int register;

            do
            {
                register = RandomNumberGenerator.GetInt32(190, shift ? 100 : 245);
            } while (usedRegisters.Contains(register));

            usedRegisters.Add(register);

            return register;
        }

        public void SubstituteOpcode(Chunk prototype, int start) 
        {
            for (var i = start; i < prototype.Instructions.Count; i++)
            {
                var instruction = prototype.Instructions[i];
                switch (instruction.OpCode)
                {
                    case Opcode.Jmp:
                        {
                            if (RandomNumberGenerator.GetInt32(0, 5) == RandomNumberGenerator.GetInt32(0, 5))
                            {
                                var ForPrep = new Instruction(prototype, Opcode.ForPrep)
                                {
                                    Chunk = instruction.Chunk,
                                    A = RandomNumberGenerator.GetInt32(-200, -150),
                                    B = instruction.B,
                                    C = instruction.C,
                                    HasObfuscation = true,
                                };

                                var redirectionPattern = new List<Instruction>
                                        {
                                            ForPrep
                                        };
                                prototype.Instructions.InsertRange(prototype.Instructions.IndexOf(instruction), redirectionPattern);
                                prototype.Instructions.RemoveAt(prototype.Instructions.IndexOf(instruction));
                            }
                            break;
                        }

                }
            }
        }

        private static string XorString(byte key, string input)
        {
            var sb = new StringBuilder(input.Length);

            foreach (var c in input)
                sb.Append((char)((byte)c ^ key));

            var result = sb.ToString();

            return result;
        }

        public void ProtectRegion(Chunk prototype, ObfuscationSettings settings, int start, List<int> encryptionKeys)
        {
            var protectedInstructions = new List<Instruction>();
            var obfuscatedInstructions = new List<Instruction>();
            var obfuscatedGlobalInstructions = new List<Instruction>();
            var ConstantReloading = new List<Instruction>();

            for (var i = start; i < prototype.Instructions.Count; i++)
            {
                var instruction = prototype.Instructions[i];

                switch (instruction.OpCode)
                {

                    case Opcode.GetGlobal when settings.EnhancedSecurity:
                        {
                            obfuscatedGlobalInstructions.Add(instruction);
                            break;
                        }

                    default:
                        {
                            if (BlacklistedOpcodes.Contains(instruction.OpCode))
                                break;

                            if (instruction.KBReference is not null || instruction.KCReference is not null)
                                break;

                            if (instruction.A > 255 || instruction.B > 255 || instruction.C > 255)
                                break;

                            if (!instruction.Untouched)
                                break;

                            continue;
                        }
                }
            }

            // Lua interns string constants. A global name may be the SAME object
            // as a source string literal, so aliasing must never mutate that object.
            var globalAliases = new Dictionary<string, Constant>(StringComparer.Ordinal);
            foreach (var instruction in obfuscatedGlobalInstructions)
            {
                instruction.ObfuscatedBy = instruction;
                instruction.ObfuscationType = ObfuscationType.ObfuscatedGlobal;
                var original = instruction.ConstantReference ?? prototype.Constants[instruction.B];
                if (original.Data is string name && prototype.ObfuscatedEnvironmentNames.TryGetValue(name, out var alias))
                {
                    if (!globalAliases.TryGetValue(name, out var constant))
                    {
                        constant = new Constant { Type = ConstantType.String, Data = alias };
                        globalAliases.Add(name, constant);
                        prototype.Constants.Add(constant);
                    }
                    instruction.ConstantReference = constant;
                    instruction.B = prototype.Constants.IndexOf(constant);
                }
            }

            foreach (var instruction in protectedInstructions)
            {
                Instruction trapInstruction;

                switch (instruction.OpCode)
                {
                    case Opcode.GetTable:
                        {
                            trapInstruction = new Instruction(prototype, Opcode.GetTable)
                            {
                                A = 254,
                                B = 255,
                                C = 255,

                                HasLinkedInstruction = true,
                                Untouched = true
                            };
                            break;
                        }
                    case Opcode.SetTable:
                        {
                            trapInstruction = new Instruction(prototype, Opcode.SetTable)
                            {
                                A = 255,
                                B = 255,
                                C = 255,

                                HasLinkedInstruction = true,
                                Untouched = true
                            };
                            break;
                        }
                    default:
                        {
                            throw new Exception("Unsupported instruction in anti tamper");
                        }
                }

                prototype.Instructions.Insert(prototype.Instructions.IndexOf(instruction), trapInstruction);
            }

            foreach (var instruction in obfuscatedGlobalInstructions)
            {
                instruction.ObfuscatedBy = instruction; 
                instruction.ObfuscationType = ObfuscationType.ObfuscatedGlobal;

                var constant = prototype.Constants[instruction.B];

                if (prototype.ObfuscatedEnvironmentNames.TryGetValue((string)constant.Data!, out var obfuscatedGlobalName))
                {
                    constant.Data = obfuscatedGlobalName;
                }
            }

            foreach (var instruction in obfuscatedInstructions)
            {
                switch (RandomNumberGenerator.GetInt32(0, 5))
                {
                    case 1:
                        {
                            var usedRegisters = new List<int>();
                            var RedirectInsAKey = GetRegister(false, usedRegisters);
                            var getEnumAKey = GetRegister(false, usedRegisters);

                            var redirectedInstruction = new Instruction(prototype, Opcode.GetInstruction)
                            {
                                A = RedirectInsAKey,
                                B = 0,
                                HasObfuscation = true,
                                ObfuscationType = ObfuscationType.Redirect
                            };

                            instruction.ObfuscatedBy = redirectedInstruction;

                            var getEnumKey = new Instruction(prototype, Opcode.PushEnumKey)
                            {
                                A = getEnumAKey,
                                Untouched = true
                            };

                            var setTable = new Instruction(prototype, Opcode.SetTableNC)
                            {
                                A = RedirectInsAKey,
                                B = getEnumAKey,
                                C = 0,
                                Untouched = true
                            };

                            var stackClear = new Instruction(prototype, Opcode.LoadNil)
                            {
                                A = 190,
                                B = RedirectInsAKey > getEnumAKey ? RedirectInsAKey : getEnumAKey,
                                Untouched = true
                            };

                            var redirectionPattern = new List<Instruction>
                    {
                        redirectedInstruction,
                        getEnumKey,
                        setTable,
                        stackClear
                    };

                            prototype.Instructions.InsertRange(prototype.Instructions.IndexOf(instruction), redirectionPattern);
                            break;
                        }
                    case 2:
                        {
                            var usedRegisters = new List<int>();
                            var RedirectInsAKey = GetRegister(false, usedRegisters);
                            var getAKey_ = GetRegister(false, usedRegisters);
                            var getBKey_ = GetRegister(false, usedRegisters);

                            var GetBiggest_1 = RedirectInsAKey > getAKey_ ? RedirectInsAKey : getAKey_;
                            var GetBiggest_2 = GetBiggest_1 > getBKey_ ? GetBiggest_1 : getBKey_;

                            var redirectedInstruction = new Instruction(prototype, Opcode.GetInstruction)
                            {
                                A = RedirectInsAKey,
                                B = 0,
                                HasObfuscation = true,
                                ObfuscationType = ObfuscationType.RegisterReload
                            };

                            instruction.ObfuscatedBy = redirectedInstruction;

                            var getAKey = new Instruction(prototype, Opcode.PushAKey)
                            {
                                A = getAKey_,
                                Untouched = true
                            };

                            var getBKey = new Instruction(prototype, Opcode.PushBKey)
                            {
                                A = getBKey_,
                                Untouched = true
                            };

                            var setTableA = new Instruction(prototype, Opcode.SetTableNC)
                            {
                                A = RedirectInsAKey,
                                B = getAKey_,
                                C = 0,
                                Untouched = true
                            };

                            var setTableB = new Instruction(prototype, Opcode.SetTableNC)
                            {
                                A = RedirectInsAKey,
                                B = getBKey_,
                                C = 0,
                                Untouched = true
                            };

                            var stackClear = new Instruction(prototype, Opcode.LoadNil)
                            {
                                A = 190,
                                B = GetBiggest_2,
                                Untouched = true
                            };

                            var redirectionPattern = new List<Instruction>
                    {
                        redirectedInstruction,
                        getAKey,
                        getBKey,
                        setTableA,
                        setTableB,
                        stackClear
                    };

                            prototype.Instructions.InsertRange(prototype.Instructions.IndexOf(instruction), redirectionPattern);
                            break;
                        }
                    case 3:
                        {
                            if (RandomNumberGenerator.GetInt32(1, 6) == RandomNumberGenerator.GetInt32(1, 6))
                            {
                                instruction.HasObfuscation = true;
                                instruction.ObfuscationType = ObfuscationType.Polymorphic;
                            }
                            break;
                        }
                    case 4:
                        {
                            switch (RandomNumberGenerator.GetInt32(0, 4))
                            {
                                case 1:
                                    {
                                        var usedRegisters = new List<int>();
                                        var RedirectInsAKey = GetRegister(false, usedRegisters);
                                        var getAKey_ = GetRegister(false, usedRegisters);
                                        var GetBiggest_1 = RedirectInsAKey > getAKey_ ? RedirectInsAKey : getAKey_;
                                        var GetSmallest_1 = RedirectInsAKey < getAKey_ ? RedirectInsAKey : getAKey_;

                                        var redirectedInstruction = new Instruction(prototype, Opcode.GetInstruction)
                                        {
                                            A = RedirectInsAKey,
                                            B = 0,
                                            HasObfuscation = true,
                                            ObfuscationType = ObfuscationType.ResetOpcodeData
                                        };

                                        instruction.ObfuscatedBy = redirectedInstruction;

                                        var getAKey = new Instruction(prototype, Opcode.PushAKey)
                                        {
                                            A = getAKey_,
                                            Untouched = true
                                        };
                                        var setTableA = new Instruction(prototype, Opcode.SetTableNC)
                                        {
                                            A = RedirectInsAKey,
                                            B = getAKey_,
                                            C = 0,
                                            Untouched = true
                                        };

                                        var stackClear = new Instruction(prototype, Opcode.LoadNil)
                                        {
                                            A = GetSmallest_1,
                                            B = GetBiggest_1,
                                            Untouched = true
                                        };

                                        var redirectionPattern = new List<Instruction>
                                        {
                                            redirectedInstruction,
                                            getAKey,
                                            setTableA,
                                            stackClear
                                        };

                                        prototype.Instructions.InsertRange(prototype.Instructions.IndexOf(instruction), redirectionPattern);

                                        break;
                                    }
                                case 2:
                                    {
                                        var usedRegisters = new List<int>();
                                        var RedirectInsAKey = GetRegister(false, usedRegisters);
                                        var getBKey_ = GetRegister(false, usedRegisters);
                                        var GetBiggest_1 = RedirectInsAKey > getBKey_ ? RedirectInsAKey : getBKey_;
                                        var GetSmallest_1 = RedirectInsAKey < getBKey_ ? RedirectInsAKey : getBKey_;

                                        var redirectedInstruction = new Instruction(prototype, Opcode.GetInstruction)
                                        {
                                            A = RedirectInsAKey,
                                            B = 0,
                                            HasObfuscation = true,
                                            ObfuscationType = ObfuscationType.ResetOpcodeData
                                        };

                                        instruction.ObfuscatedBy = redirectedInstruction;

                                        var getBKey = new Instruction(prototype, Opcode.PushBKey)
                                        {
                                            A = getBKey_,
                                            Untouched = true
                                        };
                                        var setTableB = new Instruction(prototype, Opcode.SetTableNC)
                                        {
                                            A = RedirectInsAKey,
                                            B = getBKey_,
                                            C = 0,
                                            Untouched = true
                                        };

                                        var stackClear = new Instruction(prototype, Opcode.LoadNil)
                                        {
                                            A = GetSmallest_1,
                                            B = GetBiggest_1,
                                            Untouched = true
                                        };

                                        var redirectionPattern = new List<Instruction>
                                        {
                                            redirectedInstruction,
                                            getBKey,
                                            setTableB,
                                            stackClear
                                        };

                                        prototype.Instructions.InsertRange(prototype.Instructions.IndexOf(instruction), redirectionPattern);

                                        break;
                                    }
                                case 3:
                                    {
                                        var usedRegisters = new List<int>();
                                        var RedirectInsAKey = GetRegister(false, usedRegisters);
                                        var getCKey_ = GetRegister(false, usedRegisters);
                                        var getEnumKey_ = GetRegister(false, usedRegisters);
                                        var GetBiggest_1 = RedirectInsAKey > getCKey_ ? RedirectInsAKey : getCKey_;
                                        var GetBiggest_2 = GetBiggest_1 > getEnumKey_ ? GetBiggest_1 : getEnumKey_;

                                        var GetSmallest_1 = RedirectInsAKey < getCKey_ ? RedirectInsAKey : getCKey_;
                                        var GetSmallest_2 = GetSmallest_1 < getEnumKey_ ? GetSmallest_1 : getEnumKey_;

                                        var redirectedInstruction = new Instruction(prototype, Opcode.GetInstruction)
                                        {
                                            A = RedirectInsAKey,
                                            B = 0,
                                            HasObfuscation = true,
                                            ObfuscationType = ObfuscationType.ResetOpcodeData
                                        };

                                        instruction.ObfuscatedBy = redirectedInstruction;

                                        var getCKey = new Instruction(prototype, Opcode.PushCKey)
                                        {
                                            A = getCKey_,
                                            Untouched = true
                                        };
                                        var setTableC = new Instruction(prototype, Opcode.SetTableNC)
                                        {
                                            A = RedirectInsAKey,
                                            B = getCKey_,
                                            C = 0,
                                            Untouched = true
                                        };

                                        var getEnumKey = new Instruction(prototype, Opcode.PushEnumKey)
                                        {
                                            A = getEnumKey_,
                                            Untouched = true
                                        };
                                        var setTableEnum = new Instruction(prototype, Opcode.SetTableNC)
                                        {
                                            A = RedirectInsAKey,
                                            B = getEnumKey_,
                                            C = 0,
                                            Untouched = true
                                        };

                                        var stackClear = new Instruction(prototype, Opcode.LoadNil)
                                        {
                                            A = GetSmallest_2,
                                            B = GetBiggest_2,
                                            Untouched = true
                                        };

                                        var redirectionPattern = new List<Instruction>
                                        {
                                            redirectedInstruction,
                                            getCKey,
                                            setTableC,
                                            getEnumKey,
                                            setTableEnum,
                                            stackClear
                                        };

                                        prototype.Instructions.InsertRange(prototype.Instructions.IndexOf(instruction), redirectionPattern);

                                        break;
                                    }
                            }
                            break;
                        }
                    case 5:
                        {
                            var usedRegisters = new List<int>();
                            var RedirectInsAKey = GetRegister(false, usedRegisters);
                            var getEnumAKey = GetRegister(false, usedRegisters);

                            var redirectedInstruction = new Instruction(prototype, Opcode.GetInstruction)
                            {
                                A = RedirectInsAKey,
                                B = 0,
                                HasObfuscation = true,
                                ObfuscationType = ObfuscationType.DynamicHandler
                            };

                            instruction.ObfuscatedBy = redirectedInstruction;

                            var getEnumKey = new Instruction(prototype, Opcode.PushEnumKey)
                            {
                                A = getEnumAKey,
                                Untouched = true
                            };

                            var setTable = new Instruction(prototype, Opcode.SetTableNC)
                            {
                                A = RedirectInsAKey,
                                B = getEnumAKey,
                                C = 0,
                                Untouched = true
                            };

                            var jumpBack = new Instruction(prototype, Opcode.Jmp)
                            {
                                B = 0,
                                Untouched = true
                            };

                            var stackClear = new Instruction(prototype, Opcode.LoadNil)
                            {
                                A = 190,
                                B = RedirectInsAKey > getEnumAKey ? RedirectInsAKey : getEnumAKey,
                                Untouched = true
                            };

                            var redirectionPattern = new List<Instruction>
                    {
                        redirectedInstruction,
                        getEnumKey,
                        setTable,
                        jumpBack,
                        stackClear
                    };

                            prototype.Instructions.InsertRange(prototype.Instructions.IndexOf(instruction), redirectionPattern);
                            break;
                        }
                }
            }
        }

        public static void ObfuscateControlFlow(HashSet<Chunk> allPrototypes)
        {
            foreach (var prototype in allPrototypes)
            {
                if (prototype.Instructions.Any(instruction => instruction.OpCode is Opcode.PushXor))
                    continue;

                var controlFlow = BlockGenerator.Generate(prototype);
                EdgeGenerator.Generate(controlFlow);

                controlFlow.UpdateMappings();

                controlFlow.Blocks.Remove(controlFlow.RootBlock);
                controlFlow.Blocks.Shuffle();
                controlFlow.Blocks.Insert(0, controlFlow.RootBlock);

                for (var i = 0; i < controlFlow.Blocks.Count; i += 2)
                {
                    var block = controlFlow.Blocks[i];

                    controlFlow.Blocks.Insert(i + 1, new Block
                    {
                        BlockType = BlockType.Jump,
                        NextBlock = block.NextBlock
                    });
                }

                foreach (var block in controlFlow.Blocks)
                {
                    if (block.BlockType is BlockType.Jump && block.Instructions.Count == 0)
                    {
                        var jumpInstruction = new Instruction(prototype, Opcode.Jmp)
                        {
                            EncompassingBlock = block,
                            JumpBlock = block.NextBlock
                        };

                        block.Instructions.Add(jumpInstruction);
                    }
                }

                controlFlow.UpdateMappings();

                foreach (var block in controlFlow.Blocks)
                {
                    if (block.BlockType is not BlockType.Straight || block.Edges.Count != 0)
                        continue;

                    var firstInstruction = block.Instructions[0];

                    block.Instructions.Shuffle();

                    for (var i = 0; i < block.Instructions.Count; i += 2)
                    {
                        var instruction = block.Instructions[i];

                        block.Instructions.Insert(i + 1, new Instruction(prototype, Opcode.Jmp)
                        {
                            InstructionReference = instruction.NextInstruction
                        });
                    }

                    block.Instructions.Insert(0, new Instruction(prototype, Opcode.Jmp)
                    {
                        InstructionReference = firstInstruction
                    });
                }

                controlFlow.UpdateMappings();

                prototype.Instructions = controlFlow.ReconstructInstructions();

                prototype.UpdateMappings();

                foreach (var instruction in prototype.Instructions)
                {
                    instruction.UpdateReferences();
                }
            }
        }

        public void EnableSecurity(Chunk lPrototype, ObfuscationSettings settings, bool IsMain = true)
            => EnableSecurity(lPrototype, settings, null, IsMain);

        public void EnableSecurity(Chunk lPrototype, ObfuscationSettings settings, ObfuscationContext? context, bool IsMain = true)
        {
            if (!EmbeddedChunks.Add(lPrototype))
                return;

            var stringEncryptionKeys = new List<int>
            {
                RandomNumberGenerator.GetInt32(8, 128),
                RandomNumberGenerator.GetInt32(8, 128),
                RandomNumberGenerator.GetInt32(8, 128)
            };

            int protectStart = 0;

            if (IsMain)
            {
                context ??= new ObfuscationContext(lPrototype);
                lPrototype.HasAntiTamper = true;
                lPrototype.UpdateMappings();

                var cfg = context.GateConfig;


                string BuildFoldRound(int round)
                {
                    var sb = new StringBuilder();
                    for (int j = 0; j < 5; j++)
                    {
                        var k = cfg.Coeffs[round][j];
                        sb.Append($"w{j + 1} = (w{j + 1} * {k[0]} + r{round} * {k[1]} + {k[2]}) % M; ");
                    }
                    return sb.ToString();
                }

                var Str = (@"
local Env = __WB_GLOBAL_FOR_ENVIRONMENT__

local PersistentStacks = __WB_GLOBAL_FOR_PERSISTENT_STACKS__
local PROTOTYPE_ID = __WB_GLOBAL_FOR_PROTOTYPE_ID__

local PersistentStack = PersistentStacks[PROTOTYPE_ID]
local stack = __WB_GLOBAL_FOR_THE_STACK__
local burner_move = stack

ENV_REPLACE

local NewEnv = Env;
if PersistentStack then
    stack = PersistentStack;
    while true do end
else
    PersistentStack = { [252] = Env, [249] = ObfuscatedNames }
    PersistentStacks[PROTOTYPE_ID] = PersistentStack
end

local SharedCache = __WB_GLOBAL_FOR_THE_CACHE__;
setmetatable(SharedCache, {
    __tostring = function()
        return '';
    end
});

setmetatable(
    stack,
    {
        __tostring = function()
            return '';
        end
    }
)

local trap =
    setmetatable(
    {},
    {
        __tostring = function()
            return '';
        end,
        __call = function()
        end,
        __index = function(t)
            return t
        end,
        __newindex = function()
        end
    }
)

local instructions = __WB_GLOBAL_FOR_INSTRUCTIONS__
local burner_move = instructions

for i, v in pairs(instructions) do
    if type(v) == ""table"" then
        setmetatable(
            v,
            {
                __tostring = function()
                    return '';
                end,
            }
        )
    end
end

local constants_table = __WB_GLOBAL_FOR_CONSTANTS__

PersistentStack[253] = SharedCache
PersistentStack[255] = trap
PersistentStack[250] = constants_table

do
    local codeAndPerm = __WB_GLOBAL_FOR_CODE_AND_PERM__
    local vmInternal = __WB_GLOBAL_FOR_VM_INTERNAL__
    local vmDecryptor = __WB_GLOBAL_FOR_VM_DECRYPTOR__

    local M = 2092620667
    local c1, c2, c3 = __WB_GATE_C1__, __WB_GATE_C2__, __WB_GATE_C3__
    local tag = ""__WB_GATE_TAG__""
    do
        local __s = true
        local __di = debug and debug.info
        local __dgi = debug and debug.getinfo
        local __dgu = debug and debug.getupvalue

        pcall(function()
            if typeof then
                if typeof(game.DescendantAdded) ~= ""RBXScriptSignal"" then __s = false end
            end
        end)
        pcall(function()
            if typeof then
                local conn = game.DescendantAdded:Connect(function() end)
                if typeof(conn) ~= ""RBXScriptConnection"" then __s = false end
                conn:Disconnect()
            end
        end)
        pcall(function()
            if typeof then
                local ei = Enum.Material.SmoothPlastic
                if typeof(ei) ~= ""EnumItem"" then __s = false end
                if ei.Value ~= 272 then __s = false end
                if ei.Name ~= ""SmoothPlastic"" then __s = false end
                if typeof(Enum.Material) ~= ""Enum"" then __s = false end
            end
        end)
        pcall(function()
            if Enum.Material.Plastic.Value ~= 256 then __s = false end
            if Enum.NormalId.Top.Value ~= 1 then __s = false end
            if Enum.NormalId.Front.Value ~= 5 then __s = false end
            if Enum.EasingStyle.Bounce.Value ~= 6 then __s = false end
            if Enum.PartType.Ball.Value ~= 0 then __s = false end
            if Enum.PartType.Block.Value ~= 1 then __s = false end
        end)
        pcall(function()
            if not workspace:IsA(""WorldRoot"") then __s = false end
            if workspace:IsA(""BasePart"") then __s = false end
            if not workspace:IsA(""Model"") then __s = false end
            if not workspace:IsA(""PVInstance"") then __s = false end
            if not game:IsA(""DataModel"") then __s = false end
            if not game:IsA(""ServiceProvider"") then __s = false end
            if game:IsA(""WorldRoot"") then __s = false end
        end)
        pcall(function()
            local ok1, s1 = pcall(function() return game:GetService(""RunService"") end)
            local ok2, s2 = pcall(function() return game:GetService(""RunService"") end)
            if ok1 and ok2 then
                if not rawequal(s1, s2) then __s = false end
                if s1.ClassName ~= ""RunService"" then __s = false end
            end
        end)
        pcall(function()
            local ok1, ws = pcall(function() return game:FindFirstChildOfClass(""Workspace"") end)
            if ok1 then
                if not rawequal(ws, workspace) then __s = false end
            end
        end)
        pcall(function()
            local ok1, folder = pcall(Instance.new, ""Folder"")
            if ok1 then
                folder.Parent = workspace
                local ok2, r1 = pcall(function() return folder:IsDescendantOf(workspace) end)
                local ok3, r2 = pcall(function() return folder:IsDescendantOf(game) end)
                if ok2 and ok3 then
                    if not (r1 and r2) then __s = false end
                end
                local ok4, anc = pcall(function() return folder:FindFirstAncestorWhichIsA(""DataModel"") end)
                if ok4 and anc ~= game then __s = false end
                pcall(function() folder:Destroy() end)
            end
        end)
        pcall(function()
            local ok1, be = pcall(Instance.new, ""BindableEvent"")
            if ok1 then
                local conn = be.Event:Connect(function() end)
                if typeof then
                    if typeof(conn) ~= ""RBXScriptConnection"" then __s = false end
                end
                conn:Disconnect()
                be:Destroy()
            end
        end)
        pcall(function()
            local ok1, part = pcall(Instance.new, ""Part"")
            if ok1 then
                local m = part.Material
                if typeof then
                    if typeof(m) ~= ""EnumItem"" then __s = false end
                end
                if not rawequal(m, Enum.Material.SmoothPlastic) then __s = false end
                local sz = part.Size
                if sz.X ~= 4 or sz.Y ~= 1 or sz.Z ~= 2 then __s = false end
                pcall(function() part:Destroy() end)
            end
        end)

        pcall(function()
            if type(game) ~= ""userdata"" then __s = false end
            if typeof and typeof(game) ~= ""Instance"" then __s = false end
            if game.ClassName ~= ""DataModel"" then __s = false end
        end)
        pcall(function()
            if type(workspace) ~= ""userdata"" then __s = false end
            if typeof and typeof(workspace) ~= ""Instance"" then __s = false end
        end)
        pcall(function()
            if type(Enum) ~= ""userdata"" then __s = false end
            if typeof and typeof(Enum) ~= ""Enums"" then __s = false end
        end)
        pcall(function()
            local mt1 = getmetatable(game)
            if mt1 ~= ""The metatable is locked"" then __s = false end
            local mt2 = getmetatable(workspace)
            if mt2 ~= ""The metatable is locked"" then __s = false end
        end)
        pcall(function()
            if not workspace:IsDescendantOf(game) then __s = false end
            if not game:IsAncestorOf(workspace) then __s = false end
        end)
        pcall(function()
            if type(script) ~= ""userdata"" then __s = false end
            local sc = script.ClassName
            if sc ~= ""LocalScript"" and sc ~= ""Script"" and sc ~= ""ModuleScript"" then __s = false end
        end)
        pcall(function()
            if Vector3 ~= nil then
                local ok, v = pcall(Vector3.new, 1, 2, 3)
                if ok then
                    if type(v) ~= ""userdata"" then __s = false end
                    if typeof and typeof(v) ~= ""Vector3"" then __s = false end
                end
            end
        end)
        pcall(function()
            if CFrame ~= nil then
                local ok, cf = pcall(CFrame.new, 0, 0, 0)
                if ok then
                    if type(cf) ~= ""userdata"" then __s = false end
                    if typeof and typeof(cf) ~= ""CFrame"" then __s = false end
                end
            end
        end)
        pcall(function()
            if newproxy ~= nil then
                local p = newproxy(true)
                if type(p) ~= ""userdata"" then __s = false end
            end
        end)
        pcall(function()
            if getfenv ~= nil then
                local e0 = getfenv(0)
                if type(e0) == ""table"" then
                    local gm = rawget(e0, ""game"")
                    if gm ~= nil and type(gm) ~= ""userdata"" then __s = false end
                end
            end
        end)
        pcall(function()
            local ok1, svc = pcall(function() return game:GetService(""RunService"") end)
            if ok1 and type(svc) ~= ""userdata"" then __s = false end
        end)

        pcall(function()
            if debug and type(debug.gethook) == ""function"" then
                if debug.gethook() ~= nil then __s = false end
            end
        end)

        if __di ~= nil then
            local function __chkC(fn)
                if fn ~= nil then
                    local ok, src = pcall(__di, fn, ""s"")
                    if ok and src ~= ""[C]"" then __s = false end
                end
            end
            __chkC(math.floor); __chkC(math.abs); __chkC(math.ceil)
            __chkC(math.sqrt); __chkC(math.max); __chkC(math.min)
            __chkC(rawequal); __chkC(rawget); __chkC(rawset)
            __chkC(setmetatable); __chkC(getmetatable)
            __chkC(type); __chkC(pairs); __chkC(next)
            __chkC(pcall); __chkC(xpcall); __chkC(select)
            __chkC(tostring); __chkC(tonumber)
            __chkC(error); __chkC(assert)
            __chkC(string.byte); __chkC(string.char)
            __chkC(string.format); __chkC(string.sub)
            __chkC(string.rep); __chkC(string.find)
            __chkC(table.insert); __chkC(table.remove); __chkC(table.concat)
            __chkC(table.unpack or unpack)
            if task then __chkC(task.spawn); __chkC(task.defer); __chkC(task.wait) end
            if bit32 then __chkC(bit32.bxor); __chkC(bit32.band); __chkC(bit32.bor) end
            if coroutine then __chkC(coroutine.create); __chkC(coroutine.resume); __chkC(coroutine.yield) end
        end

        if __dgi ~= nil then
            local function __chkCold(fn)
                if fn ~= nil then
                    local ok, info = pcall(__dgi, fn, ""S"")
                    if ok and info and info.what == ""Lua"" then __s = false end
                end
            end
            __chkCold(math.floor); __chkCold(rawequal)
            __chkCold(setmetatable); __chkCold(type)
            __chkCold(pairs); __chkCold(pcall)
            __chkCold(select); __chkCold(tostring)
            __chkCold(string.byte); __chkCold(string.format)
        end

        if __dgu ~= nil then
            local function __chkUpv(fn)
                if fn ~= nil then
                    local ok, n = pcall(__dgu, fn, 1)
                    if ok and n ~= nil then __s = false end
                end
            end
            __chkUpv(math.floor); __chkUpv(rawget)
            __chkUpv(pairs); __chkUpv(type)
            __chkUpv(pcall); __chkUpv(select)
            __chkUpv(tostring); __chkUpv(setmetatable)
        end

        pcall(function()
            local __t = {}
            local __mt = { __index = function(_, k) return ""X""..k end, __newindex = function() end }
            setmetatable(__t, __mt)
            if rawget(__t, ""k"") ~= nil then __s = false end
            if rawequal(__t, __t) ~= true then __s = false end
            local ok, v = pcall(function() return __t.test end)
            if not ok or v ~= ""Xtest"" then __s = false end
            rawset(__t, ""raw"", 99)
            if rawget(__t, ""raw"") ~= 99 then __s = false end
        end)

        pcall(function()
            local ok, folder = pcall(Instance.new, ""Folder"")
            if ok then
                if type(folder) ~= ""userdata"" then __s = false end
                if typeof and typeof(folder) ~= ""Instance"" then __s = false end
                if folder.ClassName ~= ""Folder"" then __s = false end
                pcall(function() folder:Destroy() end)
            end
        end)

        if not __s then
            (function() while true do end end)()
        end
    end

    local decryptFn = vmDecryptor(bit32 or bit or false, ipairs, math, rawget, setmetatable, string, table, type)
    vmInternal[28323167] = decryptFn

    do
        local blob = constants_table[27]
        if type(blob) ~= ""string"" or #blob < 12 then
            (function() while true do end end)();
        else
            local n = #blob
            local dec = {}
            for idx = 1, n do dec[idx] = string.byte(blob, idx) end

            local patchCount = dec[1] + dec[2] * 256 + dec[3] * 65536 + dec[4] * 16777216
            local magic = dec[5] + dec[6] * 256 + dec[7] * 65536 + dec[8] * 16777216
            local expectedLen = 12 + patchCount * 16
            local fail = magic ~= 1327480858 or n ~= expectedLen

            if not fail then
                local weight, h = 1, 1
                local hashEnd = 8 + patchCount * 16
                for idx = 1, hashEnd do
                    h = (h + dec[idx] * weight) % 2147483647
                    weight = weight + 1
                    if weight > 251 then weight = 1 end
                end
                local storedH = dec[hashEnd + 1] + dec[hashEnd + 2] * 256 + dec[hashEnd + 3] * 65536 + dec[hashEnd + 4] * 16777216
                if h ~= storedH then
                    fail = true
                end
            end

            if fail then
                (function() while true do end end)();
            else
                local codeCols = codeAndPerm[1]
                local perm = codeAndPerm[2]
                local off = 9
                for _ = 1, patchCount do
                    local pc = dec[off] + dec[off + 1] * 256 + dec[off + 2] * 65536 + dec[off + 3] * 16777216
                    local slot = dec[off + 4] + dec[off + 5] * 256 + dec[off + 6] * 65536 + dec[off + 7] * 16777216
                    local tagFlag = dec[off + 8] + dec[off + 9] * 256 + dec[off + 10] * 65536 + dec[off + 11] * 16777216
                    local val = dec[off + 12] + dec[off + 13] * 256 + dec[off + 14] * 65536 + dec[off + 15] * 16777216
                    if tagFlag == 1 and val >= 2147483648 then
                        val = val - 4294967296
                    end
                    local col = codeCols[perm[slot]]
                    if col then
                        col[pc] = val
                    end
                    off = off + 16
                end
            end
        end
    end

    if type(decryptFn) == ""function"" then
        -- Constants authenticate and decode lazily through the pool metatable.
    end
end

local _gateSentinel = __WB_GLOBAL_FOR_GATE_SWITCH__
if _gateSentinel then
    (function() while true do end end)();
end

local constants_table_move = constants_table;
local trap_move = trap;
local string_cache_move = SharedCache;
 "
                .Replace("__WB_GATE_C1__", cfg.CheckConst1.ToString())
                .Replace("__WB_GATE_C2__", cfg.CheckConst2.ToString())
                .Replace("__WB_GATE_C3__", cfg.CheckConst3.ToString())
                .Replace("__WB_GATE_TAG__", cfg.CheckTag)
                .Replace("__WB_GATE_W1__", cfg.InitW1.ToString())
                .Replace("__WB_GATE_W2__", cfg.InitW2.ToString())
                .Replace("__WB_GATE_W3__", cfg.InitW3.ToString())
                .Replace("__WB_GATE_W4__", cfg.InitW4.ToString())
                .Replace("__WB_GATE_W5__", cfg.InitW5.ToString())
                .Replace("__WB_EXP_W1__", cfg.ExpectedW1.ToString())
                .Replace("__WB_EXP_W2__", cfg.ExpectedW2.ToString())
                .Replace("__WB_EXP_W4__", cfg.ExpectedW4.ToString())
                .Replace("__WB_EXP_W5__", cfg.ExpectedW5.ToString())
                .Replace("__FOLD_ROUND_0__", BuildFoldRound(0))
                .Replace("__FOLD_ROUND_1__", BuildFoldRound(1))
                .Replace("__FOLD_ROUND_2__", BuildFoldRound(2))
                .Replace("__FOLD_ROUND_3__", BuildFoldRound(3))
                .Replace("__FOLD_ROUND_4__", BuildFoldRound(4))

                .Replace("ENV_REPLACE",
            settings.EnhancedSecurity
                ? @"local ObfuscatedNames = {
    [__WB_GLOBAL_FIELD_1] = __WB_UNKNOWN_GLOBAL_1,
    [__WB_GLOBAL_FIELD_2] = __WB_UNKNOWN_GLOBAL_2,
    [__WB_GLOBAL_FIELD_3] = __WB_UNKNOWN_GLOBAL_3,
    [__WB_GLOBAL_FIELD_4] = __WB_UNKNOWN_GLOBAL_4,
    [__WB_GLOBAL_FIELD_5] = __WB_UNKNOWN_GLOBAL_5,
    [__WB_GLOBAL_FIELD_6] = __WB_UNKNOWN_GLOBAL_6,
    [__WB_GLOBAL_FIELD_7] = __WB_UNKNOWN_GLOBAL_7,
    [__WB_GLOBAL_FIELD_8] = __WB_UNKNOWN_GLOBAL_8,
    [__WB_GLOBAL_FIELD_9] = __WB_UNKNOWN_GLOBAL_9,
    [__WB_GLOBAL_FIELD_10] = __WB_UNKNOWN_GLOBAL_10
}
local ObfuscatedEnv = setmetatable({}, {
   __index = function(t,k,v)
       local MarkerConstant = ""__WB_CONSTANT_INDEX__""
       local PersistentStacks = __WB_GLOBAL_FOR_PERSISTENT_STACKS__
       local PROTOTYPE_ID = __WB_GLOBAL_FOR_PROTOTYPE_ID__
       local PersistentStack = PersistentStacks[PROTOTYPE_ID]
       local Env = PersistentStack[252]

       return Env[PersistentStack[249][k] or k]
   end,
   __newindex = function(t,k,v)
       local MarkerConstant = ""__WB_CONSTANT_NEWINDEX__""
       local PersistentStacks = __WB_GLOBAL_FOR_PERSISTENT_STACKS__
       local PROTOTYPE_ID = __WB_GLOBAL_FOR_PROTOTYPE_ID__
       local PersistentStack = PersistentStacks[PROTOTYPE_ID]
       local Env = PersistentStack[252]
       Env[PersistentStack[249][k] or k] = v
   end
})

__WB_GLOBAL_FOR_ENVIRONMENT__ = ObfuscatedEnv"
                : "local ObfuscatedNames = {}; __WB_GLOBAL_FOR_ENVIRONMENT__ = Env"));

            var ATList = GetChunkRepresentation(Str);

            void MarkAllConstantsTamper(Chunk c)
            {
                foreach (var k in c.Constants)
                    k.TamperConstant = true;
                foreach (var sub in c.Functions)
                    MarkAllConstantsTamper(sub);
            }
            MarkAllConstantsTamper(ATList);

            var getEnvironment = ATList.Instructions.First(x =>
            x.OpCode is Opcode.GetGlobal &&
            ATList.Constants[x.B].Data is "__WB_GLOBAL_FOR_ENVIRONMENT__");
            getEnvironment.OpCode = Opcode.GetFEnv;

            var getCache = ATList.Instructions.First(x =>
           x.OpCode is Opcode.GetGlobal &&
           ATList.Constants[x.B].Data is "__WB_GLOBAL_FOR_THE_CACHE__");
            getCache.OpCode = Opcode.PushCache;

            var setEnvironment = ATList.Instructions.First(x =>
                x.OpCode is Opcode.SetGlobal &&
                ATList.Constants[x.B].Data is "__WB_GLOBAL_FOR_ENVIRONMENT__");
            setEnvironment.OpCode = Opcode.SetFenv;

            ATList.Constants[getEnvironment.B].TamperConstant = true;
            ATList.Constants[getEnvironment.B].Data = "sys_env";
            ATList.Constants[setEnvironment.B].TamperConstant = true;
            ATList.Constants[setEnvironment.B].Data = "sys_env_set";
            ATList.Constants[getCache.B].TamperConstant = true;
            ATList.Constants[getCache.B].Data = "sys_cache";

            var getPersistentStacks = ATList.Instructions.First(x =>
               x.OpCode is Opcode.GetGlobal &&
               ATList.Constants[x.B].Data is "__WB_GLOBAL_FOR_PERSISTENT_STACKS__");
            getPersistentStacks.OpCode = Opcode.PushStackPersistent;

            ATList.Constants[getPersistentStacks.B].TamperConstant = true;
            ATList.Constants[getPersistentStacks.B].Data = "sys_pstk";

            var loadPrototypeId = ATList.Instructions.First(x =>
                x.OpCode is Opcode.GetGlobal &&
                ATList.Constants[x.B].Data is "__WB_GLOBAL_FOR_PROTOTYPE_ID__");
            loadPrototypeId.OpCode = Opcode.LoadN;
            loadPrototypeId.InstructionType = InstructionType.ABx;

            ATList.Constants[loadPrototypeId.B].TamperConstant = true;
            ATList.Constants[loadPrototypeId.B].Data = "sys_proto";

            var getStack = ATList.Instructions.First(x =>
                x.OpCode is Opcode.GetGlobal &&
                ATList.Constants[x.B].Data is "__WB_GLOBAL_FOR_THE_STACK__");
            getStack.OpCode = Opcode.PushStack;

            ATList.Constants[getStack.B].TamperConstant = true;
            ATList.Constants[getStack.B].Data = "sys_stk";

            var getInstructions = ATList.Instructions.First(x =>
                x.OpCode is Opcode.GetGlobal &&
                ATList.Constants[x.B].Data is "__WB_GLOBAL_FOR_INSTRUCTIONS__");
            getInstructions.OpCode = Opcode.PushInsts;

            ATList.Constants[getInstructions.B].TamperConstant = true;
            ATList.Constants[getInstructions.B].Data = "sys_inst";

            var getConstants = ATList.Instructions.First(x =>
                x.OpCode is Opcode.GetGlobal &&
                ATList.Constants[x.B].Data is "__WB_GLOBAL_FOR_CONSTANTS__");
            getConstants.OpCode = Opcode.PushConsts;

            ATList.Constants[getConstants.B].TamperConstant = true;
            ATList.Constants[getConstants.B].Data = "sys_const";

            var getCodeAndPerm = ATList.Instructions.First(x =>
                x.OpCode is Opcode.GetGlobal &&
                ATList.Constants[x.B].Data is "__WB_GLOBAL_FOR_CODE_AND_PERM__");
            getCodeAndPerm.OpCode = Opcode.PushCodeAndPerm;
            ATList.Constants[getCodeAndPerm.B].TamperConstant = true;
            ATList.Constants[getCodeAndPerm.B].Data = "sys_cap";

            var getVMInternal = ATList.Instructions.First(x =>
                x.OpCode is Opcode.GetGlobal &&
                ATList.Constants[x.B].Data is "__WB_GLOBAL_FOR_VM_INTERNAL__");
            getVMInternal.OpCode = Opcode.PushVMInternal;
            ATList.Constants[getVMInternal.B].TamperConstant = true;
            ATList.Constants[getVMInternal.B].Data = "sys_vmi";

            var getVMDecryptor = ATList.Instructions.First(x =>
                x.OpCode is Opcode.GetGlobal &&
                ATList.Constants[x.B].Data is "__WB_GLOBAL_FOR_VM_DECRYPTOR__");
            getVMDecryptor.OpCode = Opcode.PushDecryptor;
            ATList.Constants[getVMDecryptor.B].TamperConstant = true;
            ATList.Constants[getVMDecryptor.B].Data = "sys_dec";

            int gateIdx = ATList.Instructions.FindIndex(x =>
                x.OpCode is Opcode.GetGlobal &&
                ATList.Constants[x.B].Data is "__WB_GLOBAL_FOR_GATE_SWITCH__");
            var getGateInst = ATList.Instructions[gateIdx];
            ATList.Constants[getGateInst.B].TamperConstant = true;
            ATList.Constants[getGateInst.B].Data = "sys_gate";
            getGateInst.OpCode = Opcode.LoadBool;
            getGateInst.InstructionType = InstructionType.ABC;
            getGateInst.B = 0;
            getGateInst.C = 0;

            if (gateIdx + 2 < ATList.Instructions.Count &&
                ATList.Instructions[gateIdx + 1].OpCode is Opcode.Test &&
                ATList.Instructions[gateIdx + 2].OpCode is Opcode.Jmp)
            {
                var testInst = ATList.Instructions[gateIdx + 1];
                testInst.OpCode = Opcode.Move;
                testInst.InstructionType = InstructionType.ABC;
                testInst.A = getGateInst.A;
                testInst.B = getGateInst.A;
                testInst.C = 0;

                lPrototype.GateSwitchInstruction = ATList.Instructions[gateIdx + 2];
            }

            loadPrototypeId.B = lPrototype.PrototypeId;

            var stringCacheMove = ATList.Instructions[^1];
            var trapMove = ATList.Instructions[^2];
            var constantsTableMove = ATList.Instructions[^3];

            stringCacheMove.A = 253;
            trapMove.A = 255;
            constantsTableMove.A = 250;

            foreach (var proto in ATList.Functions)
            {
                if (proto.Instructions.Count != 3)
                    continue;

                if (proto.Instructions[0] is { OpCode: Opcode.SetGlobal } setGlobal
                    && proto.Instructions[1] is { OpCode: Opcode.Jmp }
                    && proto.Instructions[2] is { OpCode: Opcode.Return }
                    && setGlobal.ConstantReference is { Data: "__WB_GLOBAL_FOR_NEWSTACK__" } constant)
                {
                    setGlobal.OpCode = Opcode.NewStack;
                    setGlobal.A = 0;
                    setGlobal.B = 0;

                    constant.TamperConstant = true;
                    constant.Data = "sys_newstk";
                }
            }

            if (settings.EnhancedSecurity)
            {
                var obfuscatedGlobals = lPrototype.ObfuscatedEnvironmentNames.Keys.ToList();
                obfuscatedGlobals.Shuffle();

                for (var i = 0; i < obfuscatedGlobals.Count; i++)
                {
                    var global = obfuscatedGlobals[i];

                    var globalField = ATList.Instructions.First(x =>
                        x.OpCode is Opcode.GetGlobal &&
                        (string)ATList.Constants[x.B].Data! == $"__WB_GLOBAL_FIELD_{i + 1}");
                    globalField.OpCode = Opcode.LoadConst;
                    ATList.Constants[globalField.B].Data = lPrototype.ObfuscatedEnvironmentNames[global];

                    var globalValue = ATList.Instructions.First(x =>
                        x.OpCode is Opcode.GetGlobal &&
                        (string)ATList.Constants[x.B].Data! == $"__WB_UNKNOWN_GLOBAL_{i + 1}");
                    globalValue.OpCode = Opcode.LoadConst;
                    ATList.Constants[globalValue.B].Data = global;
                }

                foreach (var indexPrototype in ATList.Functions.Where(proto =>
                    proto.Constants.Count > 0 && proto.Constants[0].Data is "__WB_CONSTANT_INDEX__" or "__WB_CONSTANT_NEWINDEX__"))
                {
                var getPersistentStacks2 = indexPrototype.Instructions.First(x =>
                    x.OpCode is Opcode.GetGlobal &&
                    indexPrototype.Constants[x.B].Data is "__WB_GLOBAL_FOR_PERSISTENT_STACKS__");
                getPersistentStacks2.OpCode = Opcode.PushStackPersistent;

                var loadPrototypeId2 = indexPrototype.Instructions.First(x =>
                    x.OpCode is Opcode.GetGlobal &&
                    indexPrototype.Constants[x.B].Data is "__WB_GLOBAL_FOR_PROTOTYPE_ID__");
                loadPrototypeId2.OpCode = Opcode.LoadN;
                loadPrototypeId2.InstructionType = InstructionType.ABx;

                indexPrototype.Constants[0].TamperConstant = true;
                indexPrototype.Constants[0].Data = "sys_idx";

                indexPrototype.Constants[getPersistentStacks2.B].TamperConstant = true;
                indexPrototype.Constants[getPersistentStacks2.B].Data = "sys_pstk2";

                indexPrototype.Constants[loadPrototypeId2.B].TamperConstant = true;
                indexPrototype.Constants[loadPrototypeId2.B].Data = "sys_proto2";

                loadPrototypeId2.B = lPrototype.PrototypeId;
                }
            }

            foreach (var chunk in ATList.Functions)
            {
                EmbeddedChunks.Add(chunk);

                foreach (var inst in chunk.Instructions) inst.Untouched = true;
            }

            for (var i = ATList.Instructions.Count - 1; i >= 0; i--)
            {
                var instruction = ATList.Instructions[i];

                instruction.Untouched = true;
                instruction.SetupReferences();

                switch (instruction.OpCode)
                {
                    case Opcode.LoadConst or Opcode.GetGlobal or Opcode.SetGlobal:
                        if (lPrototype.Constants.Contains(instruction.ConstantReference!))
                            break;

                        lPrototype.Constants.Add(instruction.ConstantReference!);
                        break;

                    case Opcode.Closure:
                        if (lPrototype.Functions.Contains(instruction.PrototypeReference!))
                            break;

                        lPrototype.Functions.Add(instruction.PrototypeReference!);
                        break;

                    case Opcode.GetTable:
                    case Opcode.SetTable:
                    case Opcode.Add:
                    case Opcode.Sub:
                    case Opcode.Mul:
                    case Opcode.Div:
                    case Opcode.Mod:
                    case Opcode.Pow:
                    case Opcode.Eq:
                    case Opcode.Lt:
                    case Opcode.Le:
                    case Opcode.Self:
                        if (instruction.B > 255)
                        {
                            if (!lPrototype.Constants.Contains(instruction.KBReference!))
                            {
                                lPrototype.Constants.Add(instruction.KBReference!);
                            }
                        }

                        if (instruction.C > 255)
                        {
                            if (lPrototype.Constants.Contains(instruction.KCReference!))
                                break;

                            lPrototype.Constants.Add(instruction.KCReference!);
                        }

                        break;
                }

                instruction.Chunk = lPrototype;

                lPrototype.Instructions.Insert(0, instruction);
            }
            var antiTamperStackClear = new Instruction(lPrototype, Opcode.LoadNil)
            {
                A = 0,
                B = ATList.StackSize,
                Untouched = true
            };

            lPrototype.Instructions.Insert(ATList.Instructions.Count, antiTamperStackClear);
            lPrototype.FinalAntiTamperInstruction = antiTamperStackClear;
            lPrototype.UserCodeStartPc = ATList.Instructions.Count + 2;

            var persistentStackJump = ATList.Instructions.First(x =>
           x.OpCode is Opcode.Jmp && x.B == -1);
            persistentStackJump.InstructionReference = lPrototype.Instructions[ATList.Instructions.Count];

            foreach (var instruction in lPrototype.Instructions)
            {
                instruction.Chunk = lPrototype;
            }
            lPrototype.UpdateMappings();

            foreach (var x in lPrototype.Instructions) x.UpdateReferences();

            void FixCacheOpRecursive(Chunk chunk)
            {
                foreach (var x in chunk.Instructions)
                {
                    if (x.OpCode is Opcode.GetGlobal &&
                        chunk.Constants.Count > x.B &&
                        chunk.Constants[x.B].Data is "__WB_GLOBAL_FOR_THE_CACHE__")
                    {
                        x.OpCode = Opcode.PushCache;
                        chunk.Constants[x.B].TamperConstant = true;
                        chunk.Constants[x.B].Data = "sys_cache_fix";
                    }
                }
                foreach (var f in chunk.Functions)
                {
                    FixCacheOpRecursive(f);
                }
            }
            FixCacheOpRecursive(lPrototype);

            lPrototype.UpdateMappings();
            protectStart = ATList.Instructions.Count + 1;
        }

        lPrototype.Constants.Shuffle();
        lPrototype.Functions.Shuffle();

        if (IsMain)
        {
            while (lPrototype.Constants.Count < 26)
            {
                lPrototype.Constants.Add(new Constant
                {
                    Type = ConstantType.Number,
                    Data = (double)RandomNumberGenerator.GetInt32(1000, 999999),
                    TamperConstant = true
                });
            }

            var gateBlobConstant = new Constant
            {
                Type = ConstantType.String,
                Data = "__WB_GATE_BLOB__",
                IsGateBlob = true,
                TamperConstant = true
            };

            if (lPrototype.Constants.Count == 26)
                lPrototype.Constants.Add(gateBlobConstant);
            else
                lPrototype.Constants.Insert(26, gateBlobConstant);
        }

        lPrototype.UpdateMappings();

        foreach (var x in lPrototype.Instructions) x.UpdateReferences();

        ProtectRegion(lPrototype, settings, protectStart, stringEncryptionKeys);
        lPrototype.UpdateMappings();

        foreach (var x in lPrototype.Instructions) x.UpdateReferences();

        lPrototype.UpdateMappings();

        foreach (var x in lPrototype.Instructions) x.UpdateReferences();

        foreach (var proto in lPrototype.Functions)
        {
            if (EmbeddedChunks.Contains(proto) || proto.Constants.Any(c => c.Data is "__WB_GLOBAL_FOR_THE_CACHE__" || c.Data is "__WB_CONSTANT_INDEX__"))
            {
                EmbeddedChunks.Add(proto);
                continue;
            }

            EnableSecurity(proto, settings, context, false);
        }
    }
    }
}