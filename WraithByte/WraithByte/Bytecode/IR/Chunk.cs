using WraithByte.Bytecode;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;

namespace WraithByte.Bytecode.IR
{
    public class Chunk
    {
        public string Name;
        public int Line;
        public int LastLine;
        public byte UpvalueCount;
        public byte ParameterCount;
        public byte VarargFlag;
        public byte StackSize;
        public int CurrentOffset = 0;
        public int CurrentParamOffset = 0;
        public List<Instruction> Instructions;
        public Dictionary<Instruction, int> InstructionMap = new Dictionary<Instruction, int>();
        public List<Constant> Constants;
        public Dictionary<Constant, int> ConstantMap = new Dictionary<Constant, int>();
        public List<Chunk> Functions;
        public Dictionary<Chunk, int> FunctionMap = new Dictionary<Chunk, int>();
        public List<string> Upvalues;
        public Instruction? FinalAntiTamperInstruction;
        public Instruction? GateSwitchInstruction;
        public int PrototypeId;
        public bool HasAntiTamper = false;
        public int UserCodeStartPc = 0;
        public int GateSwitchPc = -1;
        public bool IsChildSegment = false;

        public static string String(int length)
        {
            const string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            return new string(Enumerable.Repeat(chars, length).Select(s => s[RandomNumberGenerator.GetInt32(s.Length)]).ToArray());
        }

        public Dictionary<string, string> ObfuscatedEnvironmentNames = CreateAliases();
        private static Dictionary<string, string> CreateAliases()
        {
            var result = new Dictionary<string, string>();
            var used = new HashSet<string>();
            foreach (string name in new[] { "math", "string", "table", "coroutine", "debug", "os", "task", "buffer", "bit", "bit32" })
            {
                string alias;
                do { alias = "_wb_" + String(16); } while (!used.Add(alias));
                result.Add(name, alias);
            }
            return result;
        }

        public void UpdateMappings()
        {
            InstructionMap.Clear();
            ConstantMap.Clear();
            FunctionMap.Clear();

            for (int i = 0; i < Instructions.Count; i++)
                InstructionMap.Add(Instructions[i], i);

            for (int i = 0; i < Constants.Count; i++)
                ConstantMap.Add(Constants[i], i);

            for (int i = 0; i < Functions.Count; i++)
                FunctionMap.Add(Functions[i], i);
        }
    }
}