using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;
using WraithByte.Extensions;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;

namespace WraithByte.Obfuscation
{
    public enum ChunkStep
    {
        ParameterCount,
        StringTable,
        Instructions,
        Constants,
        Functions,
        LineInfo,
        StepCount
    }

    public enum InstructionStep1
    {
        Type,
        A,
        B,
        C,
        StepCount
    }

    public enum InstructionStep2
    {
        Op,
        Bx,
        D,
        StepCount
    }

    public class GateFoldRound
    {
        public long InitW1, InitW2, InitW3, InitW4, InitW5;
        public int[][][] Coeffs;
        public long ExpectedW1, ExpectedW2, ExpectedW3, ExpectedW4, ExpectedW5;
        public string CheckTag;
        public long CheckConst1, CheckConst2, CheckConst3;
    }

    public class ObfuscationContext
    {
        public const long GateModulus = 2092620667L;
        public const uint GateMagic = 1327480858u;
        public const uint VMInternalDecryptorKey = 28323167u;
        public const int HashModulus = 2147483647;

        public Chunk HeadChunk;
        public ChunkStep[] ChunkSteps;
        public InstructionStep1[] InstructionSteps1;
        public InstructionStep2[] InstructionSteps2;
        public int[] ConstantMapping;

        public Dictionary<Opcode, VOpcode> InstructionMapping = new Dictionary<Opcode, VOpcode>();
        public List<int> PolymorphicOffsets;

        public int PrimaryXorKey;
        public int IXorKey1;
        public int IXorKey2;

        public uint BuildSeed;
        public uint[] LcgParams;
        public int WideKind;
        public int[] UnpackPath;
        public int[] TokenPath;
        public int SegmentCount;
        public uint MainSalt;
        public uint MainBase;
        public byte CxInitState;
        public byte CxMul;
        public byte CxAdd;
        public byte CxReset;
        public uint FnvOffset = 2166136261u;
        public uint FnvPrime = 16777619u;
        // Per-build XorShift32 LRL-form triplet (<<A, >>B, <<C)
        public int[] XsShifts;
        // Per-build LCG pair A: multiplier (odd) + increment
        public uint LcgAMul, LcgAInc;
        // Per-build LCG pair B: multiplier (odd) + increment
        public uint LcgBMul, LcgBInc;
        // Per-build state initialization constants
        public uint StateInitA, StateInitB, StateInitC;
        // Per-build FNV secondary constant (XORed into fnv each byte)
        public uint FnvSecondary;
        // Per-build key byte divisors per mode (one of {16,256,4096,65536,1048576,16777216})
        public uint[] KeyByteDivs;
        public int[] SlotTags;
        public GateFoldRound GateConfig;

        public int[] PermMapping = { 1, 2, 3, 4, 5, 6, 7, 8 };

        public Dictionary<string, string> VmVarNames;

        public ObfuscationContext(Chunk chunk)
        {
            HeadChunk = chunk;
            ChunkSteps = Enumerable.Range(0, (int)ChunkStep.StepCount).Select(i => (ChunkStep)i).ToArray();
            ChunkSteps.Shuffle();

            InstructionSteps1 = Enumerable.Range(0, (int)InstructionStep1.StepCount).Select(i => (InstructionStep1)i).ToArray();
            InstructionSteps1.Shuffle();

            InstructionSteps2 = Enumerable.Range(0, (int)InstructionStep2.StepCount).Select(i => (InstructionStep2)i).ToArray();
            InstructionSteps2.Shuffle();

            ConstantMapping = Enumerable.Range(0, 4).ToArray();
            ConstantMapping.Shuffle();
            PolymorphicOffsets = new List<int>
            {
                RandomNumberGenerator.GetInt32(1, 100), RandomNumberGenerator.GetInt32(1, 100),
                RandomNumberGenerator.GetInt32(1, 100), RandomNumberGenerator.GetInt32(1, 100)
            };

            PrimaryXorKey = RandomNumberGenerator.GetInt32(1, 256);
            IXorKey1 = RandomNumberGenerator.GetInt32(1, 256);
            IXorKey2 = RandomNumberGenerator.GetInt32(1, 256);

            BuildSeed = NextU32(nonZero: true);
            MainSalt = (uint)RandomNumberGenerator.GetInt32(100, 1000000);
            MainBase = NextU32();
            WideKind = RandomNumberGenerator.GetInt32(2, 16);
            SegmentCount = RandomNumberGenerator.GetInt32(2, 5);

            LcgParams = new uint[14];
            LcgParams[0] = BuildSeed;
            LcgParams[1] = NextOddU32();
            LcgParams[2] = NextU32(nonZero: true);
            LcgParams[3] = NextOddU32();
            LcgParams[4] = (uint)RandomNumberGenerator.GetInt32(5, 25);
            LcgParams[5] = NextOddU32();
            LcgParams[6] = NextU32(nonZero: true);
            LcgParams[7] = (uint)RandomNumberGenerator.GetInt32(0, 3);
            LcgParams[8] = NextOddU32() | 1u;
            for (int i = 9; i < 14; i++)
                LcgParams[i] = NextU32(nonZero: true);

            int k0 = PickNot(34);
            int k1u = RandomNumberGenerator.GetInt32(15, 220);
            int k1t = PickNot(k1u);
            UnpackPath = new[] { k0, k1u, RandomNumberGenerator.GetInt32(15, 220), RandomNumberGenerator.GetInt32(15, 220) };
            TokenPath = new[] { k0, k1t, RandomNumberGenerator.GetInt32(15, 220) };

            // Per-build XorShift32 LRL triplet
            var (xsa, xsb, xsc) = XsLrlTriples[RandomNumberGenerator.GetInt32(XsLrlTriples.Length)];
            XsShifts = new[] { xsa, xsb, xsc };

            // Per-build LCG params
            LcgAMul = NextOddU32();
            LcgAInc = NextU32(nonZero: true);
            LcgBMul = NextOddU32();
            LcgBInc = NextU32(nonZero: true);

            // Per-build state init constants (odd for better avalanche)
            StateInitA = NextOddU32();
            StateInitB = NextOddU32();
            StateInitC = NextOddU32();

            // Per-build FNV secondary constant
            FnvSecondary = NextU32(nonZero: true);

            // Per-build key byte divisors (one per mode 0-7)
            uint[] kDivPool = { 16u, 256u, 4096u, 65536u, 1048576u, 16777216u };
            KeyByteDivs = new uint[8];
            for (int i = 0; i < 8; i++)
                KeyByteDivs[i] = kDivPool[RandomNumberGenerator.GetInt32(kDivPool.Length)];

            CxInitState = (byte)RandomNumberGenerator.GetInt32(1, 256);
            CxMul = (byte)(RandomNumberGenerator.GetInt32(17, 120) * 2 + 1);
            CxAdd = (byte)RandomNumberGenerator.GetInt32(13, 251);
            CxReset = (byte)RandomNumberGenerator.GetInt32(101, 251);

            var tagPool = new HashSet<int>();
            while (tagPool.Count < 5)
                tagPool.Add(RandomNumberGenerator.GetInt32(10000, 999999));
            SlotTags = tagPool.ToArray();

            GateConfig = BuildGateFoldConfig();
            VmVarNames = BuildVmVarNames();
        }

        private static string GenVmIdent(HashSet<string> used)
        {
            string id;
            do
            {
                var buf = new byte[4];
                RandomNumberGenerator.Fill(buf);
                id = "v" + Convert.ToHexString(buf).ToLower();
            } while (!used.Add(id));
            return id;
        }

        private static Dictionary<string, string> BuildVmVarNames()
        {
            var used = new HashSet<string>();
            string G() => GenVmIdent(used);
            return new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["Stk"]      = G(),
                ["InstrPoint"] = G(),
                ["Top"]      = G(),
                ["_pc"]      = G(),
                ["Enum"]     = G(),
                ["Const"]    = G(),
                ["Lupvals"]  = G(),
                ["Col_Enum"] = G(),
                ["Col_A"]    = G(),
                ["Col_B"]    = G(),
                ["Col_C"]    = G(),
                ["Col_Bx"]   = G(),
                ["Col_E"]    = G(),
                ["Col_F"]    = G(),
                ["Col_Data"] = G(),
            };
        }

        public static long GateFold(long w, long a, long result, long b, long c)
        {
            long v = (w * a + result * b + c) % GateModulus;
            return v < 0 ? v + GateModulus : v;
        }

        public static uint NextU32(bool nonZero = false)
        {
            byte[] buf = new byte[4];
            uint v;
            do
            {
                RandomNumberGenerator.Fill(buf);
                v = BitConverter.ToUInt32(buf, 0);
            } while (nonZero && v == 0);
            return v;
        }

        public static uint NextOddU32() => NextU32() | 1u;

        private static int PickNot(int forbidden)
        {
            int v;
            do
            {
                v = RandomNumberGenerator.GetInt32(15, 220);
            } while (v == forbidden);
            return v;
        }

        // Validated XorShift32 LRL-form (<<A >>B <<C) triplets from Marsaglia 2003
        private static readonly (int A, int B, int C)[] XsLrlTriples =
        {
            (1,3,10),(1,5,16),(1,5,19),(2,7,9),(3,1,14),(3,13,7),
            (4,7,19),(5,9,1),(5,13,6),(5,14,1),(5,23,7),(6,1,11),
            (6,17,9),(7,1,9),(7,13,3),(8,7,23),(8,9,23),(9,5,1),
            (9,11,19),(10,9,25),(11,15,25),(12,11,13),(13,7,17),
            (14,1,15),(15,1,29),(17,15,27),(19,7,11),(21,9,29),(23,9,11)
        };

        private static GateFoldRound BuildGateFoldConfig()
        {
            const string tagChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            char[] t = new char[8];
            for (int i = 0; i < 8; i++)
                t[i] = tagChars[RandomNumberGenerator.GetInt32(tagChars.Length)];
            string tag = new string(t);

            int c1 = RandomNumberGenerator.GetInt32(10, 90);
            int c2 = RandomNumberGenerator.GetInt32(100, 500);
            int c3 = RandomNumberGenerator.GetInt32(10, 90);

            long r0 = (byte)tag[0] * 4093L + (byte)tag[1] * 4091L + (byte)tag[2] * 4073L + (byte)tag[3] * 4051L;
            long r1 = c1 * 4093L + c2 * 4091L + (c2 + c3) * 4073L + 17L;
            long r2 = 65L * 257L + 97L * 263L + 9L * 269L + c3 * 271L;
            long r3 = 0;
            long lcg = (c1 * 131L + c2) % 65536L;
            for (int i = 1; i <= 4; i++)
            {
                lcg = (lcg * 73L + 41L + i * c3) % 65536L;
                r3 += lcg * (250L + i * 7L);
            }
            long r4 = 4L * 4093L + (c1 + c2) * 4091L + (byte)tag[7] * 4073L;

            long[] results = { r0, r1, r2, r3, r4 };
            long[] w = new long[5];
            for (int i = 0; i < 5; i++)
                w[i] = RandomNumberGenerator.GetInt32(100000, 1900000000);

            var cfg = new GateFoldRound
            {
                CheckTag = tag,
                CheckConst1 = c1,
                CheckConst2 = c2,
                CheckConst3 = c3,
                InitW1 = w[0],
                InitW2 = w[1],
                InitW3 = w[2],
                InitW4 = w[3],
                InitW5 = w[4],
                Coeffs = new int[5][][]
            };

            for (int round = 0; round < 5; round++)
            {
                cfg.Coeffs[round] = new int[5][];
                for (int j = 0; j < 5; j++)
                {
                    int a = RandomNumberGenerator.GetInt32(300, 4095);
                    int b = RandomNumberGenerator.GetInt32(300, 4095);
                    int c = RandomNumberGenerator.GetInt32(50000, 1100000);
                    cfg.Coeffs[round][j] = new[] { a, b, c };
                    w[j] = GateFold(w[j], a, results[round], b, c);
                }
            }

            cfg.ExpectedW1 = w[0];
            cfg.ExpectedW2 = w[1];
            cfg.ExpectedW3 = w[2];
            cfg.ExpectedW4 = w[3];
            cfg.ExpectedW5 = w[4];
            return cfg;
        }
    }
}
