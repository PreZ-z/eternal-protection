using WraithByte.Obfuscation;
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;

namespace WraithByte.Obfuscation.VM
{
    public static class IBPContainer
    {
        public static readonly byte[] Magic = { 73, 66, 80, 7 };

        public static uint PayloadHash(byte[] data, int offset, int count)
        {
            const long mod = ObfuscationContext.HashModulus;
            long weight = 1;
            long hash = 1;
            int pos = 0;

            while (pos + 8 <= count)
            {
                int i = offset + pos;
                long b1 = data[i];
                long b2 = data[i + 1];
                long b3 = data[i + 2];
                long b4 = data[i + 3];
                long b5 = data[i + 4];
                long b6 = data[i + 5];
                long b7 = data[i + 6];
                long b8 = data[i + 7];

                if (weight <= 244)
                {
                    hash = (hash
                        + b1 * weight
                        + b2 * (weight + 1)
                        + b3 * (weight + 2)
                        + b4 * (weight + 3)
                        + b5 * (weight + 4)
                        + b6 * (weight + 5)
                        + b7 * (weight + 6)
                        + b8 * (weight + 7)) % mod;
                }
                else
                {
                    hash = (hash
                        + b1 * weight
                        + b2 * (weight % 251 + 1)
                        + b3 * ((weight + 1) % 251 + 1)
                        + b4 * ((weight + 2) % 251 + 1)
                        + b5 * ((weight + 3) % 251 + 1)
                        + b6 * ((weight + 4) % 251 + 1)
                        + b7 * ((weight + 5) % 251 + 1)
                        + b8 * ((weight + 6) % 251 + 1)) % mod;
                }

                weight += 8;
                if (weight > 251)
                    weight -= 251;
                pos += 8;
            }

            while (pos < count)
            {
                hash = (hash + data[offset + pos] * weight) % mod;
                weight += 1;
                if (weight > 251)
                    weight = 1;
                pos += 1;
            }

            return (uint)hash;
        }

        private static void WriteVarint(Stream s, uint value)
        {
            do
            {
                byte b = (byte)(value & 0x7F);
                value >>= 7;
                if (value != 0)
                    b |= 0x80;
                s.WriteByte(b);
            } while (value != 0);
        }

        private static byte[] ApplyMtf(byte[] src, int offset, int count)
        {
            byte[] sym = new byte[256];
            for (int i = 0; i < 256; i++)
                sym[i] = (byte)i;

            byte[] dst = new byte[count];
            for (int i = 0; i < count; i++)
            {
                byte b = src[offset + i];
                int idx = Array.IndexOf(sym, b);
                dst[i] = (byte)idx;
                for (int k = idx; k > 0; k--)
                    sym[k] = sym[k - 1];
                sym[0] = b;
            }
            return dst;
        }

        private static byte[] CompressLz(byte[] src)
        {
            int n = src.Length;
            var ms = new MemoryStream(n);
            const int hashBits = 12;
            const int hashSize = 1 << hashBits;
            int[] head = new int[hashSize];
            Array.Fill(head, -1);
            int[] prev = new int[256];

            int Hash3(int p) => ((src[p] * 33 + src[p + 1]) * 33 + src[p + 2]) & (hashSize - 1);
            void InsertPos(int p)
            {
                if (p + 2 >= n) return;
                int h = Hash3(p);
                prev[p & 255] = head[h];
                head[h] = p;
            }

            int pos = 0;
            while (pos < n)
            {
                long flagPos = ms.Position;
                ms.WriteByte(0);
                byte mask = 0;
                for (int bit = 0; bit < 8 && pos < n; bit++)
                {
                    int bestLen = 0;
                    int bestDist = 0;
                    int maxDist = Math.Min(pos, 255);
                    int maxLen = Math.Min(258, n - pos);

                    if (maxLen >= 3)
                    {
                        byte target0 = src[pos];
                        if (maxDist >= 1 && src[pos - 1] == target0 && src[pos + 1] == target0 && src[pos + 2] == target0)
                        {
                            int l = 3;
                            while (l < maxLen && src[pos + l] == target0)
                                l++;
                            bestLen = l;
                            bestDist = 1;
                        }

                        if (bestLen < maxLen)
                        {
                            int cand = head[Hash3(pos)];
                            int steps = 0;
                            while (cand >= 0 && (pos - cand) <= maxDist && steps < 16)
                            {
                                int d = pos - cand;
                                if (src[cand] == target0 && src[cand + 1] == src[pos + 1] && src[cand + 2] == src[pos + 2])
                                {
                                    int l = 3;
                                    while (l < maxLen && src[pos - d + (l % d)] == src[pos + l])
                                        l++;
                                    if (l > bestLen)
                                    {
                                        bestLen = l;
                                        bestDist = d;
                                        if (bestLen == maxLen)
                                            break;
                                    }
                                }
                                cand = prev[cand & 255];
                                steps++;
                            }
                        }
                    }

                    if (bestLen >= 3)
                    {
                        mask |= (byte)(1 << bit);
                        ms.WriteByte((byte)bestDist);
                        ms.WriteByte((byte)(bestLen - 3));
                        int endMatch = pos + bestLen;
                        while (pos < endMatch)
                        {
                            InsertPos(pos);
                            pos++;
                        }
                    }
                    else
                    {
                        ms.WriteByte(src[pos]);
                        InsertPos(pos);
                        pos++;
                    }
                }
                long endPos = ms.Position;
                ms.Position = flagPos;
                ms.WriteByte(mask);
                ms.Position = endPos;
            }
            return ms.ToArray();
        }

        public static byte[] Pack(byte[] payload)
        {
            if (payload == null)
                payload = Array.Empty<byte>();

            var ms = new MemoryStream(payload.Length + 64);
            ms.Write(Magic, 0, Magic.Length);
            WriteVarint(ms, (uint)payload.Length);

            if (payload.Length == 0)
            {
                WriteVarint(ms, 0);
                return ms.ToArray();
            }

            int targetChunkSize = payload.Length <= 256
                ? Math.Max(32, payload.Length / 2)
                : Math.Min(65536, Math.Max(128, payload.Length / 3));

            var ranges = new List<(int off, int len)>();
            for (int off = 0; off < payload.Length; off += targetChunkSize)
                ranges.Add((off, Math.Min(targetChunkSize, payload.Length - off)));

            WriteVarint(ms, (uint)ranges.Count);

            foreach (var (off, len) in ranges)
            {
                uint hash = PayloadHash(payload, off, len);
                byte transform = (byte)(len >= 8 ? RandomNumberGenerator.GetInt32(0, 2) : 0);

                byte[] transformed;
                if (transform == 1)
                {
                    transformed = ApplyMtf(payload, off, len);
                }
                else
                {
                    transformed = new byte[len];
                    Array.Copy(payload, off, transformed, 0, len);
                }

                byte method = 0;
                byte[] chunkBytes = transformed;
                if (len >= 24)
                {
                    byte[] compressed = CompressLz(transformed);
                    if (compressed.Length + 4 < transformed.Length)
                    {
                        method = 1;
                        chunkBytes = compressed;
                    }
                }

                ms.WriteByte(method);
                ms.WriteByte(transform);
                WriteVarint(ms, (uint)len);
                WriteVarint(ms, hash);
                if (method == 1)
                    WriteVarint(ms, (uint)chunkBytes.Length);
                ms.Write(chunkBytes, 0, chunkBytes.Length);
            }

            return ms.ToArray();
        }

        public static byte[] ApplyRollingCipher(byte[] container, ObfuscationContext ctx)
        {
            byte[] outBytes = new byte[container.Length + 1];
            int st = ctx.CxInitState;
            if (st == 0)
                st = ctx.CxReset;
            outBytes[0] = (byte)st;

            for (int i = 0; i < container.Length; i++)
            {
                if (st == 0)
                    st = ctx.CxReset;
                byte cipher = (byte)((container[i] + st) & 0xFF);
                outBytes[i + 1] = cipher;
                st = (st * ctx.CxMul + ctx.CxAdd + cipher) & 0xFF;
            }
            return outBytes;
        }

        public static uint U32(long x)
        {
            long m = x % 4294967296L;
            if (m < 0)
                m += 4294967296L;
            return (uint)m;
        }

        public static uint Mul32(uint a, uint b)
        {
            ulong al = a & 0xFFFFu;
            ulong ah = (a >> 16) & 0xFFFFu;
            ulong bl = b & 0xFFFFu;
            ulong bh = (b >> 16) & 0xFFFFu;
            ulong low = al * bl;
            ulong mid = ((ah * bl + al * bh) & 0xFFFFu) << 16;
            return (uint)((low + mid) & 0xFFFFFFFFu);
        }

        public static uint Lcg(uint x, uint mul, uint inc) =>
            Mul32(x, mul) + inc;

        public static uint XorThenLcg(uint a, uint b, uint mul, uint inc) =>
            Lcg(a ^ b, mul, inc);

        public static uint SeedMix(uint seed, uint salt, uint mul, uint inc, uint saltOff, uint shift)
        {
            uint x = seed ^ (salt + saltOff);
            x = Lcg(x, mul, inc);
            return x ^ (x >> (int)(shift & 31));
        }

        // LRL-form XorShift32: x ^= x<<a; x ^= x>>b; x ^= x<<c
        public static uint Xorshift32(uint x, int a, int b, int c)
        {
            if (x == 0) x = 1;
            x ^= x << a;
            x ^= x >> b;
            x ^= x << c;
            return x;
        }

        public static (byte[] Cipher, uint Flags, uint ConstSeed) EncryptConstantString(
            byte[] plainBytes,
            int chunkId,
            int constIdx,
            uint buildSeed,
            ObfuscationContext ctx)
        {
            int sh1 = ctx.XsShifts[0], sh2 = ctx.XsShifts[1], sh3 = ctx.XsShifts[2];

            // 8 modes (3 bits); useSaltFlag at bit 11; 5-bit noise at bits 0-4
            uint modeBits = (uint)RandomNumberGenerator.GetInt32(0, 8);
            uint useSaltFlag = 1u;
            uint flags = (modeBits << 5) | (useSaltFlag << 11) | ((uint)RandomNumberGenerator.GetInt32(1, 32));
            uint extraSalt = (uint)RandomNumberGenerator.GetInt32(100, 65000);

            uint fnv = ctx.FnvOffset;
            fnv = Mul32(fnv ^ (uint)chunkId, ctx.FnvPrime);
            fnv = Mul32(fnv ^ (uint)constIdx, ctx.FnvPrime);
            fnv = Mul32(fnv ^ (buildSeed + 1u), ctx.FnvPrime);
            fnv = Mul32(fnv ^ extraSalt, ctx.FnvPrime);
            fnv = Mul32(fnv ^ flags, ctx.FnvPrime);

            // State init uses per-build multipliers — no hardcoded glibc constants
            uint state = (Mul32((uint)chunkId, ctx.StateInitA)
                        + Mul32((uint)constIdx, ctx.StateInitB)
                        + Mul32(buildSeed, ctx.StateInitC)
                        + extraSalt) ^ fnv;
            if (state == 0) state = 1;

            uint kDiv = ctx.KeyByteDivs[modeBits];

            byte[] cipher = new byte[plainBytes.Length];
            for (int i = 0; i < plainBytes.Length; i++)
            {
                state ^= fnv;
                switch (modeBits)
                {
                    case 0: state = Xorshift32(state, sh1, sh2, sh3); break;
                    case 1: state = Lcg(state, ctx.LcgAMul, ctx.LcgAInc); break;
                    case 2: state = Lcg(state, ctx.LcgBMul, ctx.LcgBInc); break;
                    case 3: state = Xorshift32(Lcg(state, ctx.LcgAMul, ctx.LcgAInc), sh1, sh2, sh3); break;
                    case 4: state = Xorshift32(Lcg(state, ctx.LcgBMul, ctx.LcgBInc), sh1, sh2, sh3); break;
                    case 5: state = Xorshift32(Xorshift32(state, sh1, sh2, sh3), sh1, sh2, sh3); break;
                    case 6: state = Lcg(Lcg(state, ctx.LcgAMul, ctx.LcgAInc), ctx.LcgBMul, ctx.LcgBInc); break;
                    default: state = Xorshift32(Lcg(Xorshift32(state, sh1, sh2, sh3), ctx.LcgAMul, ctx.LcgAInc), sh1, sh2, sh3); break;
                }
                uint keyByte = (state / kDiv) & 0xFF;
                fnv = Mul32(fnv ^ (keyByte + (uint)(i + 1)), ctx.FnvPrime);
                fnv ^= ctx.FnvSecondary;
                cipher[i] = (byte)(plainBytes[i] ^ keyByte);
            }

            return (cipher, flags, extraSalt);
        }
    }
}
