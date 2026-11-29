using System;
using System.Security.Cryptography;
using System.Text;

namespace WraithByte.Extensions
{
    public static class Base85
    {
        public const int FirstChar = 33;
        public const int Radix = 85;
        public const char NoiseSeparator = 'Ж';

        public static string Encode(byte[] data, int shift = 0, bool insertNoise = true)
        {
            if (data == null || data.Length == 0)
                return string.Empty;

            var sb = new StringBuilder((data.Length * 5) / 4 + data.Length / 24 + 8);
            int nextNoise = insertNoise ? RandomNumberGenerator.GetInt32(24, 56) : int.MaxValue;
            int emittedSinceNoise = 0;

            void EmitChar(int digit)
            {
                char ch = (char)(FirstChar + ((digit + shift) % Radix));
                if (sb.Length > 0 && ((sb[^1] == '[' && ch == '[') || (sb[^1] == ']' && ch == '=') || (sb.Length >= 2 && sb[^2] == 'I' && sb[^1] == 'B' && ch == 'X')))
                {
                    sb.Append(NoiseSeparator);
                    emittedSinceNoise = 0;
                }
                sb.Append(ch);
                emittedSinceNoise++;
                if (insertNoise && emittedSinceNoise >= nextNoise)
                {
                    sb.Append(NoiseSeparator);
                    emittedSinceNoise = 0;
                    nextNoise = RandomNumberGenerator.GetInt32(24, 56);
                }
            }

            int pos = 0;
            while (pos + 4 <= data.Length)
            {
                uint val = ((uint)data[pos] << 24)
                         | ((uint)data[pos + 1] << 16)
                         | ((uint)data[pos + 2] << 8)
                         | data[pos + 3];

                int d4 = (int)(val % Radix); val /= Radix;
                int d3 = (int)(val % Radix); val /= Radix;
                int d2 = (int)(val % Radix); val /= Radix;
                int d1 = (int)(val % Radix); val /= Radix;
                int d0 = (int)(val % Radix);

                EmitChar(d0);
                EmitChar(d1);
                EmitChar(d2);
                EmitChar(d3);
                EmitChar(d4);
                pos += 4;
            }

            int rem = data.Length - pos;
            if (rem > 0)
            {
                uint val = 0;
                for (int i = 0; i < rem; i++)
                    val |= (uint)data[pos + i] << (24 - 8 * i);

                int[] digits = new int[5];
                for (int i = 4; i >= 0; i--)
                {
                    digits[i] = (int)(val % Radix);
                    val /= Radix;
                }

                for (int i = 0; i < rem + 1; i++)
                    EmitChar(digits[i]);
            }

            return sb.ToString();
        }
    }
}
