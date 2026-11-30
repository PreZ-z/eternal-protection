using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace WraithByte.Rewriters;

/// <summary>Lua literal bytes: source Unicode is UTF-8; numeric escapes are raw bytes.</summary>
public static class LuaStringCodec
{
    private static readonly Encoding Utf8 = new UTF8Encoding(false, true);

    public static byte[] Decode(string literal)
    {
        if (literal.StartsWith("[", StringComparison.Ordinal))
        {
            int opening = literal.IndexOf('[', 1);
            if (opening < 1) throw new FormatException("Invalid long string delimiter.");
            var body = literal.Substring(opening + 1, literal.Length - 2 * (opening + 1));
            body = body.Replace("\r\n", "\n").Replace("\n\r", "\n").Replace('\r', '\n');
            if (body.StartsWith("\n", StringComparison.Ordinal)) body = body[1..];
            return Utf8.GetBytes(body);
        }
        if (literal.Length < 2 || (literal[0] != '\'' && literal[0] != '"') || literal[^1] != literal[0])
            throw new FormatException("Invalid quoted string.");
        var bytes = new List<byte>();
        int i = 1, end = literal.Length - 1;
        while (i < end)
        {
            if (literal[i] != '\\')
            {
                int start = i;
                while (i < end && literal[i] != '\\') i++;
                bytes.AddRange(Utf8.GetBytes(literal[start..i]));
                continue;
            }
            i++;
            if (i >= end) throw new FormatException("Incomplete string escape.");
            char escape = literal[i++];
            if (escape is >= '0' and <= '9')
            {
                int number = escape - '0', count = 1;
                while (count < 3 && i < end && literal[i] is >= '0' and <= '9')
                { number = number * 10 + literal[i++] - '0'; count++; }
                if (number > 255) throw new FormatException("Byte escape exceeds 255.");
                bytes.Add((byte)number);
                continue;
            }
            switch (escape)
            {
                case 'a': bytes.Add(7); break;
                case 'b': bytes.Add(8); break;
                case 'f': bytes.Add(12); break;
                case 'n': bytes.Add(10); break;
                case 'r': bytes.Add(13); break;
                case 't': bytes.Add(9); break;
                case 'v': bytes.Add(11); break;
                case '\\': bytes.Add(92); break;
                case '\'': bytes.Add(39); break;
                case '"': bytes.Add(34); break;
                case '\r':
                case '\n':
                    if (i < end && ((escape == '\r' && literal[i] == '\n') || (escape == '\n' && literal[i] == '\r'))) i++;
                    bytes.Add(10); break;
                case 'z':
                    while (i < end && literal[i] is ' ' or '\t' or '\r' or '\n' or '\v' or '\f') i++;
                    break;
                case 'x':
                    if (i + 2 > end) throw new FormatException("Incomplete hexadecimal escape.");
                    bytes.Add(byte.Parse(literal.Substring(i, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture));
                    i += 2; break;
                case 'u':
                    if (i >= end || literal[i++] != '{') throw new FormatException("Invalid Unicode escape.");
                    int close = literal.IndexOf('}', i);
                    if (close < 0 || close >= end) throw new FormatException("Invalid Unicode escape.");
                    int scalar = int.Parse(literal[i..close], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
                    bytes.AddRange(Utf8.GetBytes(char.ConvertFromUtf32(scalar)));
                    i = close + 1; break;
                default:
                    throw new FormatException($"Unsupported string escape: \\{escape}");
            }
        }
        return bytes.ToArray();
    }
}
