using WraithByte.Obfuscation;
using WraithByte.Obfuscation.Encryption;
using Loretta.CodeAnalysis.Lua;
using System;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;

public class StringToLocal : LuaSyntaxWalker
{
    private static readonly Encoding LuaEncoding = Encoding.GetEncoding(28591);
    private static readonly Regex StringLiteralRegex = new(
        @"(?<!--)(?<!--\[\[)(['""])((?:(?!\1)[^\\]|\\.)*)\1|\[(=*)\[(.*?)\]\3\]",
        RegexOptions.Singleline | RegexOptions.Compiled);
    private static readonly Regex WatermarkRegex = new(
        @"_WBWatermark\(""([^""]*)""\)",
        RegexOptions.Compiled);

    private static (string rewrittenSource, List<byte[]> byteList) ExtractAndRewrite(string input)
    {
        HashSet<string>? toExclude = null;
        foreach (Match match in WatermarkRegex.Matches(input))
        {
            toExclude ??= new HashSet<string>(StringComparer.Ordinal);
            toExclude.Add(match.Groups[1].Value);
        }

        var byteList = new List<byte[]>();
        var sb = new StringBuilder(input.Length + 256);
        int lastPos = 0;

        foreach (Match m in StringLiteralRegex.Matches(input))
        {
            string value = m.Groups[2].Value + m.Groups[4].Value;
            if (toExclude != null && toExclude.Contains(value))
                continue;

            bool isQuoted = m.Groups[1].Success && m.Groups[1].Length > 0;
            byte[] bytes = isQuoted ? ConstantEncryption.UnescapeLuaString(value) : LuaEncoding.GetBytes(value);
            byteList.Add(bytes);

            sb.Append(input, lastPos, m.Index - lastPos);
            sb.Append("(Strings_Table[").Append(byteList.Count).Append("])");
            lastPos = m.Index + m.Length;
        }

        if (lastPos < input.Length)
            sb.Append(input, lastPos, input.Length - lastPos);

        return (sb.ToString(), byteList);
    }

    public static List<string> Rewrite(string input, ObfuscationSettings settings)
    {
        var (rewritten, byteList) = ExtractAndRewrite(input);
        string encryptedTable = ConstantEncryption.EncryptByteList(settings, byteList);
        return new List<string>(2) { rewritten, encryptedTable };
    }

    public static (string rewrittenSource, ConstantEncryption.StringEncryptionResult encResult) RewriteStructured(string input, ObfuscationSettings settings)
    {
        var (rewritten, byteList) = ExtractAndRewrite(input);
        var encResult = ConstantEncryption.EncryptByteListStructured(settings, byteList);
        return (rewritten, encResult);
    }
}
