using WraithByte;
using WraithByte.Obfuscation;
using WraithByte.Obfuscation.Encryption;
using WraithByte.Rewriters;
using Loretta.CodeAnalysis;
using Loretta.CodeAnalysis.Lua;
using Loretta.CodeAnalysis.Lua.Syntax;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;

public sealed class LiteralPoolResult
{
    public string TableName = "";
    public string NumericHeader = "";
    public string Prefix = "";
}

public static class StringToLocal
{
    public static (string rewrittenSource, LiteralPoolResult encResult) RewriteStructured(string input, ObfuscationSettings settings)
    {
        var options = new LuaParseOptions(LuaSyntaxOptions.Lua51.With(acceptHexEscapesInStrings: true, acceptWhitespaceEscape: true, acceptUnicodeEscape: true));
        // Loretta 0.2.12 treats some Luau contextual words as declarations even
        // in Lua51 mode. Parse a SAME-LENGTH shadow copy after Darklua removes
        // types; identifiers in the emitted source are never renamed here.
        var shadow = input.ToCharArray();
        foreach (var token in SyntaxFactory.ParseTokens(input, options: options))
            if (token.Text is "type" or "export" or "typeof" or "continue" or "goto")
                shadow[token.Span.Start] = '_';
        var tree = LuaSyntaxTree.ParseText(new string(shadow), options);
        var error = tree.GetDiagnostics().FirstOrDefault(x => x.Severity == DiagnosticSeverity.Error);
        if (error != null) throw new FormatException("Invalid lowered source: " + error);
        string name;
        do { name = "_wb_" + WraithbyteEngine.String(18); } while (input.Contains(name, StringComparison.Ordinal));
        var numberName = name + "_n";
        var byteList = new List<byte[]>();
        var indices = new Dictionary<string, int>(StringComparer.Ordinal);
        var numbers = new List<string>();
        var numberIndices = new Dictionary<long, int>();
        var output = new StringBuilder(input.Length);
        int position = 0;
        foreach (var node in tree.GetRoot().DescendantNodes().OfType<LiteralExpressionSyntax>()
                     .Where(n => n.IsKind(SyntaxKind.StringLiteralExpression) || n.IsKind(SyntaxKind.NumericalLiteralExpression))
                     .OrderBy(n => n.Span.Start))
        {
            string pool;
            int index;
            if (node.IsKind(SyntaxKind.StringLiteralExpression))
            {
                var bytes = LuaStringCodec.Decode(node.Token.Text);
                var key = Convert.ToBase64String(bytes);
                if (!indices.TryGetValue(key, out index))
                {
                    byteList.Add(bytes);
                    indices.Add(key, index = byteList.Count);
                }
                if (!settings.EncryptStrings)
                {
                    output.Append(input, position, node.Span.Start - position);
                    output.Append(AuthenticatedEncryption.QuoteBytes(bytes));
                    position = node.Span.End;
                    continue;
                }
                pool = name;
            }
            else
            {
                // Keep arithmetic in VM instructions instead of Lua 5.1's constant
                // folder, which otherwise interns -0 and +0 as the same constant.
                double value = Convert.ToDouble(node.Token.Value, CultureInfo.InvariantCulture);
                long bits = BitConverter.DoubleToInt64Bits(value);
                if (!numberIndices.TryGetValue(bits, out index))
                {
                    string literal = double.IsPositiveInfinity(value) ? "1e309" : value.ToString("R", CultureInfo.InvariantCulture);
                    numbers.Add(literal);
                    numberIndices.Add(bits, index = numbers.Count);
                }
                pool = numberName;
            }
            output.Append(input, position, node.Span.Start - position);
            output.Append('(').Append(pool).Append('[').Append(index).Append("])");
            position = node.Span.End;
        }
        output.Append(input, position, input.Length - position);
        var result = new LiteralPoolResult();
        result.TableName = name;
        result.NumericHeader = "local " + numberName + "={" + string.Join(",", numbers) + "};\n";
        var stringHeader = settings.EncryptStrings ? "local " + name + "={" + string.Join(",", byteList.Select(AuthenticatedEncryption.QuoteBytes)) + "};\n" : "";
        result.Prefix = stringHeader + result.NumericHeader;
        settings.Statistics.PooledStringCount = settings.EncryptStrings ? byteList.Count : 0;
        settings.Statistics.PooledNumberCount = numbers.Count;
        return (output.ToString(), result);
    }
}
