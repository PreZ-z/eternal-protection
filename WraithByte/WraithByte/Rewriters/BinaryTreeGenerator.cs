using Loretta.CodeAnalysis.Lua.Syntax;
using System.Collections.Generic;

namespace WraithByte.Rewriters;

public class BinaryTreeEntry
{
    public StatementListSyntax Body;
    public string Enum;
    public int SortEnum;
}

public static class BinaryTreeGenerator
{
    public static StatementListSyntax CreateBinarySearchTree(List<BinaryTreeEntry> nodes, string name = "Enum")
    {
        var sorted = new List<BinaryTreeEntry>(nodes);
        sorted.Sort((a, b) => a.SortEnum.CompareTo(b.SortEnum));
        return SyntaxUtilities.BuildBinarySearchTree(
            sorted,
            0,
            sorted.Count,
            e => e.SortEnum,
            e => e.Body,
            name,
            allowUpperSplit: true);
    }
}
