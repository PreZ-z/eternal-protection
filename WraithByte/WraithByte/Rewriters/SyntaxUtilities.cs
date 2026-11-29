using Loretta.CodeAnalysis;
using Loretta.CodeAnalysis.Lua;
using Loretta.CodeAnalysis.Lua.Syntax;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using static Loretta.CodeAnalysis.Lua.SyntaxFactory;

namespace WraithByte.Rewriters;

public static class SyntaxUtilities
{
    private static readonly int[] ModuliPrimes =
    {
        17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127
    };

    public static SyntaxTree ToSyntaxTree(this string source)
    {
        var syntaxTree = LuaSyntaxTree.ParseText(source, LuaParseOptions.Default);

        var diagnostics = syntaxTree.GetDiagnostics();

        if (diagnostics.FirstOrDefault(diagnostic => diagnostic.Severity == DiagnosticSeverity.Error) is
            { } syntaxError)
            throw new Exception($"[{syntaxError.Location}] {syntaxError.GetMessage()}");

        return syntaxTree;
    }

    private static readonly ConditionalWeakTable<string, SyntaxNode> SyntaxNodeCache = new();

    public enum CacheKind
    {
        ExpressionKind,
        StatementKind,
        StatementListKind
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static SyntaxNode GetCachedNodeFor(string toParse, CacheKind cacheKind)
    {
        if (SyntaxNodeCache.TryGetValue(toParse, out var cachedParsed))
            return cachedParsed;

        SyntaxNode parsed = cacheKind switch
        {
            CacheKind.ExpressionKind => SyntaxFactory.ParseExpression(toParse),
            CacheKind.StatementKind => SyntaxFactory.ParseStatement(toParse),
            CacheKind.StatementListKind => SyntaxFactory.ParseCompilationUnit(toParse).Statements,
            _ => SyntaxFactory.ParseExpression(toParse)
        };

        if (parsed.GetDiagnostics().FirstOrDefault(diagnostic => diagnostic.Severity == DiagnosticSeverity.Error) is { })
            throw new Exception($"Syntax Error On: {toParse} ");

        SyntaxNodeCache.Add(toParse, parsed);
        return parsed;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static StatementSyntax ParseStatement(string toParse)
    {
        if (SyntaxNodeCache.TryGetValue(toParse, out var cachedParsed))
            return (StatementSyntax)cachedParsed;

        var parsed = SyntaxFactory.ParseStatement(toParse);

        if (parsed.GetDiagnostics().FirstOrDefault(diagnostic => diagnostic.Severity == DiagnosticSeverity.Error) is { })
            throw new Exception($"Syntax Error On: {toParse} ");

        SyntaxNodeCache.Add(toParse, parsed);
        return parsed;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static ExpressionSyntax ParseExpression(string toParse)
    {
        if (SyntaxNodeCache.TryGetValue(toParse, out var cachedParsed))
            return (ExpressionSyntax)cachedParsed;

        var parsed = SyntaxFactory.ParseExpression(toParse);

        if (parsed.GetDiagnostics().FirstOrDefault(diagnostic => diagnostic.Severity == DiagnosticSeverity.Error) is { })
            throw new Exception($"Syntax Error On: {toParse} ");

        SyntaxNodeCache.Add(toParse, parsed);
        return parsed;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ExpressionSyntax IntLit(int value)
    {
        if (value >= 0)
            return LiteralExpression(SyntaxKind.NumericalLiteralExpression, Literal((double)value));

        return UnaryExpression(
            SyntaxKind.UnaryMinusExpression,
            Token(SyntaxKind.MinusToken),
            LiteralExpression(SyntaxKind.NumericalLiteralExpression, Literal(-(double)value)));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ExpressionSyntax ParenBin(SyntaxKind kind, ExpressionSyntax left, SyntaxKind opToken, ExpressionSyntax right) =>
        ParenthesizedExpression(BinaryExpression(kind, left, Token(opToken), right));

    public static List<string> CollectLocalVariables(SyntaxList<StatementSyntax> statements)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var usedVariables = new List<string>();

        foreach (var statement in statements)
        {
            switch (statement)
            {
                case LocalVariableDeclarationStatementSyntax localVar:
                    foreach (var variable in localVar.Names)
                    {
                        if (seen.Add(variable.Name))
                            usedVariables.Add(variable.Name);
                    }
                    break;

                case LocalFunctionDeclarationStatementSyntax localFunc:
                    if (seen.Add(localFunc.Name.Name))
                        usedVariables.Add(localFunc.Name.Name);
                    break;
            }
        }

        return usedVariables;
    }

    public static StatementSyntax DelocalizeStatement(StatementSyntax statement, SyntaxAnnotation? extraFunctionSkip = null)
    {
        switch (statement)
        {
            case LocalVariableDeclarationStatementSyntax localVar:
                {
                    var names = new List<PrefixExpressionSyntax>(localVar.Names.Count);
                    foreach (var name in localVar.Names)
                        names.Add(IdentifierName(name.Name));

                    return AssignmentStatement(
                        SeparatedList(names),
                        localVar.EqualsValues ??
                        EqualsValuesClause(
                            SingletonSeparatedList<ExpressionSyntax>(LiteralExpression(SyntaxKind.NilLiteralExpression))));
                }
            case LocalFunctionDeclarationStatementSyntax localFunc:
                {
                    var anon = AnonymousFunctionExpression(
                        localFunc.TypeParameterList,
                        localFunc.Parameters,
                        localFunc.TypeBinding,
                        localFunc.Body);
                    if (extraFunctionSkip != null && localFunc.HasAnnotation(extraFunctionSkip))
                        anon = anon.WithAdditionalAnnotations(extraFunctionSkip, GenericFlattener.FlattenerSkipAnnotation);

                    return AssignmentStatement(
                        SingletonSeparatedList<PrefixExpressionSyntax>(IdentifierName(localFunc.Name.Name)),
                        SingletonSeparatedList<ExpressionSyntax>(anon));
                }
        }

        return statement;
    }

    public static ExpressionSyntax BuildBinaryTreeCondition(string varName, int thresh1, int thresh2, bool flipUpper)
    {
        var id = IdentifierName(varName);
        if (!flipUpper)
        {
            return Random.Shared.Next(4) switch
            {
                0 => BinaryExpression(SyntaxKind.LessThanOrEqualExpression, id, Token(SyntaxKind.LessThanEqualsToken), IntLit(thresh1)),
                1 => ParenBin(
                    SyntaxKind.LogicalAndExpression,
                    BinaryExpression(SyntaxKind.LessThanOrEqualExpression, id, Token(SyntaxKind.LessThanEqualsToken), IntLit(thresh1)),
                    SyntaxKind.AndKeyword,
                    ParenBin(
                        SyntaxKind.EqualsExpression,
                        ParenBin(SyntaxKind.MultiplyExpression, id, SyntaxKind.StarToken, IntLit(0)),
                        SyntaxKind.EqualsEqualsToken,
                        IntLit(0))),
                2 => BinaryExpression(SyntaxKind.LessThanExpression, id, Token(SyntaxKind.LessThanToken), IntLit(thresh1 + 1)),
                _ => UnaryExpression(
                    SyntaxKind.LogicalNotExpression,
                    Token(SyntaxKind.NotKeyword),
                    ParenBin(SyntaxKind.GreaterThanExpression, id, SyntaxKind.GreaterThanToken, IntLit(thresh1)))
            };
        }

        return Random.Shared.Next(4) switch
        {
            0 => BinaryExpression(SyntaxKind.GreaterThanOrEqualExpression, id, Token(SyntaxKind.GreaterThanEqualsToken), IntLit(thresh2)),
            1 => ParenBin(
                SyntaxKind.LogicalAndExpression,
                BinaryExpression(SyntaxKind.GreaterThanOrEqualExpression, id, Token(SyntaxKind.GreaterThanEqualsToken), IntLit(thresh2)),
                SyntaxKind.AndKeyword,
                ParenBin(
                    SyntaxKind.EqualsExpression,
                    ParenBin(SyntaxKind.MultiplyExpression, id, SyntaxKind.StarToken, IntLit(0)),
                    SyntaxKind.EqualsEqualsToken,
                    IntLit(0))),
            2 => BinaryExpression(SyntaxKind.GreaterThanExpression, id, Token(SyntaxKind.GreaterThanToken), IntLit(thresh2 - 1)),
            _ => UnaryExpression(
                SyntaxKind.LogicalNotExpression,
                Token(SyntaxKind.NotKeyword),
                ParenBin(SyntaxKind.LessThanExpression, id, SyntaxKind.LessThanToken, IntLit(thresh2)))
        };
    }

    public static StatementListSyntax BuildTwoNodeBranch(string varName, int key0, StatementListSyntax body0, int key1, StatementListSyntax body1)
    {
        var id = IdentifierName(varName);
        ExpressionSyntax cond;
        bool swap = false;

        switch (Random.Shared.Next(8))
        {
            case 0:
                cond = BinaryExpression(SyntaxKind.GreaterThanExpression, id, Token(SyntaxKind.GreaterThanToken), IntLit(key0));
                swap = true;
                break;
            case 1:
                cond = BinaryExpression(SyntaxKind.EqualsExpression, id, Token(SyntaxKind.EqualsEqualsToken), IntLit(key0));
                break;
            case 2:
                cond = BinaryExpression(SyntaxKind.LessThanExpression, id, Token(SyntaxKind.LessThanToken), IntLit(key1));
                break;
            case 3:
                cond = BinaryExpression(SyntaxKind.NotEqualsExpression, id, Token(SyntaxKind.TildeEqualsToken), IntLit(key1));
                break;
            case 4:
                cond = BinaryExpression(SyntaxKind.NotEqualsExpression, IntLit(key1), Token(SyntaxKind.TildeEqualsToken), id);
                break;
            case 5:
                cond = BinaryExpression(SyntaxKind.EqualsExpression, IntLit(key0), Token(SyntaxKind.EqualsEqualsToken), id);
                break;
            case 6:
                cond = BinaryExpression(SyntaxKind.LessThanExpression, IntLit(key0), Token(SyntaxKind.LessThanToken), id);
                swap = true;
                break;
            default:
                cond = BinaryExpression(SyntaxKind.GreaterThanExpression, IntLit(key1), Token(SyntaxKind.GreaterThanToken), id);
                break;
        }

        return StatementList(IfStatement(
            cond,
            swap ? body1 : body0,
            new SyntaxList<ElseIfClauseSyntax>(),
            ElseClause(swap ? body0 : body1)));
    }

    public static StatementListSyntax BuildBinarySearchTree<T>(
        List<T> sortedItems,
        int start,
        int count,
        Func<T, int> getEnum,
        Func<T, StatementListSyntax> getBody,
        string varName,
        bool allowUpperSplit)
    {
        if (count == 1)
            return getBody(sortedItems[start]);

        if (count == 2)
        {
            return BuildTwoNodeBranch(
                varName,
                getEnum(sortedItems[start]), getBody(sortedItems[start]),
                getEnum(sortedItems[start + 1]), getBody(sortedItems[start + 1]));
        }

        int leftCount = count / 2;
        int rightCount = count - leftCount;
        int thresh1 = getEnum(sortedItems[start + leftCount - 1]);
        int thresh2 = getEnum(sortedItems[start + leftCount]);
        bool flipUpper = allowUpperSplit && Random.Shared.Next(2) == 1;

        var cond = BuildBinaryTreeCondition(varName, thresh1, thresh2, flipUpper);
        var leftTree = BuildBinarySearchTree(sortedItems, start, leftCount, getEnum, getBody, varName, allowUpperSplit);
        var rightTree = BuildBinarySearchTree(sortedItems, start + leftCount, rightCount, getEnum, getBody, varName, allowUpperSplit);

        return StatementList(IfStatement(
            cond,
            flipUpper ? rightTree : leftTree,
            new SyntaxList<ElseIfClauseSyntax>(),
            ElseClause(flipUpper ? leftTree : rightTree)));
    }

    public static LocalVariableDeclarationStatementSyntax BuildBiArrayDecl(string biName, int[] biList)
    {
        var fields = new TableFieldSyntax[biList.Length];
        for (int i = 0; i < biList.Length; i++)
            fields[i] = UnkeyedTableField(IntLit(biList[i]));

        return LocalVariableDeclarationStatement(
            SingletonSeparatedList(LocalDeclarationName(biName)),
            EqualsValuesClause(SingletonSeparatedList<ExpressionSyntax>(
                TableConstructorExpression(SeparatedList(fields)))));
    }

    public static LocalVariableDeclarationStatementSyntax BuildStatePairDecl(string enumName, string entName, int initialKey, int initialEnt) =>
        LocalVariableDeclarationStatement(
            SeparatedList(new[] { LocalDeclarationName(enumName), LocalDeclarationName(entName) }),
            EqualsValuesClause(SeparatedList(new[] { IntLit(initialKey), IntLit(initialEnt) })));

    public static AssignmentStatementSyntax BuildPairAssignment(string enumName, string entName, ExpressionSyntax enumRhs, ExpressionSyntax entRhs) =>
        AssignmentStatement(
            SeparatedList<PrefixExpressionSyntax>(new[] { IdentifierName(enumName), IdentifierName(entName) }),
            EqualsValuesClause(SeparatedList(new[] { enumRhs, entRhs })));

    public static ExpressionSyntax BuildEntropyExpr(string entName, string enumName, bool subtract) =>
        ParenBin(
            SyntaxKind.ModuloExpression,
            ParenBin(
                subtract ? SyntaxKind.SubtractExpression : SyntaxKind.AddExpression,
                IdentifierName(entName),
                subtract ? SyntaxKind.MinusToken : SyntaxKind.PlusToken,
                IdentifierName(enumName)),
            SyntaxKind.PercentToken,
            IntLit(4096));

    public static StatementSyntax BuildTransitionStatement(
        string enumName,
        string entName,
        string biName,
        int curKey,
        int nextKey,
        int slot,
        int[] biList,
        IReadOnlyList<int> decoyKeys)
    {
        int modulus = ModuliPrimes[Random.Shared.Next(ModuliPrimes.Length)];
        int remainder = curKey % modulus;
        int mode = Random.Shared.Next(3);

        var modExpr = ParenBin(SyntaxKind.ModuloExpression, IdentifierName(enumName), SyntaxKind.PercentToken, IntLit(modulus));
        var biAccess = ElementAccessExpression(IdentifierName(biName), IntLit(slot));

        ExpressionSyntax coreExpr;
        if (mode == 0)
        {
            biList[slot - 1] = remainder - nextKey;
            coreExpr = BinaryExpression(SyntaxKind.SubtractExpression, modExpr, Token(SyntaxKind.MinusToken), biAccess);
        }
        else if (mode == 1)
        {
            biList[slot - 1] = nextKey - remainder;
            coreExpr = BinaryExpression(SyntaxKind.AddExpression, modExpr, Token(SyntaxKind.PlusToken), biAccess);
        }
        else
        {
            biList[slot - 1] = nextKey + remainder;
            coreExpr = BinaryExpression(SyntaxKind.SubtractExpression, biAccess, Token(SyntaxKind.MinusToken), modExpr);
        }

        ExpressionSyntax nextExpr = Random.Shared.Next(5) switch
        {
            // (entName * 2) % 2 == 0 always → adds 0
            0 => BinaryExpression(
                SyntaxKind.AddExpression,
                coreExpr,
                Token(SyntaxKind.PlusToken),
                ParenBin(
                    SyntaxKind.ModuloExpression,
                    ParenBin(SyntaxKind.MultiplyExpression, IdentifierName(entName), SyntaxKind.StarToken, IntLit(2)),
                    SyntaxKind.PercentToken,
                    IntLit(2))),
            // entName - entName == 0 always → adds 0
            1 => BinaryExpression(
                SyntaxKind.AddExpression,
                coreExpr,
                Token(SyntaxKind.PlusToken),
                ParenBin(SyntaxKind.SubtractExpression, IdentifierName(entName), SyntaxKind.MinusToken, IdentifierName(entName))),
            // plain core
            2 => coreExpr,
            // entName * 0 == 0 always → adds 0
            3 => BinaryExpression(
                SyntaxKind.AddExpression,
                coreExpr,
                Token(SyntaxKind.PlusToken),
                ParenBin(SyntaxKind.MultiplyExpression, IdentifierName(entName), SyntaxKind.StarToken, IntLit(0))),
            // (enumName % 1) == 0 always → adds 0
            _ => BinaryExpression(
                SyntaxKind.SubtractExpression,
                coreExpr,
                Token(SyntaxKind.MinusToken),
                ParenBin(SyntaxKind.ModuloExpression, IdentifierName(enumName), SyntaxKind.PercentToken, IntLit(1)))
        };

        var mainAssign = BuildPairAssignment(enumName, entName, nextExpr, BuildEntropyExpr(entName, enumName, subtract: false));
        if (Random.Shared.Next(2) != 0)
            return mainAssign;

        int targetDecoyKey = decoyKeys[Random.Shared.Next(decoyKeys.Count)];
        var enumId = IdentifierName(enumName);
        ExpressionSyntax lhsModulo = Random.Shared.Next(7) switch
        {
            // (n²+n) % 2 → n(n+1) always even
            0 => ParenBin(
                SyntaxKind.ModuloExpression,
                ParenBin(
                    SyntaxKind.AddExpression,
                    BinaryExpression(SyntaxKind.MultiplyExpression, enumId, Token(SyntaxKind.StarToken), enumId),
                    SyntaxKind.PlusToken,
                    enumId),
                SyntaxKind.PercentToken,
                IntLit(2)),
            // (n²-n) % 2 → n(n-1) always even
            1 => ParenBin(
                SyntaxKind.ModuloExpression,
                ParenBin(
                    SyntaxKind.SubtractExpression,
                    BinaryExpression(SyntaxKind.MultiplyExpression, enumId, Token(SyntaxKind.StarToken), enumId),
                    SyntaxKind.MinusToken,
                    enumId),
                SyntaxKind.PercentToken,
                IntLit(2)),
            // n*(n+1) % 2 → consecutive product always even
            2 => ParenBin(
                SyntaxKind.ModuloExpression,
                ParenBin(
                    SyntaxKind.MultiplyExpression,
                    enumId,
                    SyntaxKind.StarToken,
                    ParenBin(SyntaxKind.AddExpression, enumId, SyntaxKind.PlusToken, IntLit(1))),
                SyntaxKind.PercentToken,
                IntLit(2)),
            // n*4 % 2 → always even
            3 => ParenBin(
                SyntaxKind.ModuloExpression,
                ParenBin(SyntaxKind.MultiplyExpression, enumId, SyntaxKind.StarToken, IntLit(4)),
                SyntaxKind.PercentToken,
                IntLit(2)),
            // n*6 % 3 → always divisible by 3
            4 => ParenBin(
                SyntaxKind.ModuloExpression,
                ParenBin(SyntaxKind.MultiplyExpression, enumId, SyntaxKind.StarToken, IntLit(6)),
                SyntaxKind.PercentToken,
                IntLit(3)),
            // (n³-n) % 3 → Fermat: n³≡n (mod 3) always
            5 => ParenBin(
                SyntaxKind.ModuloExpression,
                ParenBin(
                    SyntaxKind.SubtractExpression,
                    ParenBin(
                        SyntaxKind.MultiplyExpression,
                        ParenBin(SyntaxKind.MultiplyExpression, enumId, SyntaxKind.StarToken, enumId),
                        SyntaxKind.StarToken,
                        enumId),
                    SyntaxKind.MinusToken,
                    enumId),
                SyntaxKind.PercentToken,
                IntLit(3)),
            // n*2 % 2 → always 0
            _ => ParenBin(
                SyntaxKind.ModuloExpression,
                ParenBin(SyntaxKind.MultiplyExpression, enumId, SyntaxKind.StarToken, IntLit(2)),
                SyntaxKind.PercentToken,
                IntLit(2))
        };
        var predicate = ParenBin(SyntaxKind.EqualsExpression, lhsModulo, SyntaxKind.EqualsEqualsToken, IntLit(0));
        var decoyAssign = BuildPairAssignment(enumName, entName, IntLit(targetDecoyKey), BuildEntropyExpr(entName, enumName, subtract: true));

        return IfStatement(
            predicate,
            StatementList(mainAssign),
            new SyntaxList<ElseIfClauseSyntax>(),
            ElseClause(StatementList(decoyAssign)));
    }

    public static DoStatementSyntax BuildGenericForLowering(GenericForStatementSyntax node, StatementListSyntax body, int id)
    {
        string iterName = $"iterator_{id}";
        string tblName = $"tableToIterate_{id}";
        string firstVar = node.Identifiers[0].Name;

        var declNames = new List<LocalDeclarationNameSyntax>(node.Identifiers.Count + 2)
        {
            LocalDeclarationName(iterName),
            LocalDeclarationName(tblName)
        };
        var assignTargets = new List<PrefixExpressionSyntax>(node.Identifiers.Count);
        foreach (var ident in node.Identifiers)
        {
            declNames.Add(LocalDeclarationName(ident.Name));
            assignTargets.Add(IdentifierName(ident.Name));
        }

        var localDecl = LocalVariableDeclarationStatement(
            SeparatedList(declNames),
            EqualsValuesClause(node.Expressions));

        var iterCall = FunctionCallExpression(
            IdentifierName(iterName),
            ExpressionListFunctionArgument(SeparatedList<ExpressionSyntax>(new[]
            {
                IdentifierName(tblName),
                IdentifierName(firstVar)
            })));

        var stepAssign = AssignmentStatement(
            SeparatedList(assignTargets),
            EqualsValuesClause(SingletonSeparatedList<ExpressionSyntax>(iterCall)));

        var breakCheck = IfStatement(
            UnaryExpression(SyntaxKind.LogicalNotExpression, Token(SyntaxKind.NotKeyword), IdentifierName(firstVar)),
            StatementList(BreakStatement()));

        var whileStmts = new SyntaxList<StatementSyntax>(new StatementSyntax[] { stepAssign, breakCheck })
            .AddRange(body.Statements);

        var whileStmt = WhileStatement(
            LiteralExpression(SyntaxKind.TrueLiteralExpression),
            StatementList(whileStmts));

        return DoStatement(StatementList(localDecl, whileStmt));
    }

    public static (List<int> Keys, List<int> DecoyKeys, int[] BiList, int[] AvailableSlots) GenerateStateMachineLayout(int statementCount)
    {
        var usedKeys = new HashSet<int>();
        var keys = new List<int>(statementCount + 1);
        for (int i = 0; i < statementCount + 1; i++)
        {
            int key;
            do
            {
                key = Random.Shared.Next(1000, 90000);
            } while (!usedKeys.Add(key));
            keys.Add(key);
        }

        int decoyCount = Math.Max(1, statementCount / 3);
        var decoyKeys = new List<int>(decoyCount);
        for (int d = 0; d < decoyCount; d++)
        {
            int dKey;
            do
            {
                dKey = Random.Shared.Next(1000, 90000);
            } while (!usedKeys.Add(dKey));
            decoyKeys.Add(dKey);
        }

        int biSize = Math.Max(statementCount * 2 + 5, 20);
        var biList = new int[biSize];
        for (int i = 0; i < biSize; i++)
            biList[i] = Random.Shared.Next(-80000, 80000);

        var availableSlots = new int[biSize];
        for (int i = 0; i < biSize; i++)
            availableSlots[i] = i + 1;
        for (int i = biSize - 1; i > 0; i--)
        {
            int j = Random.Shared.Next(i + 1);
            (availableSlots[i], availableSlots[j]) = (availableSlots[j], availableSlots[i]);
        }

        return (keys, decoyKeys, biList, availableSlots);
    }
}
