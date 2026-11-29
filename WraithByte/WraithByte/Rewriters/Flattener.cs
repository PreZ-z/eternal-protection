using Loretta.CodeAnalysis;
using Loretta.CodeAnalysis.Lua;
using Loretta.CodeAnalysis.Lua.Syntax;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using static Loretta.CodeAnalysis.Lua.SyntaxFactory;

namespace WraithByte.Rewriters;

internal class Flattener : LuaSyntaxRewriter
{
    public static readonly SyntaxAnnotation FlattenerSkipAnnotation = new();

    private readonly bool _intensive;
    private static int _created;

    public Flattener(bool intensive = false)
    {
        _intensive = intensive;
    }

    private StatementListSyntax FlattenControlFlow(SyntaxList<StatementSyntax> mainStatements)
    {
        if (_intensive && mainStatements.Count < 3)
            return StatementList(mainStatements);

        var newBody = new List<StatementSyntax>();
        var collectedLocalNames = new List<LocalDeclarationNameSyntax>();
        var seenLocals = new HashSet<string>(StringComparer.Ordinal);

        int chunkStart = 0;
        while (chunkStart < mainStatements.Count)
        {
            // Random chunk size 2-8 — varies per chunk per build
            int chunkSize = Random.Shared.Next(2, 9);
            int chunkLen = Math.Min(chunkSize, mainStatements.Count - chunkStart);
            bool hasBreak = false;
            for (int k = 0; k < chunkLen; k++)
            {
                if (mainStatements[chunkStart + k] is BreakStatementSyntax)
                {
                    hasBreak = true;
                    break;
                }
            }

            if (chunkLen == 1 || hasBreak)
            {
                for (int k = 0; k < chunkLen; k++)
                    newBody.Add(mainStatements[chunkStart + k]);
                chunkStart += chunkLen;
                continue;
            }

            int seq = Interlocked.Increment(ref _created);
            var idSuffix = seq + "_" + Random.Shared.Next(1000, 9999);
            var enumName = $"st_{idSuffix}";
            var entName = $"et_{idSuffix}";
            var biName = $"bi_{idSuffix}";

            var slice = new List<StatementSyntax>(chunkLen);
            for (int k = 0; k < chunkLen; k++)
            {
                var stmt = mainStatements[chunkStart + k];
                slice.Add(stmt);
                switch (stmt)
                {
                    case LocalVariableDeclarationStatementSyntax localVar:
                        foreach (var v in localVar.Names)
                        {
                            if (seenLocals.Add(v.Name))
                                collectedLocalNames.Add(LocalDeclarationName(v.Name));
                        }
                        break;
                    case LocalFunctionDeclarationStatementSyntax localFunc:
                        if (seenLocals.Add(localFunc.Name.Name))
                            collectedLocalNames.Add(LocalDeclarationName(localFunc.Name.Name));
                        break;
                }
            }

            var (keys, decoyKeys, biList, availableSlots) = SyntaxUtilities.GenerateStateMachineLayout(chunkLen);
            var binaryTreeEntries = new List<BinaryTreeEntry>(chunkLen + decoyKeys.Count + 1);

            for (int index = 0; index < chunkLen; index++)
            {
                var stmt = slice[index];
                var modifiedStatements = new List<StatementSyntax>(2)
                {
                    SyntaxUtilities.DelocalizeStatement(stmt, FlattenerSkipAnnotation)
                };

                if (stmt is not ReturnStatementSyntax)
                {
                    var transitionStmt = SyntaxUtilities.BuildTransitionStatement(
                        enumName,
                        entName,
                        biName,
                        keys[index],
                        keys[index + 1],
                        availableSlots[index],
                        biList,
                        decoyKeys).WithAdditionalAnnotations(FlattenerSkipAnnotation);
                    modifiedStatements.Add(transitionStmt);
                }

                binaryTreeEntries.Add(new BinaryTreeEntry
                {
                    Body = StatementList(modifiedStatements),
                    SortEnum = keys[index]
                });
            }

            for (int d = 0; d < decoyKeys.Count; d++)
            {
                int nextTarget = (d + 1 < decoyKeys.Count) ? decoyKeys[d + 1] : keys[chunkLen];
                var decoyAssign = SyntaxUtilities.BuildPairAssignment(
                    enumName,
                    entName,
                    SyntaxUtilities.IntLit(nextTarget),
                    SyntaxUtilities.BuildEntropyExpr(entName, enumName, subtract: false))
                    .WithAdditionalAnnotations(FlattenerSkipAnnotation);

                binaryTreeEntries.Add(new BinaryTreeEntry
                {
                    Body = StatementList(decoyAssign),
                    SortEnum = decoyKeys[d]
                });
            }

            int exitKey = keys[chunkLen];
            binaryTreeEntries.Add(new BinaryTreeEntry
            {
                Body = StatementList(BreakStatement()),
                SortEnum = exitKey
            });

            var binaryTree = BinaryTreeGenerator.CreateBinarySearchTree(binaryTreeEntries, enumName);
            var biDecl = SyntaxUtilities.BuildBiArrayDecl(biName, biList).WithAdditionalAnnotations(FlattenerSkipAnnotation);
            var stateDecl = SyntaxUtilities.BuildStatePairDecl(enumName, entName, keys[0], Random.Shared.Next(100, 4000))
                .WithAdditionalAnnotations(FlattenerSkipAnnotation);

            var repeatUntil = RepeatUntilStatement(
                binaryTree,
                BinaryExpression(SyntaxKind.EqualsExpression, IdentifierName(enumName), Token(SyntaxKind.EqualsEqualsToken), SyntaxUtilities.IntLit(exitKey))
            ).WithAdditionalAnnotations(FlattenerSkipAnnotation);

            newBody.Add(biDecl);
            newBody.Add(stateDecl);
            newBody.Add(repeatUntil);
            chunkStart += chunkLen;
        }

        if (collectedLocalNames.Count > 0)
        {
            for (int i = collectedLocalNames.Count - 1; i > 0; i--)
            {
                int j = Random.Shared.Next(i + 1);
                (collectedLocalNames[i], collectedLocalNames[j]) = (collectedLocalNames[j], collectedLocalNames[i]);
            }

            newBody.Insert(0, LocalVariableDeclarationStatement(
                SeparatedList(collectedLocalNames)).WithAdditionalAnnotations(FlattenerSkipAnnotation));
        }

        return StatementList(newBody).WithAdditionalAnnotations(FlattenerSkipAnnotation);
    }

    public override SyntaxNode VisitGenericForStatement(GenericForStatementSyntax node)
    {
        int id = Interlocked.Increment(ref _created);
        var updated = VisitList(node.Body.Statements);
        return SyntaxUtilities.BuildGenericForLowering(node, StatementList(updated), id);
    }

    public override SyntaxNode VisitCompilationUnit(CompilationUnitSyntax node)
    {
        var updated = VisitList(node.Statements.Statements);
        return node.Update(StatementList(FlattenControlFlow(updated).Statements), node.EndOfFileToken);
    }

    public override SyntaxNode VisitStatementList(StatementListSyntax node)
    {
        var updated = VisitList(node.Statements);
        if (node.Parent is DoStatementSyntax)
            return node.Update(updated);

        return node.Update(FlattenControlFlow(updated).Statements);
    }

    public override SyntaxNode VisitLocalFunctionDeclarationStatement(LocalFunctionDeclarationStatementSyntax node)
    {
        if (node.Name.Name is "InstantiateChunk" || node.HasAnnotation(FlattenerSkipAnnotation))
            return node.WithAdditionalAnnotations(FlattenerSkipAnnotation, GenericFlattener.FlattenerSkipAnnotation);

        return LocalFunctionDeclarationStatement(node.Name, node.Parameters,
            FlattenControlFlow(VisitList(node.Body.Statements)));
    }

    public override SyntaxNode VisitFunctionDeclarationStatement(FunctionDeclarationStatementSyntax node)
    {
        if (node.HasAnnotation(FlattenerSkipAnnotation))
            return node;

        var updated = VisitList(node.Body.Statements);
        return FunctionDeclarationStatement(node.Name, node.Parameters, FlattenControlFlow(updated));
    }

    public override SyntaxNode VisitAnonymousFunctionExpression(AnonymousFunctionExpressionSyntax node)
    {
        if (node.HasAnnotation(FlattenerSkipAnnotation))
            return node;

        return AnonymousFunctionExpression(node.Parameters, FlattenControlFlow(VisitList(node.Body.Statements)));
    }

    public override SyntaxNode VisitNumericForStatement(NumericForStatementSyntax node)
    {
        return node.WithBody(FlattenControlFlow(VisitList(node.Body.Statements)));
    }
}
