using Loretta.CodeAnalysis;
using Loretta.CodeAnalysis.Lua;
using Loretta.CodeAnalysis.Lua.Syntax;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading;
using static Loretta.CodeAnalysis.Lua.SyntaxFactory;

namespace WraithByte.Rewriters;

public static class GenericFlattener
{
    private static int _created;
    public static readonly SyntaxAnnotation FlattenerSkipAnnotation = new();

    private static StatementListSyntax CreateBinarySearchTree(List<(int Enum, StatementListSyntax Body)> cut, string name)
    {
        cut.Sort((a, b) => a.Enum.CompareTo(b.Enum));
        return SyntaxUtilities.BuildBinarySearchTree(
            cut,
            0,
            cut.Count,
            x => x.Enum,
            x => x.Body,
            name,
            allowUpperSplit: false);
    }

    private static StatementListSyntax CreateStepCFlow(SyntaxList<StatementSyntax> statementsOrder)
    {
        if (statementsOrder.Count < 2)
            return StatementList(statementsOrder);

        foreach (var s in statementsOrder)
        {
            if (s is BreakStatementSyntax)
                return StatementList(statementsOrder);
        }

        int seq = Interlocked.Increment(ref _created);
        var idSuffix = seq + "_" + Random.Shared.Next(1000, 9999);
        var stepName = "st_" + idSuffix;
        var entName = "et_" + idSuffix;
        var biName = "bi_" + idSuffix;

        var variables = SyntaxUtilities.CollectLocalVariables(statementsOrder);
        var (keys, decoyKeys, biList, availableSlots) = SyntaxUtilities.GenerateStateMachineLayout(statementsOrder.Count);
        var informationList = new List<(int Enum, StatementListSyntax Body)>(statementsOrder.Count + decoyKeys.Count + 1);

        for (int index = 0; index < statementsOrder.Count; index++)
        {
            var statement = statementsOrder[index];
            var stmtList = new List<StatementSyntax>(2)
            {
                SyntaxUtilities.DelocalizeStatement(statement)
            };

            if (statement is not ReturnStatementSyntax)
            {
                stmtList.Add(SyntaxUtilities.BuildTransitionStatement(
                    stepName,
                    entName,
                    biName,
                    keys[index],
                    keys[index + 1],
                    availableSlots[index],
                    biList,
                    decoyKeys));
            }

            informationList.Add((keys[index], StatementList(stmtList)));
        }

        for (int d = 0; d < decoyKeys.Count; d++)
        {
            int nextTarget = (d + 1 < decoyKeys.Count) ? decoyKeys[d + 1] : keys[statementsOrder.Count];
            var decoyAssign = SyntaxUtilities.BuildPairAssignment(
                stepName,
                entName,
                SyntaxUtilities.IntLit(nextTarget),
                SyntaxUtilities.BuildEntropyExpr(entName, stepName, subtract: false));
            informationList.Add((decoyKeys[d], StatementList(decoyAssign)));
        }

        int exitKey = keys[statementsOrder.Count];
        informationList.Add((exitKey, StatementList(BreakStatement())));

        var cflow = CreateBinarySearchTree(informationList, stepName);
        var biDecl = SyntaxUtilities.BuildBiArrayDecl(biName, biList);
        var stateDecl = SyntaxUtilities.BuildStatePairDecl(stepName, entName, keys[0], Random.Shared.Next(100, 4000));

        var repeatUntil = RepeatUntilStatement(
            cflow,
            BinaryExpression(SyntaxKind.EqualsExpression, IdentifierName(stepName), Token(SyntaxKind.EqualsEqualsToken), SyntaxUtilities.IntLit(exitKey)));

        var resultStatements = new List<StatementSyntax>(4) { biDecl };
        if (variables.Count > 0)
        {
            var localNames = new List<LocalDeclarationNameSyntax>(variables.Count);
            foreach (var v in variables)
                localNames.Add(LocalDeclarationName(v));
            resultStatements.Add(LocalVariableDeclarationStatement(SeparatedList(localNames)));
        }

        resultStatements.Add(stateDecl);
        resultStatements.Add(repeatUntil);

        return StatementList(resultStatements);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static LocalFunctionDeclarationStatementSyntax CreateFunctionFromBody(LocalFunctionDeclarationStatementSyntax node, SyntaxList<StatementSyntax> body) =>
        node.Update(node.LocalKeyword, node.FunctionKeyword, node.Name, node.TypeParameterList, node.Parameters, node.TypeBinding, StatementList(body), node.EndKeyword, default);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static FunctionDeclarationStatementSyntax CreateFunctionFromBody(FunctionDeclarationStatementSyntax node, SyntaxList<StatementSyntax> body) =>
        node.Update(node.FunctionKeyword, node.Name, node.TypeParameterList, node.Parameters, node.TypeBinding, StatementList(body), node.EndKeyword, default);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static AnonymousFunctionExpressionSyntax CreateFunctionFromBody(AnonymousFunctionExpressionSyntax node, SyntaxList<StatementSyntax> body) =>
        node.Update(node.FunctionKeyword, node.TypeParameterList, node.Parameters, node.TypeBinding, StatementList(body), node.EndKeyword);

    private class CFlowRewriter : LuaSyntaxRewriter
    {
        private int _forId;

        public override SyntaxNode VisitBinaryExpression(BinaryExpressionSyntax node)
        {
            var left = (ExpressionSyntax)Visit(node.Left);
            var right = (ExpressionSyntax)Visit(node.Right);
            var operatorToken = node.OperatorToken;
            var gr = Random.Shared.Next(2) == 0;

            if (Random.Shared.Next(2) == 1)
            {
                node = node.Update(left, operatorToken, right);
                return Random.Shared.Next(2) == 0 ? node : ParenthesizedExpression(node);
            }

            switch (operatorToken.Kind())
            {
                case SyntaxKind.EqualsEqualsToken:
                    node = node.Update(left, Token(SyntaxKind.TildeEqualsToken), right);
                    return UnaryExpression(SyntaxKind.LogicalNotExpression, Token(SyntaxKind.NotKeyword), ParenthesizedExpression(node));

                case SyntaxKind.TildeEqualsToken:
                    node = node.Update(left, Token(SyntaxKind.EqualsEqualsToken), right);
                    return UnaryExpression(SyntaxKind.LogicalNotExpression, Token(SyntaxKind.NotKeyword), ParenthesizedExpression(node));

                case SyntaxKind.GreaterThanEqualsToken:
                    {
                        var start = BinaryExpression(SyntaxKind.GreaterThanExpression, left, Token(SyntaxKind.GreaterThanToken), right);
                        var end = BinaryExpression(SyntaxKind.EqualsExpression, left, Token(SyntaxKind.EqualsEqualsToken), right);
                        node = BinaryExpression(SyntaxKind.ExclusiveOrExpression, gr ? start : end, Token(SyntaxKind.OrKeyword), gr ? end : start);
                        return ParenthesizedExpression(node);
                    }

                case SyntaxKind.LessThanEqualsToken:
                    {
                        var start = BinaryExpression(SyntaxKind.LessThanExpression, left, Token(SyntaxKind.LessThanToken), right);
                        var end = BinaryExpression(SyntaxKind.EqualsExpression, left, Token(SyntaxKind.EqualsEqualsToken), right);
                        node = BinaryExpression(SyntaxKind.ExclusiveOrExpression, gr ? start : end, Token(SyntaxKind.OrKeyword), gr ? end : start);
                        return ParenthesizedExpression(node);
                    }
            }

            node = node.Update(left, operatorToken, right);
            return Random.Shared.Next(2) == 0 ? node : ParenthesizedExpression(node);
        }

        public override SyntaxNode VisitTableConstructorExpression(TableConstructorExpressionSyntax node)
        {
            if (node.Fields.Count <= 0)
                return node;

            var lastField = node.Fields[^1];
            foreach (var p in node.Fields)
            {
                if (p is ExpressionKeyedTableFieldSyntax or IdentifierKeyedTableFieldSyntax)
                    return node;
            }

            if (lastField is UnkeyedTableFieldSyntax { Value: FunctionCallExpressionSyntax or MethodCallExpressionSyntax or VarArgExpressionSyntax })
                return node;

            int nilCount = Random.Shared.Next(1, 5);
            var nilFields = new TableFieldSyntax[nilCount];
            for (int i = 0; i < nilCount; i++)
                nilFields[i] = UnkeyedTableField(LiteralExpression(SyntaxKind.NilLiteralExpression));

            return node.AddFields(nilFields);
        }

        public override SyntaxNode VisitStatementList(StatementListSyntax node)
        {
            var updated = VisitList(node.Statements);
            if (updated.Count >= 7)
                return node.Update(CreateStepCFlow(updated).Statements);

            return node.Update(updated);
        }

        public override SyntaxNode VisitGenericForStatement(GenericForStatementSyntax node)
        {
            int id = Interlocked.Increment(ref _forId);
            var updated = VisitList(node.Body.Statements);
            return SyntaxUtilities.BuildGenericForLowering(node, StatementList(updated), id);
        }

        public override SyntaxNode VisitLocalFunctionDeclarationStatement(LocalFunctionDeclarationStatementSyntax node)
        {
            if (node.Name.Name is "InstantiateChunk" || node.HasAnnotation(FlattenerSkipAnnotation))
                return node;

            var updated = VisitList(node.Body.Statements);
            return CreateFunctionFromBody(node, CreateStepCFlow(updated).Statements);
        }

        public override SyntaxNode VisitFunctionDeclarationStatement(FunctionDeclarationStatementSyntax node)
        {
            if (node.HasAnnotation(FlattenerSkipAnnotation))
                return node;

            var updated = VisitList(node.Body.Statements);
            return CreateFunctionFromBody(node, CreateStepCFlow(updated).Statements);
        }

        public override SyntaxNode VisitAnonymousFunctionExpression(AnonymousFunctionExpressionSyntax node)
        {
            if (node.HasAnnotation(FlattenerSkipAnnotation))
                return node;

            var updated = VisitList(node.Body.Statements);
            return CreateFunctionFromBody(node, CreateStepCFlow(updated).Statements);
        }
    }

    public static SyntaxNode CreateMainFlow(SyntaxNode node) => new CFlowRewriter().Visit(node);
}
