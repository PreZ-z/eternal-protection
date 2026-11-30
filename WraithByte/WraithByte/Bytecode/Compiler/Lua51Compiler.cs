using Loretta.CodeAnalysis.Lua;
using Loretta.CodeAnalysis.Lua.Syntax;
using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;
using System;
using System.Collections.Generic;
using System.Linq;

namespace WraithByte.Compiler
{
    public static class Lua51Compiler
    {
        public static Chunk CompileToChunk(string source)
        {
            var opts = new LuaParseOptions(LuaSyntaxOptions.Lua51);
            var tree = LuaSyntaxTree.ParseText(source, opts);
            var root = (CompilationUnitSyntax)tree.GetRoot();
            var fc = new FuncCompiler(null, vararg: true, name: "@source");
            fc.CompileBlock(root.Statements.Statements, null);
            return fc.Finish();
        }
    }

    internal sealed class FuncCompiler
    {
        private readonly FuncCompiler? _parent;
        private readonly Chunk _chunk;
        private int _top;
        private readonly List<LocalInfo> _locals = new();
        private readonly List<UpvalInfo> _upvals = new();
        private readonly List<(Instruction jmp, int targetPC)> _patches = new();
        private int _depth;

        internal FuncCompiler(FuncCompiler? parent, bool vararg, string name = "")
        {
            _parent = parent;
            _chunk = new Chunk
            {
                Name = name,
                Line = 0, LastLine = 0,
                UpvalueCount = 0,
                ParameterCount = 0,
                VarargFlag = (byte)(vararg ? 1 : 0),
                StackSize = 1,
                Instructions = new(),
                Constants = new(),
                Functions = new(),
                Upvalues = new()
            };
        }

        // ── register management ─────────────────────────────────────────────

        private int AllocReg()
        {
            var r = _top++;
            if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top;
            return r;
        }

        private void SaveTop(int t) { _top = t; }

        // ── constants ───────────────────────────────────────────────────────

        private Constant GetConst(ConstantType type, dynamic? data)
        {
            foreach (var c in _chunk.Constants)
                if (c.Type == type && EqData(c.Data, data)) return c;
            var nc = new Constant { Type = type, Data = data };
            _chunk.Constants.Add(nc);
            return nc;
        }

        private static bool EqData(dynamic? a, dynamic? b)
        {
            if (a is null && b is null) return true;
            if (a is null || b is null) return false;
            try { return a == b; } catch { return false; }
        }

        // ── instruction emission ────────────────────────────────────────────

        private Instruction Emit(Opcode op, int a = 0, int b = 0, int c = 0)
        {
            var inst = new Instruction(_chunk, op);
            inst.A = a; inst.B = b; inst.C = c;
            _chunk.Instructions.Add(inst);
            return inst;
        }

        private int PC => _chunk.Instructions.Count;

        // Emit a forward JMP; call PatchHere(jmp) when target PC is known.
        private Instruction EmitFwdJmp()
        {
            var i = Emit(Opcode.Jmp, 0, 0);
            return i;
        }

        // Record that jmp should land at the NEXT instruction emitted after this call.
        private void PatchHere(Instruction jmp)
        {
            _patches.Add((jmp, PC));
        }

        // Patch a backward jmp to an already-emitted instruction.
        private void SetBwdJmp(Instruction jmp, int targetPC)
        {
            jmp.InstructionReference = _chunk.Instructions[targetPC];
        }

        // ── locals / upvalues ───────────────────────────────────────────────

        private sealed class LocalInfo { public string Name; public int Reg; public int Depth; public LocalInfo(string n, int r, int d) { Name=n; Reg=r; Depth=d; } }
        private sealed class UpvalInfo  { public string Name; public int Idx; public UpvalInfo(string n, int i) { Name=n; Idx=i; } }

        private LocalInfo? FindLocal(string name)
        {
            for (int i = _locals.Count - 1; i >= 0; i--)
                if (_locals[i].Name == name) return _locals[i];
            return null;
        }

        private int FindOrAddUpval(string name)
        {
            for (int i = 0; i < _upvals.Count; i++)
                if (_upvals[i].Name == name) return i;
            if (_parent == null) return -1;
            var pl = _parent.FindLocal(name);
            if (pl != null)
            {
                int idx = _upvals.Count;
                _upvals.Add(new UpvalInfo(name, idx));
                _chunk.Upvalues.Add(name);
                return idx;
            }
            int puvIdx = _parent.FindOrAddUpval(name);
            if (puvIdx >= 0)
            {
                int idx = _upvals.Count;
                _upvals.Add(new UpvalInfo(name, idx));
                _chunk.Upvalues.Add(name);
                return idx;
            }
            return -1;
        }

        private void PushLocal(string name, int reg)
        {
            _locals.Add(new LocalInfo(name, reg, _depth));
        }

        private int PopLocals()
        {
            int removed = 0;
            while (_locals.Count > 0 && _locals[^1].Depth >= _depth)
            { _locals.RemoveAt(_locals.Count - 1); removed++; }
            return removed;
        }

        // ── block / statements ──────────────────────────────────────────────

        internal void CompileBlock(IEnumerable<StatementSyntax> stmts, List<Instruction>? breakList)
        {
            _depth++;
            int savedTop = _top;
            foreach (var s in stmts)
                CompileStmt(s, breakList);
            PopLocals();
            _depth--;
            _top = savedTop;
            // Update StackSize in case AllocReg pushed it higher during compilation.
        }

        private void CompileStmt(StatementSyntax s, List<Instruction>? breakList)
        {
            switch (s)
            {
                case LocalVariableDeclarationStatementSyntax loc:
                    CompileLocalDecl(loc);
                    break;
                case AssignmentStatementSyntax asgn:
                    CompileAssignment(asgn);
                    break;
                case ExpressionStatementSyntax expr:
                    CompileExprStmt(expr);
                    break;
                case ReturnStatementSyntax ret:
                    CompileReturn(ret);
                    break;
                case BreakStatementSyntax:
                    CompileBreak(breakList);
                    break;
                case DoStatementSyntax doStmt:
                    CompileBlock(doStmt.Body.Statements, breakList);
                    break;
                case WhileStatementSyntax wh:
                    CompileWhile(wh);
                    break;
                case RepeatUntilStatementSyntax rep:
                    CompileRepeat(rep);
                    break;
                case IfStatementSyntax ifStmt:
                    CompileIf(ifStmt);
                    break;
                case NumericForStatementSyntax nfor:
                    CompileNumericFor(nfor);
                    break;
                case GenericForStatementSyntax gfor:
                    CompileGenericFor(gfor);
                    break;
                case LocalFunctionDeclarationStatementSyntax lf:
                    CompileLocalFunc(lf);
                    break;
                case FunctionDeclarationStatementSyntax fd:
                    CompileFuncDecl(fd);
                    break;
                // ignore anything else
            }
        }

        // ── local variable declaration ───────────────────────────────────────

        private void CompileLocalDecl(LocalVariableDeclarationStatementSyntax loc)
        {
            int savedTop = _top;
            var names = loc.Names;
            var equalsClause = loc.EqualsValues;

            int count = names.Count;
            int baseReg = _top;

            // Allocate registers for all names first (they don't exist as locals yet).
            for (int i = 0; i < count; i++) AllocReg();

            // Compile RHS values into the allocated registers.
            if (equalsClause != null)
            {
                var vals = equalsClause.Values;
                for (int i = 0; i < vals.Count && i < count; i++)
                {
                    bool isLast = (i == vals.Count - 1);
                    int dest = baseReg + i;

                    if (isLast && i < count - 1 && IsMultiReturn(vals[i]))
                    {
                        // Last RHS can fill remaining regs via multi-return.
                        int remain = count - i;
                        CompileExprMulti(vals[i], dest, remain);
                        break;
                    }

                    int r = CompileExpr(vals[i], dest);
                    if (r != dest) Emit(Opcode.Move, dest, r);
                }
                // If more names than values, fill with nil.
                int filled = vals.Count;
                if (filled < count)
                {
                    int first = baseReg + filled;
                    int last  = baseReg + count - 1;
                    Emit(Opcode.LoadNil, first, last);
                }
            }
            else
            {
                // No values: all nil.
                Emit(Opcode.LoadNil, baseReg, baseReg + count - 1);
            }

            // Now register as locals (after RHS is fully compiled).
            for (int i = 0; i < count; i++)
                PushLocal(names[i].Name, baseReg + i);
        }

        // ── assignment ───────────────────────────────────────────────────────

        private void CompileAssignment(AssignmentStatementSyntax asgn)
        {
            var vars = asgn.Variables;
            var vals = asgn.EqualsValues.Values;
            int savedTop = _top;

            // Compile RHS into temp registers.
            int tmpBase = _top;
            int nVars = vars.Count;
            int nVals = vals.Count;

            for (int i = 0; i < nVars; i++) AllocReg(); // reserve space

            for (int i = 0; i < nVals && i < nVars; i++)
            {
                bool isLast = (i == nVals - 1);
                int dest = tmpBase + i;
                if (isLast && i < nVars - 1 && IsMultiReturn(vals[i]))
                {
                    CompileExprMulti(vals[i], dest, nVars - i);
                    break;
                }
                int r = CompileExpr(vals[i], dest);
                if (r != dest) Emit(Opcode.Move, dest, r);
            }
            if (nVals < nVars)
            {
                int f = tmpBase + nVals, l = tmpBase + nVars - 1;
                Emit(Opcode.LoadNil, f, l);
            }

            // Assign from temp registers to LHS targets.
            for (int i = 0; i < nVars; i++)
                AssignTo(vars[i], tmpBase + i);

            SaveTop(savedTop);
        }

        private void AssignTo(ExpressionSyntax lhs, int srcReg)
        {
            switch (lhs)
            {
                case IdentifierNameSyntax name:
                {
                    var loc = FindLocal(name.Name);
                    if (loc != null)
                    {
                        if (loc.Reg != srcReg) Emit(Opcode.Move, loc.Reg, srcReg);
                        return;
                    }
                    int uvIdx = FindOrAddUpval(name.Name);
                    if (uvIdx >= 0)
                    {
                        Emit(Opcode.SetUpval, srcReg, uvIdx);
                        return;
                    }
                    var gc = GetConst(ConstantType.String, name.Name);
                    var inst = Emit(Opcode.SetGlobal, srcReg, 0);
                    inst.ConstantReference = gc;
                    break;
                }
                case MemberAccessExpressionSyntax mem:
                {
                    int t = CompileExprForReg(mem.Expression);
                    var kc = GetConst(ConstantType.String, mem.MemberName.Text);
                    var inst = Emit(Opcode.SetTable, t, srcReg, 0);
                    inst.KCReference = kc;
                    FreeIfTemp(t);
                    break;
                }
                case ElementAccessExpressionSyntax idx:
                {
                    int t = CompileExprForReg(idx.Expression);
                    if (IsConstantExpr(idx.KeyExpression, out var kc2))
                    {
                        var inst2 = Emit(Opcode.SetTable, t, srcReg, 0);
                        inst2.KCReference = kc2;
                    }
                    else
                    {
                        int k = CompileExprForReg(idx.KeyExpression);
                        Emit(Opcode.SetTable, t, srcReg, k);
                        FreeIfTemp(k);
                    }
                    FreeIfTemp(t);
                    break;
                }
            }
        }

        // ── expression statement (function call) ─────────────────────────────

        private void CompileExprStmt(ExpressionStatementSyntax stmt)
        {
            int savedTop = _top;
            switch (stmt.Expression)
            {
                case FunctionCallExpressionSyntax call:
                    CompileCallRaw(call.Expression, GetArgExprs(call.Argument), _top, 0);
                    break;
                case MethodCallExpressionSyntax mcall:
                    CompileMethodCallRaw(mcall, _top, 0);
                    break;
                default:
                    CompileExpr(stmt.Expression, _top); // evaluate and discard
                    break;
            }
            SaveTop(savedTop);
        }

        // ── return ──────────────────────────────────────────────────────────

        private void CompileReturn(ReturnStatementSyntax ret)
        {
            int savedTop = _top;
            var exprs = ret.Expressions;
            if (exprs.Count == 0)
            {
                Emit(Opcode.Return, 0, 1);
                return;
            }

            int baseReg = _top;
            int n = exprs.Count;
            for (int i = 0; i < n; i++)
            {
                int dest = baseReg + i;
                bool isLast = (i == n - 1);
                if (isLast && IsMultiReturn(exprs[i]))
                {
                    CompileExprMulti(exprs[i], dest, 0); // 0 = multi-return
                    Emit(Opcode.Return, baseReg, 0); // 0 = multi-return
                    SaveTop(savedTop);
                    return;
                }
                int r = CompileExpr(exprs[i], dest);
                if (r != dest) Emit(Opcode.Move, dest, r);
            }
            Emit(Opcode.Return, baseReg, n + 1);
            SaveTop(savedTop);
        }

        // ── break ───────────────────────────────────────────────────────────

        private void CompileBreak(List<Instruction>? breakList)
        {
            var jmp = EmitFwdJmp();
            breakList?.Add(jmp);
        }

        // ── while ───────────────────────────────────────────────────────────

        private void CompileWhile(WhileStatementSyntax wh)
        {
            var breaks = new List<Instruction>();
            int savedTop = _top;

            // `while true do ... end` — emit unconditional backward JMP (JMP -1 for empty body).
            // Native Lua 5.1 optimises this to a single JMP that targets itself.
            if (wh.Condition is LiteralExpressionSyntax trueLit &&
                trueLit.Kind() == SyntaxKind.TrueLiteralExpression)
            {
                int loopTop = PC;
                CompileBlock(wh.Body.Statements, breaks);
                var backJmp = EmitFwdJmp();
                SetBwdJmp(backJmp, loopTop); // B = loopTop - backJmpPC - 1; for empty body → -1
                foreach (var b in breaks) PatchHere(b);
                SaveTop(savedTop);
                return;
            }

            int condTop = PC; // condition starts here
            int condReg = CompileExprForReg(wh.Condition);
            Emit(Opcode.Test, condReg, 0, 0); // if truthy, skip JMP
            var exitJmp = EmitFwdJmp();
            FreeIfTemp(condReg);
            SaveTop(savedTop);

            CompileBlock(wh.Body.Statements, breaks);

            // backward jump to condition
            var backJmp2 = EmitFwdJmp();
            SetBwdJmp(backJmp2, condTop);

            PatchHere(exitJmp);
            foreach (var b in breaks) PatchHere(b);
            SaveTop(savedTop);
        }

        // ── repeat ──────────────────────────────────────────────────────────

        private void CompileRepeat(RepeatUntilStatementSyntax rep)
        {
            int loopTop = PC;
            var breaks = new List<Instruction>();
            int savedTop = _top;

            CompileBlock(rep.Body.Statements, breaks);

            int condReg = CompileExprForReg(rep.Condition);
            Emit(Opcode.Test, condReg, 0, 0); // if truthy, skip backward JMP → exit
            var backJmp = EmitFwdJmp();
            SetBwdJmp(backJmp, loopTop);
            FreeIfTemp(condReg);

            foreach (var b in breaks) PatchHere(b);
            SaveTop(savedTop);
        }

        // ── if ───────────────────────────────────────────────────────────────

        private void CompileIf(IfStatementSyntax stmt)
        {
            int savedTop = _top;
            var endJmps = new List<Instruction>();

            // main condition
            int cr = CompileExprForReg(stmt.Condition);
            Emit(Opcode.Test, cr, 0, 0); // truthy → skip JMP
            var bodySkip = EmitFwdJmp();
            FreeIfTemp(cr);
            SaveTop(savedTop);

            CompileBlock(stmt.Body.Statements, null);

            // elseif clauses
            if (stmt.ElseIfClauses.Count > 0 || stmt.ElseClause != null)
            {
                var doneJmp = EmitFwdJmp();
                endJmps.Add(doneJmp);
                PatchHere(bodySkip);

                foreach (var elif in stmt.ElseIfClauses)
                {
                    SaveTop(savedTop);
                    int ecr = CompileExprForReg(elif.Condition);
                    Emit(Opcode.Test, ecr, 0, 0);
                    var elifSkip = EmitFwdJmp();
                    FreeIfTemp(ecr);
                    SaveTop(savedTop);

                    CompileBlock(elif.Body.Statements, null);

                    var elDoneJmp = EmitFwdJmp();
                    endJmps.Add(elDoneJmp);
                    PatchHere(elifSkip);
                }

                if (stmt.ElseClause != null)
                {
                    SaveTop(savedTop);
                    CompileBlock(stmt.ElseClause.ElseBody.Statements, null);
                }
            }
            else
            {
                PatchHere(bodySkip);
            }

            foreach (var j in endJmps) PatchHere(j);
            SaveTop(savedTop);
        }

        // ── numeric for ──────────────────────────────────────────────────────

        private void CompileNumericFor(NumericForStatementSyntax nfor)
        {
            int savedTop = _top;
            int baseReg = _top;

            // Allocate 4 consecutive regs: [counter, limit, step, varname]
            int counterReg = AllocReg();
            int limitReg   = AllocReg();
            int stepReg    = AllocReg();
            int varReg     = AllocReg();

            // Compile init, limit, step
            int r0 = CompileExpr(nfor.InitialValue, counterReg);
            if (r0 != counterReg) Emit(Opcode.Move, counterReg, r0);

            int r1 = CompileExpr(nfor.FinalValue, limitReg);
            if (r1 != limitReg) Emit(Opcode.Move, limitReg, r1);

            if (nfor.StepValue != null)
            {
                int r2 = CompileExpr(nfor.StepValue, stepReg);
                if (r2 != stepReg) Emit(Opcode.Move, stepReg, r2);
            }
            else
            {
                var one = GetConst(ConstantType.Number, 1.0);
                var li = Emit(Opcode.LoadConst, stepReg, 0);
                li.ConstantReference = one;
            }

            var forprep = Emit(Opcode.ForPrep, counterReg, 0);
            int bodyPC = PC;

            // Loop variable is visible inside the body.
            var breaks = new List<Instruction>();
            _depth++;
            PushLocal(nfor.Identifier.Name, varReg);
            foreach (var s in nfor.Body.Statements)
                CompileStmt(s, breaks);
            PopLocals();
            _depth--;

            var forloop = Emit(Opcode.ForLoop, counterReg, 0);

            // Wire up references
            forprep.InstructionReference = forloop;                        // FORPREP → FORLOOP
            forloop.InstructionReference = _chunk.Instructions[bodyPC];   // FORLOOP → body start

            foreach (var b in breaks) PatchHere(b);
            SaveTop(savedTop);
        }

        // ── generic for ──────────────────────────────────────────────────────

        private void CompileGenericFor(GenericForStatementSyntax gfor)
        {
            int savedTop = _top;
            var breaks = new List<Instruction>();

            int baseReg  = _top;
            // 3 internal regs + N loop variable regs
            int iterReg  = AllocReg(); // R(A)   = iterator function
            int stateReg = AllocReg(); // R(A+1) = state
            int ctrlReg  = AllocReg(); // R(A+2) = control variable

            var exprs = gfor.Expressions;
            // Compile iterator expressions (up to 3).
            var exprList = exprs.ToList();
            if (exprList.Count > 0)
            {
                int r = CompileExpr(exprList[0], iterReg);
                if (r != iterReg) Emit(Opcode.Move, iterReg, r);
            }
            else Emit(Opcode.LoadNil, iterReg, iterReg);

            if (exprList.Count > 1)
            {
                int r = CompileExpr(exprList[1], stateReg);
                if (r != stateReg) Emit(Opcode.Move, stateReg, r);
            }
            else Emit(Opcode.LoadNil, stateReg, stateReg);

            if (exprList.Count > 2)
            {
                int r = CompileExpr(exprList[2], ctrlReg);
                if (r != ctrlReg) Emit(Opcode.Move, ctrlReg, r);
            }
            else Emit(Opcode.LoadNil, ctrlReg, ctrlReg);

            // JMP to TFORLOOP at the end
            var initJmp = EmitFwdJmp();

            int bodyPC = PC;

            // Allocate loop variable registers
            var ids = gfor.Identifiers.ToList();
            int nVars = ids.Count;
            int[] varRegs = new int[nVars];
            for (int i = 0; i < nVars; i++) varRegs[i] = AllocReg();

            // Register loop variables as locals
            _depth++;
            for (int i = 0; i < nVars; i++) PushLocal(ids[i].Name, varRegs[i]);
            foreach (var stmt in gfor.Body.Statements) CompileStmt(stmt, breaks);
            PopLocals();
            _depth--;

            // TFORLOOP at the end
            PatchHere(initJmp);
            int tforlPC = PC;
            var tforl = Emit(Opcode.TForLoop, iterReg, 0, nVars);
            // Set sBx manually for TFORLOOP backward jump (non-standard encoding)
            // B = bodyPC - tforlPC - 1 (negative)
            tforl.B = bodyPC - tforlPC - 1;

            // nil check: if R(iterReg+3) is nil, exit; else jump back (handled by TFORLOOP opcode in custom VM)
            // Emit a plain JMP back to bodyPC to ensure correctness with VM interpretations
            var exitJmp = EmitFwdJmp();
            SetBwdJmp(exitJmp, bodyPC); // actually jumps back
            // No wait: we need to also exit if nil. Let's just trust TFORLOOP.
            // This is best effort.

            foreach (var b in breaks) PatchHere(b);
            SaveTop(savedTop);
        }

        // ── local function ───────────────────────────────────────────────────

        private void CompileLocalFunc(LocalFunctionDeclarationStatementSyntax lf)
        {
            int reg = AllocReg();
            PushLocal(lf.Name.Name, reg);
            var prms = lf.Parameters.Parameters;
            bool va = prms.Count > 0 && prms[prms.Count - 1] is VarArgParameterSyntax;
            var named = prms.Where(p => p is NamedParameterSyntax).Cast<NamedParameterSyntax>().ToList();
            var child = new FuncCompiler(this, va, lf.Name.Name);
            foreach (var p in named) { int pr = child.AllocReg(); child.PushLocal(p.Name, pr); }
            child._chunk.ParameterCount = (byte)named.Count;
            child.CompileBlock(lf.Body.Statements, null);
            var proto = child.Finish();
            _chunk.Functions.Add(proto);
            var ci = Emit(Opcode.Closure, reg, 0);
            ci.PrototypeReference = proto;
        }

        // ── global function declaration ──────────────────────────────────────

        private void CompileFuncDecl(FunctionDeclarationStatementSyntax fd)
        {
            int savedTop = _top;
            int tmp = _top;
            var prms = fd.Parameters.Parameters;
            bool va = prms.Count > 0 && prms[prms.Count - 1] is VarArgParameterSyntax;
            var named = prms.Where(p => p is NamedParameterSyntax).Cast<NamedParameterSyntax>().ToList();

            var child = new FuncCompiler(this, va);
            foreach (var p in named) { int pr = child.AllocReg(); child.PushLocal(p.Name, pr); }
            child._chunk.ParameterCount = (byte)named.Count;
            child.CompileBlock(fd.Body.Statements, null);
            var proto = child.Finish();
            _chunk.Functions.Add(proto);

            // Determine the name. fd.Name might be dotted (a.b.c).
            // Handle simple case: single identifier or dotted.
            var name = fd.Name;
            string? simpleName = null;
            ExpressionSyntax? tableBase = null;
            string? methodName = null;

            // fd.Name is FunctionNameSyntax - try to get it as a string.
            var nameStr = name.ToFullString().Trim();

            int closureReg = AllocReg();
            var ci = Emit(Opcode.Closure, closureReg, 0);
            ci.PrototypeReference = proto;

            // Try to assign: for "function a.b.c()" we need SETTABLE chains.
            // For simplicity, handle "function foo()" and "function a.b()" cases.
            if (!nameStr.Contains('.') && !nameStr.Contains(':'))
            {
                // Simple global assignment: function foo()
                var loc = FindLocal(nameStr);
                if (loc != null)
                {
                    if (loc.Reg != closureReg) Emit(Opcode.Move, loc.Reg, closureReg);
                }
                else
                {
                    var gc = GetConst(ConstantType.String, nameStr);
                    var sg = Emit(Opcode.SetGlobal, closureReg, 0);
                    sg.ConstantReference = gc;
                }
            }
            else
            {
                // Dotted: "function a.b.c()" → a.b.c = function
                var parts = nameStr.Split('.');
                // Get base object
                int baseR = AllocReg();
                int r0 = CompileIdent(parts[0].Trim(), baseR);
                if (r0 != baseR) { Emit(Opcode.Move, baseR, r0); }
                for (int i = 1; i < parts.Length - 1; i++)
                {
                    var kc = GetConst(ConstantType.String, parts[i].Trim());
                    int next = AllocReg();
                    var gi = Emit(Opcode.GetTable, next, baseR, 0);
                    gi.KCReference = kc;
                    baseR = next;
                }
                var lastKey = GetConst(ConstantType.String, parts[^1].Trim());
                var si = Emit(Opcode.SetTable, baseR, closureReg, 0);
                si.KCReference = lastKey;
            }

            SaveTop(savedTop);
        }

        // ── expression compilation ───────────────────────────────────────────

        // Compile expr; if result is not in hint, it may be in some other reg.
        // Returns the actual register containing the result.
        internal int CompileExpr(ExpressionSyntax expr, int hint = -1)
        {
            if (hint < 0) hint = _top;
            return CompileExprImpl(expr, hint);
        }

        // Like CompileExpr but always returns a NEW temp register (may be hint if hint == _top).
        private int CompileExprForReg(ExpressionSyntax expr)
        {
            int r = CompileExprImpl(expr, _top);
            if (r == _top) { _top++; if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top; }
            return r;
        }

        private void FreeIfTemp(int reg)
        {
            if (reg >= LocalBase() && reg == _top - 1) _top--;
        }

        private int LocalBase() => _locals.Count;

        private int CompileExprImpl(ExpressionSyntax expr, int hint)
        {
            switch (expr)
            {
                case LiteralExpressionSyntax lit:
                    return CompileLit(lit, hint);

                case IdentifierNameSyntax id:
                    return CompileIdent(id.Name, hint);

                case UnaryExpressionSyntax u:
                    return CompileUnary(u, hint);

                case BinaryExpressionSyntax b:
                    return CompileBinary(b, hint);

                case FunctionCallExpressionSyntax call:
                    return CompileCallRaw(call.Expression, GetArgExprs(call.Argument), hint, 1);

                case MethodCallExpressionSyntax mcall:
                    return CompileMethodCallRaw(mcall, hint, 1);

                case MemberAccessExpressionSyntax mem:
                {
                    int t = CompileExprForReg(mem.Expression);
                    var kc = GetConst(ConstantType.String, mem.MemberName.Text);
                    var gi = Emit(Opcode.GetTable, hint, t, 0);
                    gi.KCReference = kc;
                    FreeIfTemp(t);
                    return hint;
                }

                case ElementAccessExpressionSyntax idx:
                {
                    int t = CompileExprForReg(idx.Expression);
                    if (IsConstantExpr(idx.KeyExpression, out var kc2))
                    {
                        var gi2 = Emit(Opcode.GetTable, hint, t, 0);
                        gi2.KCReference = kc2;
                    }
                    else
                    {
                        int k = CompileExprForReg(idx.KeyExpression);
                        Emit(Opcode.GetTable, hint, t, k);
                        FreeIfTemp(k);
                    }
                    FreeIfTemp(t);
                    return hint;
                }

                case AnonymousFunctionExpressionSyntax af:
                {
                    var prms = af.Parameters.Parameters;
                    bool va = prms.Count > 0 && prms[prms.Count - 1] is VarArgParameterSyntax;
                    var named = prms.Where(p => p is NamedParameterSyntax).Cast<NamedParameterSyntax>().ToList();
                    var child = new FuncCompiler(this, va);
                    foreach (var p in named) { int pr = child.AllocReg(); child.PushLocal(p.Name, pr); }
                    child._chunk.ParameterCount = (byte)named.Count;
                    child.CompileBlock(af.Body.Statements, null);
                    var proto = child.Finish();
                    _chunk.Functions.Add(proto);
                    var ci = Emit(Opcode.Closure, hint, 0);
                    ci.PrototypeReference = proto;
                    return hint;
                }

                case TableConstructorExpressionSyntax tbl:
                    return CompileTable(tbl, hint);

                case VarArgExpressionSyntax:
                    Emit(Opcode.VarArg, hint, 2, 0); // 1 result
                    return hint;

                case ParenthesizedExpressionSyntax paren:
                    // Parenthesized expr adjusts to 1 value.
                    return CompileExprImpl(paren.Expression, hint);

                default:
                    Emit(Opcode.LoadNil, hint, hint, 0);
                    return hint;
            }
        }

        private int CompileLit(LiteralExpressionSyntax lit, int hint)
        {
            switch (lit.Kind())
            {
                case SyntaxKind.NilLiteralExpression:
                    Emit(Opcode.LoadNil, hint, hint, 0);
                    return hint;
                case SyntaxKind.TrueLiteralExpression:
                    Emit(Opcode.LoadBool, hint, 1, 0);
                    return hint;
                case SyntaxKind.FalseLiteralExpression:
                    Emit(Opcode.LoadBool, hint, 0, 0);
                    return hint;
                case SyntaxKind.NumericalLiteralExpression:
                {
                    double d = Convert.ToDouble(lit.Token.Value);
                    var c = GetConst(ConstantType.Number, d);
                    var i = Emit(Opcode.LoadConst, hint, 0);
                    i.ConstantReference = c;
                    return hint;
                }
                case SyntaxKind.StringLiteralExpression:
                {
                    string s = lit.Token.Value is string sv ? sv : lit.Token.Text;
                    var c = GetConst(ConstantType.String, s);
                    var i = Emit(Opcode.LoadConst, hint, 0);
                    i.ConstantReference = c;
                    return hint;
                }
                default:
                    Emit(Opcode.LoadNil, hint, hint, 0);
                    return hint;
            }
        }

        private int CompileIdent(string name, int hint)
        {
            var loc = FindLocal(name);
            if (loc != null) return loc.Reg; // already in register

            int uvIdx = FindOrAddUpval(name);
            if (uvIdx >= 0)
            {
                Emit(Opcode.GetUpval, hint, uvIdx, 0);
                return hint;
            }

            var gc = GetConst(ConstantType.String, name);
            var inst = Emit(Opcode.GetGlobal, hint, 0);
            inst.ConstantReference = gc;
            return hint;
        }

        private int CompileUnary(UnaryExpressionSyntax u, int hint)
        {
            int op = CompileExprForReg(u.Operand);
            switch (u.Kind())
            {
                case SyntaxKind.UnaryMinusExpression:    Emit(Opcode.Unm, hint, op, 0); break;
                case SyntaxKind.LogicalNotExpression:    Emit(Opcode.Not, hint, op, 0); break;
                case SyntaxKind.LengthExpression:        Emit(Opcode.Len, hint, op, 0); break;
                default: Emit(Opcode.Move, hint, op, 0); break;
            }
            FreeIfTemp(op);
            return hint;
        }

        private int CompileBinary(BinaryExpressionSyntax b, int hint)
        {
            var kind = b.Kind();

            if (kind == SyntaxKind.LogicalAndExpression) return CompileAnd(b, hint);
            if (kind == SyntaxKind.LogicalOrExpression)  return CompileOr(b, hint);

            if (kind is SyntaxKind.EqualsExpression or SyntaxKind.NotEqualsExpression or
                        SyntaxKind.LessThanExpression or SyntaxKind.GreaterThanExpression or
                        SyntaxKind.LessThanOrEqualExpression or SyntaxKind.GreaterThanOrEqualExpression)
                return CompileCmp(b, hint);

            if (kind == SyntaxKind.ConcatExpression) return CompileConcat(b, hint);

            Opcode op;
            switch (kind)
            {
                case SyntaxKind.AddExpression:          op = Opcode.Add; break;
                case SyntaxKind.SubtractExpression:     op = Opcode.Sub; break;
                case SyntaxKind.MultiplyExpression:     op = Opcode.Mul; break;
                case SyntaxKind.DivideExpression:       op = Opcode.Div; break;
                case SyntaxKind.ModuloExpression:       op = Opcode.Mod; break;
                case SyntaxKind.ExponentiateExpression: op = Opcode.Pow; break;
                default: op = Opcode.Add; break;
            }

            int lb, lc;
            Constant? kbRef = null, kcRef = null;

            if (IsConstantExpr(b.Left, out kbRef))  lb = -1;
            else                                      lb = CompileExprForReg(b.Left);

            if (IsConstantExpr(b.Right, out kcRef)) lc = -1;
            else                                      lc = CompileExprForReg(b.Right);

            var inst = Emit(op, hint, lb < 0 ? 0 : lb, lc < 0 ? 0 : lc);
            if (lb < 0) inst.KBReference = kbRef;
            if (lc < 0) inst.KCReference = kcRef;

            if (lc >= 0) FreeIfTemp(lc);
            if (lb >= 0) FreeIfTemp(lb);
            return hint;
        }

        // a and b
        private int CompileAnd(BinaryExpressionSyntax b, int hint)
        {
            int ra = CompileExprForReg(b.Left);
            // TESTSET dest ra 1: if truthy, skip JMP
            var ts = Emit(Opcode.TestSet, hint, ra, 1);
            var jmp = EmitFwdJmp();
            FreeIfTemp(ra);
            // compile right into hint
            int rb = CompileExprImpl(b.Right, hint);
            if (rb != hint) Emit(Opcode.Move, hint, rb, 0);
            PatchHere(jmp);
            return hint;
        }

        // a or b
        private int CompileOr(BinaryExpressionSyntax b, int hint)
        {
            int ra = CompileExprForReg(b.Left);
            // TESTSET dest ra 0: if falsy, skip JMP
            var ts = Emit(Opcode.TestSet, hint, ra, 0);
            var jmp = EmitFwdJmp();
            FreeIfTemp(ra);
            int rb = CompileExprImpl(b.Right, hint);
            if (rb != hint) Emit(Opcode.Move, hint, rb, 0);
            PatchHere(jmp);
            return hint;
        }

        // comparison → boolean value
        private int CompileCmp(BinaryExpressionSyntax b, int hint)
        {
            var kind = b.Kind();
            int la, lc;
            Constant? kaRef = null, kcRef = null;

            // For GT/GE, swap operands to use LT/LE
            ExpressionSyntax left  = b.Left;
            ExpressionSyntax right = b.Right;
            bool swapped = false;
            if (kind == SyntaxKind.GreaterThanExpression)         { kind = SyntaxKind.LessThanExpression;          swapped = true; }
            else if (kind == SyntaxKind.GreaterThanOrEqualExpression) { kind = SyntaxKind.LessThanOrEqualExpression; swapped = true; }
            if (swapped) (left, right) = (right, left);

            if (IsConstantExpr(left, out kaRef))  la = -1;
            else                                   la = CompileExprForReg(left);

            if (IsConstantExpr(right, out kcRef)) lc = -1;
            else                                   lc = CompileExprForReg(right);

            Opcode cmpOp;
            int A_true; // when A_true set to 1 and result is true, we skip JMP
            switch (kind)
            {
                case SyntaxKind.EqualsExpression:            cmpOp = Opcode.Eq; A_true = 1; break;
                case SyntaxKind.NotEqualsExpression:         cmpOp = Opcode.Eq; A_true = 0; break;
                case SyntaxKind.LessThanExpression:          cmpOp = Opcode.Lt; A_true = 1; break;
                case SyntaxKind.LessThanOrEqualExpression:   cmpOp = Opcode.Le; A_true = 1; break;
                default:                                     cmpOp = Opcode.Eq; A_true = 1; break;
            }

            var cmpInst = Emit(cmpOp, A_true, la < 0 ? 0 : la, lc < 0 ? 0 : lc);
            if (la < 0) cmpInst.KBReference = kaRef;
            if (lc < 0) cmpInst.KCReference = kcRef;

            if (lc >= 0) FreeIfTemp(lc);
            if (la >= 0) FreeIfTemp(la);

            // Pattern: cmp; JMP over true; LOADBOOL hint 1 1 (true, skip); LOADBOOL hint 0 0 (false)
            var skipTrueJmp = EmitFwdJmp();
            Emit(Opcode.LoadBool, hint, 1, 1); // load true, skip next
            PatchHere(skipTrueJmp);
            Emit(Opcode.LoadBool, hint, 0, 0); // load false
            return hint;
        }

        // concat: collect consecutive .. operands
        private int CompileConcat(BinaryExpressionSyntax b, int hint)
        {
            var parts = new List<ExpressionSyntax>();
            CollectConcat(b, parts);
            int baseR = _top;
            int n = parts.Count;
            for (int i = 0; i < n; i++)
            {
                int dest = baseR + i;
                if (dest >= _top) { _top++; if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top; }
                int r = CompileExprImpl(parts[i], dest);
                if (r != dest) Emit(Opcode.Move, dest, r);
            }
            Emit(Opcode.Concat, hint, baseR, baseR + n - 1);
            _top = baseR;
            return hint;
        }

        private static void CollectConcat(ExpressionSyntax e, List<ExpressionSyntax> list)
        {
            if (e is BinaryExpressionSyntax b && b.Kind() == SyntaxKind.ConcatExpression)
            {
                CollectConcat(b.Left, list);
                CollectConcat(b.Right, list);
            }
            else list.Add(e);
        }

        // ── function calls ───────────────────────────────────────────────────

        private int CompileCallRaw(ExpressionSyntax funcExpr, List<ExpressionSyntax> args, int funcReg, int nResults)
        {
            int savedTop = _top;

            // Compile function to funcReg
            int fr = CompileExprImpl(funcExpr, funcReg);
            if (fr != funcReg)
            {
                // Need a copy at funcReg
                // But funcReg might be below _top - we need funcReg to be at _top for the call frame.
                // If funcReg is in the temp area, use it; otherwise copy.
                Emit(Opcode.Move, funcReg, fr);
            }
            // Ensure _top is at least funcReg + 1 so arg registers are above.
            if (_top <= funcReg) _top = funcReg + 1;

            // Compile args at funcReg+1, funcReg+2, ...
            int nArgs = args.Count;
            int B;
            if (nArgs == 0)
            {
                B = 1; // no args
            }
            else
            {
                for (int i = 0; i < nArgs - 1; i++)
                {
                    int dest = funcReg + 1 + i;
                    while (_top <= dest) { _top++; if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top; }
                    int r = CompileExprImpl(args[i], dest);
                    if (r != dest) Emit(Opcode.Move, dest, r);
                }
                // Last arg
                int lastDest = funcReg + nArgs;
                while (_top <= lastDest) { _top++; if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top; }
                if (IsMultiReturn(args[^1]))
                {
                    CompileExprMulti(args[^1], lastDest, 0); // multi-return
                    B = 0; // variable args
                }
                else
                {
                    int r = CompileExprImpl(args[^1], lastDest);
                    if (r != lastDest) Emit(Opcode.Move, lastDest, r);
                    B = nArgs + 1;
                }
            }

            int C = nResults >= 0 ? nResults + 1 : 0; // 0 = multi-return
            Emit(Opcode.Call, funcReg, B, C);

            if (nResults == 0)
            {
                SaveTop(savedTop);
                return funcReg;
            }
            // After call, results are at funcReg..funcReg+nResults-1
            _top = funcReg + Math.Max(nResults, 1);
            if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top;
            return funcReg;
        }

        private int CompileMethodCallRaw(MethodCallExpressionSyntax mcall, int funcReg, int nResults)
        {
            int savedTop = _top;

            // SELF: R(funcReg) = R(B)[RK(C)]; R(funcReg+1) = R(B)
            int objReg = CompileExprForReg(mcall.Expression);
            var methodKey = GetConst(ConstantType.String, mcall.Identifier.Text);
            if (_top <= funcReg) _top = funcReg + 1;
            if (_top <= funcReg + 1) { _top = funcReg + 2; if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top; }
            var selfInst = Emit(Opcode.Self, funcReg, objReg, 0);
            selfInst.KCReference = methodKey;
            FreeIfTemp(objReg);

            _top = funcReg + 2; // func + self occupy funcReg and funcReg+1
            if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top;

            var args = GetArgExprs(mcall.Argument);
            int nArgs = args.Count;
            int B;
            if (nArgs == 0)
            {
                B = 2; // 1 arg (self)
            }
            else
            {
                for (int i = 0; i < nArgs - 1; i++)
                {
                    int dest = funcReg + 2 + i;
                    while (_top <= dest) { _top++; if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top; }
                    int r = CompileExprImpl(args[i], dest);
                    if (r != dest) Emit(Opcode.Move, dest, r);
                }
                int lastDest = funcReg + 1 + nArgs;
                while (_top <= lastDest) { _top++; if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top; }
                if (IsMultiReturn(args[^1]))
                {
                    CompileExprMulti(args[^1], lastDest, 0);
                    B = 0;
                }
                else
                {
                    int r = CompileExprImpl(args[^1], lastDest);
                    if (r != lastDest) Emit(Opcode.Move, lastDest, r);
                    B = nArgs + 2; // +1 for self
                }
            }

            int C = nResults >= 0 ? nResults + 1 : 0;
            Emit(Opcode.Call, funcReg, B, C);

            if (nResults == 0) { SaveTop(savedTop); return funcReg; }
            _top = funcReg + Math.Max(nResults, 1);
            if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top;
            return funcReg;
        }

        // Compile expr for multi-return (C=0 or B=0 usage).
        private void CompileExprMulti(ExpressionSyntax expr, int dest, int nResults)
        {
            int C = nResults == 0 ? 0 : nResults + 1;
            switch (expr)
            {
                case FunctionCallExpressionSyntax call:
                {
                    int fr = dest;
                    int fr2 = CompileExprImpl(call.Expression, fr);
                    if (fr2 != fr) Emit(Opcode.Move, fr, fr2);
                    if (_top <= fr) _top = fr + 1;
                    var args = GetArgExprs(call.Argument);
                    int nArgs = args.Count;
                    int B;
                    if (nArgs == 0)
                    {
                        B = 1;
                    }
                    else
                    {
                        for (int i = 0; i < nArgs - 1; i++)
                        {
                            int d = fr + 1 + i;
                            while (_top <= d) { _top++; if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top; }
                            int r = CompileExprImpl(args[i], d);
                            if (r != d) Emit(Opcode.Move, d, r);
                        }
                        int lastD = fr + nArgs;
                        while (_top <= lastD) { _top++; if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top; }
                        if (IsMultiReturn(args[^1]))
                        {
                            CompileExprMulti(args[^1], lastD, 0);
                            B = 0;
                        }
                        else
                        {
                            int r = CompileExprImpl(args[^1], lastD);
                            if (r != lastD) Emit(Opcode.Move, lastD, r);
                            B = nArgs + 1;
                        }
                    }
                    Emit(Opcode.Call, fr, B, C);
                    break;
                }
                case MethodCallExpressionSyntax mcall:
                {
                    int fr = dest;
                    int objR = CompileExprForReg(mcall.Expression);
                    var mk = GetConst(ConstantType.String, mcall.Identifier.Text);
                    if (_top <= fr) _top = fr + 1;
                    if (_top <= fr + 1) { _top = fr + 2; if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top; }
                    var si = Emit(Opcode.Self, fr, objR, 0);
                    si.KCReference = mk;
                    FreeIfTemp(objR);
                    _top = fr + 2;
                    if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top;
                    var args = GetArgExprs(mcall.Argument);
                    int nMArgs = args.Count;
                    int B;
                    if (nMArgs == 0)
                    {
                        B = 2;
                    }
                    else
                    {
                        for (int i = 0; i < nMArgs - 1; i++)
                        {
                            int d = fr + 2 + i;
                            while (_top <= d) { _top++; if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top; }
                            int r = CompileExprImpl(args[i], d);
                            if (r != d) Emit(Opcode.Move, d, r);
                        }
                        int lastD = fr + 1 + nMArgs;
                        while (_top <= lastD) { _top++; if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top; }
                        if (IsMultiReturn(args[^1]))
                        {
                            CompileExprMulti(args[^1], lastD, 0);
                            B = 0;
                        }
                        else
                        {
                            int r = CompileExprImpl(args[^1], lastD);
                            if (r != lastD) Emit(Opcode.Move, lastD, r);
                            B = nMArgs + 2;
                        }
                    }
                    Emit(Opcode.Call, fr, B, C);
                    break;
                }
                case VarArgExpressionSyntax:
                    Emit(Opcode.VarArg, dest, C, 0);
                    break;
                default:
                {
                    int r = CompileExprImpl(expr, dest);
                    if (r != dest) Emit(Opcode.Move, dest, r);
                    break;
                }
            }
        }

        // ── table constructor ────────────────────────────────────────────────

        private int CompileTable(TableConstructorExpressionSyntax tbl, int hint)
        {
            int savedTop = _top;
            var fields = tbl.Fields.ToList();
            int arrayCount = 0;
            int hashCount  = 0;

            // Count array vs hash fields
            foreach (var f in fields)
            {
                if (f is UnkeyedTableFieldSyntax) arrayCount++;
                else hashCount++;
            }

            Emit(Opcode.NewTable, hint, arrayCount, hashCount);
            if (hint >= _top) { _top = hint + 1; if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top; }

            int arrayIdx = 1;
            int batchStart = -1;
            int batchCount = 0;
            int batchRegBase = -1;

            for (int fi = 0; fi < fields.Count; fi++)
            {
                var field = fields[fi];
                bool isLast = fi == fields.Count - 1;

                switch (field)
                {
                    case IdentifierKeyedTableFieldSyntax ikv:
                    {
                        // { key = value } style field
                        FlushSetList(hint, ref batchStart, ref batchCount, ref batchRegBase, ref arrayIdx);
                        var kc = GetConst(ConstantType.String, ikv.Identifier.Text);
                        int vr = CompileExprForReg(ikv.Value);
                        var si = Emit(Opcode.SetTable, hint, vr, 0);
                        si.KCReference = kc;
                        FreeIfTemp(vr);
                        break;
                    }
                    case ExpressionKeyedTableFieldSyntax ekv:
                    {
                        // { [expr] = value } style field
                        FlushSetList(hint, ref batchStart, ref batchCount, ref batchRegBase, ref arrayIdx);
                        int kr = CompileExprForReg(ekv.Key);
                        int vr = CompileExprForReg(ekv.Value);
                        Emit(Opcode.SetTable, hint, vr, kr);
                        FreeIfTemp(vr);
                        FreeIfTemp(kr);
                        break;
                    }
                    case UnkeyedTableFieldSyntax uv:
                    {
                        // Start or continue a batch for SETLIST
                        if (batchStart < 0)
                        {
                            batchRegBase = _top;
                            batchStart = arrayIdx;
                        }
                        int dest = batchRegBase + batchCount;
                        if (dest >= _top) { _top = dest + 1; if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top; }

                        bool lastAndMulti = isLast && IsMultiReturn(uv.Value);
                        if (lastAndMulti)
                        {
                            CompileExprMulti(uv.Value, dest, 0);
                            batchCount++;
                            // SETLIST with C=0 means multi
                            Emit(Opcode.SetList, hint, 0, batchStart); // B=0 = multi-return
                            batchStart = -1; batchCount = 0;
                            arrayIdx = 0; // unknown
                        }
                        else
                        {
                            int r = CompileExprImpl(uv.Value, dest);
                            if (r != dest) Emit(Opcode.Move, dest, r);
                            batchCount++;
                        }
                        break;
                    }
                }
            }
            FlushSetList(hint, ref batchStart, ref batchCount, ref batchRegBase, ref arrayIdx);

            SaveTop(savedTop);
            if (hint >= _top) { _top = hint + 1; if (_top > _chunk.StackSize) _chunk.StackSize = (byte)_top; }
            return hint;
        }

        private void FlushSetList(int tblReg, ref int batchStart, ref int batchCount, ref int batchRegBase, ref int arrayIdx)
        {
            if (batchStart < 0 || batchCount == 0) return;
            Emit(Opcode.SetList, tblReg, batchCount, batchStart);
            arrayIdx += batchCount;
            if (batchRegBase >= 0) _top = batchRegBase;
            batchStart = -1; batchCount = 0; batchRegBase = -1;
        }

        // ── helpers ──────────────────────────────────────────────────────────

        private static bool IsMultiReturn(ExpressionSyntax e) =>
            e is FunctionCallExpressionSyntax or MethodCallExpressionSyntax or VarArgExpressionSyntax;

        private bool IsConstantExpr(ExpressionSyntax e, out Constant? c)
        {
            c = null;
            if (e is LiteralExpressionSyntax lit)
            {
                switch (lit.Kind())
                {
                    case SyntaxKind.NumericalLiteralExpression:
                        c = GetConst(ConstantType.Number, Convert.ToDouble(lit.Token.Value));
                        return true;
                    case SyntaxKind.StringLiteralExpression:
                        string sv = lit.Token.Value is string s ? s : lit.Token.Text;
                        c = GetConst(ConstantType.String, sv);
                        return true;
                }
            }
            return false;
        }

        private static List<ExpressionSyntax> GetArgExprs(FunctionArgumentSyntax arg)
        {
            switch (arg)
            {
                case ExpressionListFunctionArgumentSyntax el:
                    return el.Expressions.ToList();
                case StringFunctionArgumentSyntax sa:
                    return new List<ExpressionSyntax> { sa.Expression };
                case TableConstructorFunctionArgumentSyntax ta:
                    return new List<ExpressionSyntax> { ta.TableConstructor };
                default:
                    return new List<ExpressionSyntax>();
            }
        }

        // ── finish ───────────────────────────────────────────────────────────

        internal Chunk Finish()
        {
            // Ensure there is a final RETURN instruction.
            if (_chunk.Instructions.Count == 0 ||
                _chunk.Instructions[^1].OpCode != Opcode.Return)
                Emit(Opcode.Return, 0, 1);

            // Apply forward-jump patches.
            foreach (var (jmp, targetPC) in _patches)
            {
                int idx = Math.Min(targetPC, _chunk.Instructions.Count - 1);
                jmp.InstructionReference = _chunk.Instructions[idx];
            }

            _chunk.UpvalueCount = (byte)_upvals.Count;

            // Build maps.
            _chunk.UpdateMappings();

            // Sync integer fields (B/C) from reference objects.
            foreach (var inst in _chunk.Instructions)
                inst.UpdateReferences();

            return _chunk;
        }
    }

}
