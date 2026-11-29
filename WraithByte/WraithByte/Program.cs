using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;
using WraithByte.Obfuscation;

using WraithByte.Obfuscation.Encryption;
using WraithByte.Obfuscation.VM;
using WraithByte.Rewriters;
using Loretta.CodeAnalysis;
using Loretta.CodeAnalysis.Lua;
using Loretta.CodeAnalysis.Lua.Experimental;
using WraithByte.Compiler;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace WraithByte
{
    public static class WraithByte
    {
        public static Random Random = new Random();
        private static Encoding LuaEncoding = Encoding.GetEncoding(28591);

        public static string String(int length)
        {
            const string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            return new string(Enumerable.Repeat(chars, length).Select(s => s[RandomNumberGenerator.GetInt32(s.Length)]).ToArray());
        }

        public static bool Obfuscate(string path, string input, ObfuscationSettings settings, out string error, bool skipDarklua = false)
        {
            var source = File.Exists(input) ? File.ReadAllText(input) : input;
            try
            {
                string l = Path.Combine(path, "luac.out");
                string workingFile = Path.Combine(path, "working_source.lua");
                error = "";

                File.WriteAllText(workingFile, source);

                if (!skipDarklua)
                {
                    string baseDir = AppDomain.CurrentDomain.BaseDirectory;
                    string configPath = Path.Combine(baseDir, "darkluaconfig.json");
                    if (!File.Exists(configPath))
                        configPath = "darkluaconfig.json";

                    string darkluaPath = "darklua";
                    string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                    string cargoDarklua = Path.Combine(home, ".cargo", "bin", "darklua.exe");
                    string appDarkluaExe = Path.Combine(baseDir, "darklua.exe");
                    string appDarklua = Path.Combine(baseDir, "darklua");
                    if (File.Exists(appDarkluaExe))
                        darkluaPath = appDarkluaExe;
                    else if (File.Exists(appDarklua))
                        darkluaPath = appDarklua;
                    else if (File.Exists(cargoDarklua))
                        darkluaPath = cargoDarklua;

                    Process proc = new Process
                    {
                        StartInfo =
                        {
                            FileName = darkluaPath,
                            Arguments = $"process --config \"{configPath}\" \"{workingFile}\" \"{workingFile}\"",
                            UseShellExecute = false,
                            RedirectStandardError = true,
                            RedirectStandardOutput = true
                        }
                    };

                    string err = "";
                    proc.OutputDataReceived += (sender, args) => { if (args.Data != null) err += args.Data + "\n"; };
                    proc.ErrorDataReceived += (sender, args) => { if (args.Data != null) err += args.Data + "\n"; };

                    proc.Start();
                    proc.BeginOutputReadLine();
                    proc.BeginErrorReadLine();
                    proc.WaitForExit();

                    if (proc.ExitCode != 0)
                    {
                        Console.WriteLine($"[Darklua Error] exit code {proc.ExitCode}: {err}");
                        error = err;
                        return false;
                    }

                    if (!File.Exists(workingFile))
                    {
                        error = "Failed to create transpiled working file.";
                        return false;
                    }
                }

                var transpiledSource = File.ReadAllText(workingFile);
                try
                {
                    var tree = LuaSyntaxTree.ParseText(transpiledSource, new LuaParseOptions(LuaSyntaxOptions.All));
                    var folded = tree.GetRoot().ConstantFold(ConstantFoldingOptions.Default).NormalizeWhitespace().ToFullString();
                    File.WriteAllText(workingFile, folded);
                }
                catch
                {
                    File.WriteAllText(workingFile, transpiledSource);
                }

                var inputsrc = File.Exists(workingFile) ? File.ReadAllText(workingFile) : source;
                var strRewrite = StringToLocal.RewriteStructured(inputsrc, settings);
                var encResult = strRewrite.encResult;

                string finalHeader;
                if (!encResult.HasStrings)
                {
                    finalHeader = "\nlocal Strings_Table = {};\n";
                }
                else if (!settings.EncryptStrings)
                {
                    finalHeader = $"\nlocal Strings_Table = {{ {encResult.CiphertextTable} }};\n";
                }
                else
                {
                    finalHeader = $@"
local _bx_ = bit and bit.bxor or bit32 and bit32.bxor;
local GetXOR = _bx_ or function(a,b)
    local p,c=1,0
    while a>0 and b>0 do
        local ra,rb=a%2,b%2
        if ra~=rb then c=c+p end
        a,b,p=(a-ra)/2,(b-rb)/2,p*2
    end
    if a<b then a=b end
    while a>0 do
        local ra=a%2
        if ra>0 then c=c+p end
        a,p=(a-ra)/2,p*2
    end
    return c
end

local DecryptStringForm = function(fVariable, input, TableLen, pm, pa)
	local cache = __WB_CACHE_GLOBAL__;
	local cached = cache[input];
	if cached then
		return cached;
	end;
	local b_fn = string.byte;
	local c_fn = string.char;
	local parts = {{}};
	for g = 1, #input do
		local x = (g - 1) % TableLen + 1;
		local k = b_fn(fVariable, x);
		local posTerm = (g * pm + pa) % 256;
		parts[g] = c_fn(GetXOR(GetXOR(b_fn(input, g), k), posTerm));
	end;
	local res = table.concat(parts);
	cache[input] = res;
	return res;
end;

local DecryptKey = {encResult.KeyString};
local KeyLength = {encResult.KeyLength};
local RawStrings_Table = {{ {encResult.CiphertextTable} }};
local decCache = {{}};
local Strings_Table = setmetatable({{}}, {{
	__index = function(_, idx)
		local cached = decCache[idx];
		if cached then return cached end;
		local enc = RawStrings_Table[idx];
		if enc then
			local val = DecryptStringForm(DecryptKey, enc, KeyLength, {encResult.PosMul}, {encResult.PosAdd});
			RawStrings_Table[idx] = nil;
			decCache[idx] = val;
			return val;
		end;
	end,
	__metatable = false,
	__newindex = function() end
}});
";
                }
                var FINAL = finalHeader + strRewrite.rewrittenSource;
                File.WriteAllText(workingFile, FINAL);

                var headChunk = new Deserializer(LuaCompiler.Compile(FINAL)).DecodeFile();
                var allInstructions = new List<Instruction>();
                var allPrototypes = new HashSet<Chunk>();
                var prototypeId = 0;
                var stack = new Stack<Chunk>();
                stack.Push(headChunk);

                while (stack.Count > 0)
                {
                    ++prototypeId;

                    var currentPrototype = stack.Pop();
                    currentPrototype.PrototypeId = prototypeId;
                    allInstructions.AddRange(currentPrototype.Instructions);

                    foreach (var proto in currentPrototype.Functions)
                    {
                        proto.ObfuscatedEnvironmentNames = headChunk.ObfuscatedEnvironmentNames;
                        stack.Push(proto);
                    }
                }

                foreach (var instruction in allInstructions)
                {
                    instruction.Untouched = true;
                }

                SecurityPipeline.ObfuscateControlFlow(allPrototypes);

                ObfuscationContext context = new ObfuscationContext(headChunk);
                new SecurityPipeline().EnableSecurity(headChunk, settings, context);

                stack = new Stack<Chunk>();
                stack.Push(headChunk);
                prototypeId = 0;

                while (stack.Count > 0)
                {
                    ++prototypeId;

                    var currentPrototype = stack.Pop();
                    currentPrototype.PrototypeId = prototypeId;

                    allPrototypes.Add(currentPrototype);

                    foreach (var proto in currentPrototype.Functions)
                    {
                        proto.ObfuscatedEnvironmentNames = headChunk.ObfuscatedEnvironmentNames;
                        stack.Push(proto);
                    }
                }

                void OutputListing(Chunk prototype, string depth)
                {
                    Console.WriteLine(depth + "-");
                    for (var index = 0; index < prototype.Instructions.Count; index++)
                    {
                        var x = prototype.Instructions[index];
                        Console.WriteLine("{5}[{4}]: {0} {1} {2} {3} | {6} {7} {8}", x.OpCode, x.A, x.B, x.C, index, depth,
                            x.ConstantReference?.Data, x.KBReference?.Data, x.KCReference?.Data);
                    }

                    foreach (var proto in prototype.Functions) OutputListing(proto, depth + "\t");
                }

                var vm = new Generator(context).GenerateVM(settings);
                var syntaxTree = LuaSyntaxTree.ParseText(vm, options: new LuaParseOptions(LuaSyntaxOptions.Lua51), path: path);
                var parseErrors = syntaxTree.GetDiagnostics().Where(d => d.Severity == Loretta.CodeAnalysis.DiagnosticSeverity.Error).ToList();
                if (parseErrors.Count > 0)
                {
                    var first = parseErrors[0];
                    var span = first.Location.GetLineSpan();
                    int ln = span.StartLinePosition.Line;
                    var lines = vm.Split('\n');
                    string ctx = string.Join("\n", lines.Skip(Math.Max(0, ln - 3)).Take(7));
                    throw new Exception($"Generated VM syntax error at line {ln + 1}: {first.GetMessage()}\n--- CONTEXT ---\n{ctx}");
                }

                File.WriteAllText(input, source);

                if (settings.ExtraCompression)
                {
                    syntaxTree = LuaSyntaxTree.ParseText(
                        Compression.Create(syntaxTree.Minify().GetRoot().ToFullString(), settings),
                        new LuaParseOptions(LuaSyntaxOptions.Lua51));
                }

                if (settings.EnhancedSecurity || settings.ExtraCompression)
                {
                    var f1 = new Flattener(true).Visit(syntaxTree.GetRoot());
                    var flattenedTree = GenericFlattener.CreateMainFlow(f1);
                    syntaxTree = LuaSyntaxTree.Create((LuaSyntaxNode)flattenedTree);
                }

                var min2 = syntaxTree.Minify().GetRoot().ToFullString();
                var rawOutput = "-- this file was protected using WraithByte\n" + min2;
                var finalOutput = StripSemicolons(rawOutput);
                File.WriteAllText(path + "/out.lua", finalOutput);

                error = "FINE";

                return true;
            }
            catch (Exception e)
            {
                File.WriteAllText(input, source);
                Console.WriteLine("ERROR");
                Console.WriteLine(e);

                error = e.ToString();
                return false;
            }
        }

        private static readonly Regex StrPatRegex = new(
            @"(?:--\[(=*)\[.*?\]\1\]|--[^\r\n]*|\[(=*)\[.*?\]\2\]|""(?:[^""\\]|\\.)*""|'(?:[^'\\]|\\.)*')",
            RegexOptions.Singleline | RegexOptions.Compiled);
        private static readonly Regex SemiBeforeKwRegex = new(
            @";\s*(else|end|then|until|do|repeat|local|return|break|while|for|if)\b",
            RegexOptions.Compiled);
        private static readonly Regex EndSemiRegex = new(@"\bend\s*;\s*", RegexOptions.Compiled);
        private static readonly Regex MultiSpaceRegex = new(@"[ \t]+", RegexOptions.Compiled);
        private static readonly Regex EndEndRegex = new(@"\bend\s+end\b", RegexOptions.Compiled);
        private static readonly Regex CloseParenSpaceRegex = new(@"\)\s+", RegexOptions.Compiled);
        private static readonly Regex CloseBracketSpaceRegex = new(@"\]\s+", RegexOptions.Compiled);

        public static string StripSemicolons(string code)
        {
            var sb = new StringBuilder(code.Length);
            int lastEnd = 0;
            foreach (Match m in StrPatRegex.Matches(code))
            {
                if (m.Index > lastEnd)
                    CleanCodeSegment(sb, code.Substring(lastEnd, m.Index - lastEnd));
                sb.Append(m.Value);
                lastEnd = m.Index + m.Length;
            }
            if (lastEnd < code.Length)
                CleanCodeSegment(sb, code.Substring(lastEnd));
            return sb.ToString();
        }

        private static void CleanCodeSegment(StringBuilder sb, string nonStr)
        {
            nonStr = SemiBeforeKwRegex.Replace(nonStr, " $1 ");
            nonStr = EndSemiRegex.Replace(nonStr, " end ");
            nonStr = nonStr.Replace(';', ' ');
            nonStr = MultiSpaceRegex.Replace(nonStr, " ");
            nonStr = EndEndRegex.Replace(nonStr, "end end");
            nonStr = CloseParenSpaceRegex.Replace(nonStr, ")");
            nonStr = CloseBracketSpaceRegex.Replace(nonStr, "]");
            sb.Append(nonStr);
        }
    }
}