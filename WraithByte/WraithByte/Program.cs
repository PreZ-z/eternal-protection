using WraithByte.Bytecode;
using WraithByte.Bytecode.IR;
using WraithByte.Compiler;
using WraithByte.CompilerTools;
using WraithByte.ControlFlow;
using WraithByte.Obfuscation;
using WraithByte.Obfuscation.VM;
using WraithByte.Rewriters;
using Loretta.CodeAnalysis;
using Loretta.CodeAnalysis.Lua;
using Loretta.CodeAnalysis.Lua.Experimental;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace WraithByte;

public static class WraithbyteEngine
{
    // Retained for source compatibility of inactive legacy rewriters.
    public static Random Random = new();
    public static string String(int length)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        return new string(Enumerable.Range(0, length).Select(_ => alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)]).ToArray());
    }
    private static List<Chunk> Prototypes(Chunk root)
    {
        var result = new List<Chunk>();
        var visited = new HashSet<Chunk>();
        var stack = new Stack<Chunk>(); stack.Push(root);
        while (stack.Count > 0)
        {
            var item = stack.Pop();
            if (!visited.Add(item)) throw new InvalidDataException("Cyclic/shared prototype graph.");
            item.PrototypeId = result.Count + 1;
            result.Add(item);
            foreach (var child in item.Functions)
            {
                child.ObfuscatedEnvironmentNames = root.ObfuscatedEnvironmentNames;
                stack.Push(child);
            }
        }
        return result;
    }
    public static bool Obfuscate(string path, string input, ObfuscationSettings settings, out string error)
    {
        string stage = "input";
        try
        {
            if (!File.Exists(input)) throw new FileNotFoundException("Source file does not exist.", input);
            if (new FileInfo(input).Length > settings.MaxSourceBytes) throw new InvalidDataException("Source exceeds the configured byte limit.");
            settings.Statistics = new BuildStatistics();
            Directory.CreateDirectory(path);
            var source = File.ReadAllText(input, new UTF8Encoding(false, true));
            var copied = Path.Combine(path, "source.luau");
            var lowered = Path.Combine(path, "lowered.lua");
            File.WriteAllText(copied, source, new UTF8Encoding(false));
            var config = Path.Combine(AppContext.BaseDirectory, "darkluaconfig.json");
            if (!File.Exists(config)) throw new FileNotFoundException("Missing darkluaconfig.json.", config);
            using var compiler = LuaCompiler.Configure(settings.LuacPath, settings.ToolTimeoutSeconds);
            stage = "darklua";
            ExternalTool.Run(ExternalTool.Resolve(settings.DarkluaPath, "WB_DARKLUA", "darklua"),
                new[] { "process", "--config", config, copied, lowered }, settings.ToolTimeoutSeconds);
            stage = "literal normalization";
            var rewritten = StringToLocal.RewriteStructured(File.ReadAllText(lowered), settings);
            var normalized = rewritten.encResult.Prefix + rewritten.rewrittenSource;
            File.WriteAllText(Path.Combine(path, "normalized.lua"), normalized, new UTF8Encoding(false));
            stage = "Lua 5.1 compilation / IR";
            var root = new Deserializer(LuaCompiler.Compile(normalized)).DecodeFile();
            var prototypes = Prototypes(root);
            var instructions = prototypes.SelectMany(p => p.Instructions).ToList();
            foreach (var inst in instructions) { inst.Untouched = true; inst.IsUserCode = true; }
            settings.Statistics.InputPrototypeCount = prototypes.Count;
            settings.Statistics.InputInstructionCount = instructions.Count;
            stage = "control flow";
            if (settings.ControlFlowObfuscation) settings.Statistics.ReorderedBlockCount = BasicBlockReorder.Apply(prototypes);
            foreach (var prototype in prototypes)
                foreach (var instruction in prototype.Instructions) instruction.IsUserCode = true;
            IrValidator.Validate(prototypes);
            using var context = new ObfuscationContext(root);
            stage = "VM setup";
            new SecurityPipeline().EnableSecurity(root, settings, context);
            IrValidator.Validate(Prototypes(root));
            stage = "polymorphic bytecode / AEAD";
            var vm = new Generator(context).GenerateVM(settings);
            File.WriteAllText(Path.Combine(path, "vm.debug.lua"), vm);
            stage = "VM syntax validation";
            var tree = LuaSyntaxTree.ParseText(vm, new LuaParseOptions(LuaSyntaxOptions.Lua51));
            var failure = tree.GetDiagnostics().FirstOrDefault(x => x.Severity == DiagnosticSeverity.Error);
            if (failure != null) throw new InvalidDataException(failure.ToString());
            if (settings.ExtraCompression || settings.ExperimentalSourceFlattening)
                throw new NotSupportedException("Legacy source compression/flattening is not part of the wb-v3 pipeline.");
            stage = "final emission";
            var output = "-- WraithByte | wb-v3\n" + tree.Minify().GetRoot().ToFullString();
            if (Encoding.UTF8.GetByteCount(output) > settings.MaxOutputBytes) throw new InvalidDataException("Generated output exceeds the configured byte limit.");
            var finalTree = LuaSyntaxTree.ParseText(output, new LuaParseOptions(LuaSyntaxOptions.Lua51));
            failure = finalTree.GetDiagnostics().FirstOrDefault(x => x.Severity == DiagnosticSeverity.Error);
            if (failure != null) throw new InvalidDataException(failure.ToString());
            File.WriteAllText(Path.Combine(path, "out.lua"), output, new UTF8Encoding(false));
            error = "";
            return true;
        }
        catch (Exception exception)
        {
            error = $"[{stage}] {exception.GetType().Name}: {exception.Message}";
            return false;
        }
    }
}
