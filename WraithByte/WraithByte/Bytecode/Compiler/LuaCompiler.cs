using WraithByte.CompilerTools;
using System;
using System.IO;
using System.Text;
using System.Threading;

namespace WraithByte.Compiler;

/// <summary>Portable, compile-only Lua 5.1 frontend. Does not execute the submitted source.</summary>
public static class LuaCompiler
{
    private static readonly AsyncLocal<(string Path, int Timeout)?> Current = new();

    public static IDisposable Configure(string executable, int timeoutSeconds)
    {
        var previous = Current.Value;
        Current.Value = (executable, timeoutSeconds);
        return new Scope(() => Current.Value = previous);
    }

    public static byte[] Compile(string source)
    {
        var config = Current.Value;
        var executable = ExternalTool.Resolve(config?.Path, "WB_LUAC", "luac");
        var dir = Path.Combine(Path.GetTempPath(), "wraithbyte-compile", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var input = Path.Combine(dir, "input.lua");
            var output = Path.Combine(dir, "chunk.luac");
            File.WriteAllText(input, source, new UTF8Encoding(false, true));
            ExternalTool.Run(executable, new[] { "-s", "-o", output, input }, config?.Timeout ?? 60);
            var bytes = File.ReadAllBytes(output);
            if (bytes.Length < 12 || bytes[0] != 27 || bytes[1] != 76 || bytes[2] != 117 || bytes[3] != 97 || bytes[4] != 0x51)
                throw new InvalidDataException("The compiler must produce standard Lua 5.1 bytecode. Lua 5.2+, LuaJIT and Luau bytecode are different formats.");
            return bytes;
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    private sealed class Scope(Action restore) : IDisposable
    {
        private Action _restore = restore;
        public void Dispose() => Interlocked.Exchange(ref _restore, null)?.Invoke();
    }
}
