using WraithByte;
using WraithByte.Obfuscation;
using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;

namespace WraithByte.CLI
{
    internal class Program
    {
        private static void Main(string[] args)
        {
            NativeLibrary.SetDllImportResolver(
                typeof(WraithByte.Compiler.Binding.Natives).Assembly,
                (libraryName, assembly, searchPath) =>
                {
                    if (libraryName == "LuaCompiler-O" || libraryName == "LuaCompiler-O.dll")
                    {
                        string fileName = RuntimeInformation.IsOSPlatform(OSPlatform.Linux)
                            ? "LuaCompiler-O.so"
                            : "LuaCompiler-O.dll";

                        string assemblyDir = Path.GetDirectoryName(assembly.Location) ?? ".";
                        string fullPath = Path.Combine(assemblyDir, fileName);

                        if (NativeLibrary.TryLoad(fullPath, out IntPtr handle))
                            return handle;

                        if (NativeLibrary.TryLoad(fileName, assembly, searchPath, out handle))
                            return handle;

                        if (NativeLibrary.TryLoad(libraryName, assembly, searchPath, out handle))
                            return handle;

                        return IntPtr.Zero;
                    }
                    return IntPtr.Zero;
                });

            var settings = new ObfuscationSettings();
            string inputFile = null;
            for (int i = 0; i < args.Length; i++)
            {
                var arg = args[i];
                if (arg == "--compression" || arg == "-c")
                    settings.ExtraCompression = true;
                else if (arg == "--dynamic-opcodes" || arg == "-d")
                    settings.DynamicOpcodeStructure = true;
                else if (arg == "--no-strings")
                    settings.EncryptStrings = false;
                else if (arg == "--no-security")
                    settings.EnhancedSecurity = false;
                else if (arg.StartsWith("--watermark="))
                    settings.Watermark = arg.Substring("--watermark=".Length);
                else if (arg == "--watermark" || arg == "-w")
                {
                    if (i + 1 < args.Length)
                        settings.Watermark = args[++i];
                }
                else if (arg.StartsWith("--platform="))
                    settings.TargetPlatform = arg.Substring("--platform=".Length);
                else if (arg == "--platform" || arg == "-p")
                {
                    if (i + 1 < args.Length)
                        settings.TargetPlatform = args[++i];
                }
                else if (arg == "--help" || arg == "-h")
                {
                    Console.WriteLine("Usage: WraithByte CLI <file.lua> [--compression] [--dynamic-opcodes] [--no-strings] [--no-security] [--platform <name>] [--watermark <text>]");
                    return;
                }
                else if (!arg.StartsWith("-") && inputFile == null)
                    inputFile = arg;
            }

            if (inputFile == null)
            {
                Console.WriteLine("Usage: WraithByte CLI <file.lua> [--compression] [--dynamic-opcodes] [--no-strings] [--no-security] [--platform <name>] [--watermark <text>]");
                Environment.ExitCode = 1;
                return;
            }

            Directory.CreateDirectory("temp");
            if (!WraithbyteEngine.Obfuscate("temp", inputFile, settings, out string err))
            {
                Console.WriteLine("ERR: " + err);
                Environment.ExitCode = 1;
                return;
            }

            File.Delete("out.lua");
            File.Move("temp/out.lua", "out.lua");
            Directory.Delete("temp", true);
            Console.WriteLine("Done!");
        }
    }
}
