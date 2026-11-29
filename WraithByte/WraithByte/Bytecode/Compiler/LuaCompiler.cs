using WraithByte.Compiler.Binding;
using WraithByte.Compiler.Binding.Objects;
using System;
using System.Text;

namespace WraithByte.Compiler;

public class LuaCompiler
{
    private static readonly Encoding LuaEncoding = Encoding.GetEncoding(28591);

    public static byte[] Compile(string source)
    {
        var Compiler = new LuaBinding();

        var status = Compiler.LoadString(source);
        if (!status.Item1)
            throw new Exception(status.Item2.ToString());

        var function = (LuaFunction)status.Item2!;

        if (Compiler["string"] is not LuaTable stringTable || stringTable.Dictionary["dump"] is not LuaFunction dumpFunction)
            throw new Exception("Lua state error");

        var dumpedFunction = dumpFunction.Call(function);

        if (dumpedFunction.Length != 2 || dumpedFunction[0] is not string bytecode)
            throw new Exception("Couldn't dump function");

        return LuaEncoding.GetBytes(bytecode);
    }
}