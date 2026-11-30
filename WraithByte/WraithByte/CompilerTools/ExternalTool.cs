using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;

namespace WraithByte.CompilerTools;

/// <summary>Run a compiler, never a shell. Drain both pipes and bound execution time.</summary>
public static class ExternalTool
{
    public static string Resolve(string configured, string environmentVariable, string name)
    {
        var selected = string.IsNullOrWhiteSpace(configured)
            ? Environment.GetEnvironmentVariable(environmentVariable) : configured;
        if (!string.IsNullOrWhiteSpace(selected)) return selected;
        var local = Path.Combine(AppContext.BaseDirectory, name + (OperatingSystem.IsWindows() ? ".exe" : ""));
        return File.Exists(local) ? local : name;
    }

    public static string Run(string executable, IEnumerable<string> arguments, int timeoutSeconds = 60)
    {
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        foreach (var arg in arguments) start.ArgumentList.Add(arg);
        using var process = new Process { StartInfo = start };
        try { process.Start(); }
        catch (Win32Exception e)
        {
            throw new InvalidOperationException($"Cannot start '{executable}'. Install the tool or supply its executable path.", e);
        }
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(checked(timeoutSeconds * 1000)))
        {
            process.Kill(entireProcessTree: true);
            process.WaitForExit();
            throw new TimeoutException($"'{executable}' exceeded {timeoutSeconds} seconds.");
        }
        var output = stdout.GetAwaiter().GetResult();
        var errors = stderr.GetAwaiter().GetResult();
        if (process.ExitCode != 0)
            throw new InvalidOperationException($"'{executable}' failed ({process.ExitCode}).\n{errors}\n{output}".Trim());
        return output;
    }
}
