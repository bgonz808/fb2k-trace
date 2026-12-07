// Our DLLs' offsets -> function names, from the PDB beside each DLL (llvm-symbolizer). Shared by the
// modes: Microsoft's images are named from Microsoft's symbols (Program.cs), never ours.
using System.Diagnostics;

static class Symbolizer
{
    // llvm-symbolizer: on the PATH, else where LLVM installs itself (%ProgramFiles%\LLVM\bin).
    public static string Find()
    {
        const string name = "llvm-symbolizer.exe";
        foreach (var folder in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator))
        {
            if (folder.Length == 0) continue;
            var candidate = Path.Combine(folder.Trim(), name);
            if (File.Exists(candidate)) return candidate;
        }
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "LLVM", "bin", name);
    }

    // One name per offset (in order); "+0x..." where the symbolizer or the PDB has none.
    public static List<string> Names(string dll, List<long> offsets)
    {
        var symbolizer = Find();
        if (!File.Exists(symbolizer) || offsets.Count == 0) return offsets.Select(o => $"+0x{o:x}").ToList();
        var bytes = File.ReadAllBytes(dll);
        var pe = BitConverter.ToInt32(bytes, 0x3C);
        var wide = BitConverter.ToUInt16(bytes, pe + 24) == 0x20B;
        var preferred = wide ? (long)BitConverter.ToUInt64(bytes, pe + 24 + 24) : BitConverter.ToUInt32(bytes, pe + 24 + 28);
        var start = new ProcessStartInfo(symbolizer)
        {
            RedirectStandardOutput = true, UseShellExecute = false, CreateNoWindow = true,
        };
        foreach (var argument in new[] { $"--obj={dll}", "--functions=short", "--demangle", "--no-inlines", "--output-style=GNU" })
            start.ArgumentList.Add(argument);
        foreach (var offset in offsets) start.ArgumentList.Add($"0x{preferred + offset:x}");
        using var process = Process.Start(start)!;
        var lines = process.StandardOutput.ReadToEnd().Split('\n', StringSplitOptions.TrimEntries);
        process.WaitForExit();
        return offsets.Select((o, i) => i * 2 < lines.Length && lines[i * 2].Length > 0 ? lines[i * 2] : $"+0x{o:x}").ToList();
    }
}
