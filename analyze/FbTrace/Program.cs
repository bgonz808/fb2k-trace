// fb2k-trace's analyzer, stage 2 (TraceProcessing). First question: who commits memory, gives it
// back, and touches pages first, by call stack, in one process - with our modules apart from
// everything else.
//
//   FbTrace <trace.etl> <pid> [folder with our DLLs and their PDBs]
//
// Function names: from the trace's symbol data when it has it (recorded with the images'
// identities - WPR); otherwise our modules' frames are named from the PDB beside each DLL in the
// folder (llvm-symbolizer), and everything else stays module+offset.
using System.Diagnostics;
using Microsoft.Windows.EventTracing;
using Microsoft.Windows.EventTracing.Memory;
using Microsoft.Windows.EventTracing.Symbols;

if (args.Length < 2)
{
    Console.Error.WriteLine("usage: FbTrace <trace.etl> <pid> [folder with our DLLs and PDBs]");
    return 2;
}
var path = args[0];
var pid = int.Parse(args[1]);
var ourFolder = args.Length > 2 ? args[2] : null;
var ours = ourFolder != null
    ? Directory.GetFiles(ourFolder, "*.dll").ToDictionary(f => Path.GetFileName(f), f => f, StringComparer.OrdinalIgnoreCase)
    : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
var generic = new[] { "ntoskrnl", "ntdll", "kernelbase", "kernel32", "ucrtbase", "vcruntime140", "msvcp140", "hal" };

var clock = Stopwatch.StartNew();
using var trace = TraceProcessor.Create(path, new TraceProcessorSettings { AllowLostEvents = true });
var commits = trace.UseCommitData();
var references = trace.UseReferenceSetData();
var symbols = trace.UseSymbols();
trace.Process();
var processed = clock.Elapsed.TotalSeconds;
var named = false;
if (ourFolder != null)
{
    try
    {
        await symbols.Result.LoadSymbolsAsync(new SymCachePath(Path.Combine(Path.GetTempPath(), "fb2k-trace-symcache")),
                                              new RawSymbolPath(ourFolder));
        named = true;
    }
    catch (InvalidOperationException)
    {
        Console.WriteLine("(no symbol data in this trace - recorded without the images' identities: our frames named from our PDBs)");
    }
}

// A stack as the frames outside the allocators: (module, offset, name if the trace named it).
List<(string module, long offset, string? function)> Frames(IStackSnapshot? stack)
{
    var frames = new List<(string, long, string?)>();
    if (stack == null) return frames;
    foreach (var frame in stack.Frames)
    {
        var image = frame.Image;
        var module = image?.FileName ?? "?";
        if (generic.Any(g => module.StartsWith(g, StringComparison.OrdinalIgnoreCase))) continue;
        var offset = image != null ? frame.Address.Value - image.AddressRange.BaseAddress.Value : frame.Address.Value;
        frames.Add((module, offset, named ? frame.Symbol?.FunctionName : null));
        if (frames.Count == 6) break;
    }
    return frames;
}

var names = new Dictionary<(string, long), string>();
void NameOurs(IEnumerable<List<(string module, long offset, string? function)>> stacks)
{
    foreach (var group in stacks.SelectMany(s => s).Where(f => f.function == null && ours.ContainsKey(f.module))
                 .Select(f => (f.module, f.offset)).Distinct().Where(f => !names.ContainsKey(f)).GroupBy(f => f.module))
    {
        var dll = ours[group.Key];
        var offsets = group.Select(f => f.offset).OrderBy(o => o).ToList();
        foreach (var (offset, name) in offsets.Zip(Symbolize(dll, offsets))) names[(group.Key, offset)] = name;
    }
}

string Show(List<(string module, long offset, string? function)> frames) => frames.Count == 0
    ? "(allocator frames only)"
    : string.Join(" <- ", frames.Select(f => f.function != null ? $"{f.module}!{f.function}"
                                           : names.TryGetValue((f.module, f.offset), out var n) ? $"{f.module}!{n}" : $"{f.module}+0x{f.offset:x}"));

void Top(string title, List<(List<(string module, long offset, string? function)> frames, long bytes)> items)
{
    var groups = items.GroupBy(i => string.Join("|", i.frames.Select(f => $"{f.module}+{f.offset}")))
        .Select(g => (frames: g.First().frames, bytes: g.Sum(i => i.bytes), count: g.Count()))
        .OrderByDescending(g => g.bytes).ToList();
    NameOurs(groups.Take(12).Select(g => g.frames));
    var oursBytes = groups.Where(g => g.frames.Any(f => ours.ContainsKey(f.module))).Sum(g => g.bytes);
    var total = groups.Sum(g => g.bytes);
    Console.WriteLine($"== {title}: {total / 1048576.0:F1} MB in {groups.Sum(g => g.count)} events - ours {oursBytes / 1048576.0:F1} MB, everything else {(total - oursBytes) / 1048576.0:F1} MB");
    foreach (var (frames, bytes, count) in groups.Take(12))
    {
        Console.WriteLine($"{bytes / 1048576.0,8:F1} MB {count,7}  {Show(frames)}");
    }
}

var lifetimes = commits.Result.CommitLifetimes.Where(c => c.Process?.Id == pid).ToList();
Top("committed", lifetimes.Where(c => c.CommitEvent != null).Select(c => (Frames(c.CommitEvent!.Stack), c.AddressRange.Size.Bytes)).ToList());
Top("given back", lifetimes.Where(c => c.DecommitEvent != null).Select(c => (Frames(c.DecommitEvent!.Stack), c.AddressRange.Size.Bytes)).ToList());
var pages = references.Result.Intervals.SelectMany(i => i.PageAccesses).Where(p => p.ImpactedProcess?.Id == pid).ToList();
if (pages.Count > 0)
{
    Top("pages accessed", pages.Select(p => (Frames(p.AccessingStack), 4096L)).ToList());
}
else
{
    Console.WriteLine("(no page accesses: the trace was recorded without the reference set - kernel flag REFSET)");
}
Console.WriteLine($"processed in {processed:F1} s; all in {clock.Elapsed.TotalSeconds:F1} s");
return 0;

// Our DLL's offsets -> function names, from the PDB beside it (llvm-symbolizer).
static List<string> Symbolize(string dll, List<long> offsets)
{
    var symbolizer = @"C:\Program Files\LLVM\bin\llvm-symbolizer.exe";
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
