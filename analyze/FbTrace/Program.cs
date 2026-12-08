// fb2k-trace's analyzer, stage 2 (TraceProcessing): who commits memory, gives it back, and
// touches pages first, by call stack, in one process - with our modules apart from everything else.
//
//   FbTrace <trace.etl> <pid> [folder with our DLLs and their PDBs] [--no-ms-symbols] [--retained]
//
// --resources: foo_out_chromecast's Resources samples as rates, and context switches by thread (Resources.cs).
// --gpu: the graphics kernel's events (the Gpu profile) by kind, with their fields (Gpu.cs).
// --wakes (a trace of the Cpu profile): every wake of this process's threads by what ended its wait and
// where it waited; empty wakes; the UI thread's long runs, long waits and waits for a processor; the
// threads of other processes this one woke (Wakes.cs).
// --retained (a trace of the Retained profile, spanning a cast, its stop and after): what is still
// held at the end - memory committed during the trace and never given back, threads made during it
// and still alive - each by the stack that made it; and the graphics kernel's events by kind.
//
// Function names, when the trace carries the images' identities (WPR records them):
// - Microsoft's own images: from Microsoft's public symbol server - only those this process's
//   stacks pass through, and only images made by Microsoft: never ours, foobar2000's or another
//   plugin's (their names stay on this machine; excludedImages matches file names - tested). Each PDB is transcoded once into a compact symcache and the PDB is then deleted; the
//   cache (%LOCALAPPDATA%\foo_out_chromecast-dev\symbols) is kept under 2 GB, oldest out first.
// - ours: from the PDB beside each DLL in the folder (llvm-symbolizer).
// - everything else (foobar2000, other plugins, drivers): module+offset.
// First touches (pages Windows zeroes at a first access) are counted from the raw page-fault
// events with their stacks: the reference set would need WPR's file mode (a copy on disk).
using System.Diagnostics;
using Microsoft.Windows.EventTracing;
using Microsoft.Windows.EventTracing.Events;
using Microsoft.Windows.EventTracing.Memory;
using Microsoft.Windows.EventTracing.Processes;
using Microsoft.Windows.EventTracing.Symbols;

if (args.Length >= 2 && args[0] == "--ms-modules" && int.TryParse(args[1], out var live))
{
    return Symbols.ListMicrosoftModules(live);  // (a running process's Microsoft-made modules)
}
if (args.Length >= 1 && args[0] == "--fb2k-symbols")
{
    if (args.Length < 3)
    {
        Console.Error.WriteLine("usage: FbTrace --fb2k-symbols <version, e.g. 2.26.3> <x64|x86|arm64ec>");
        return 2;
    }
    return await Symbols.FetchFb2kAsync(args[1], args[2]);  // (Symbols.cs: foobar2000's published PDBs)
}
if (args.Length < 2)
{
    Console.Error.WriteLine("usage: FbTrace <trace.etl> <pid> [folder with our DLLs and PDBs] [--no-ms-symbols]");
    return 2;
}
var path = args[0];
var pid = int.Parse(args[1]);
if (args.Contains("--resources"))
{
    return Resources.Run(path, pid);  // (Resources.cs: our sampler's events and the context switches)
}
if (args.Contains("--startup"))
{
    return await Startup.Run(path, pid, args);  // (Startup.cs: the start-up timeline, the herd, births, CPU by component)
}
if (args.Contains("--wakes"))
{
    return await Wakes.Run(path, pid, args);  // (Wakes.cs: why each thread ran, and the UI thread's stalls)
}
if (args.Contains("--gpu"))
{
    var waitAt = Array.IndexOf(args, "--wait-ms");
    var waitMs = waitAt >= 0 && waitAt + 1 < args.Length && double.TryParse(args[waitAt + 1], out var w) ? w : 20;
    return Gpu.Run(path, pid, waitMs);  // (Gpu.cs: who had the card when, and who waited on whom)
}
var ourFolder = args.Length > 2 && !args[2].StartsWith("--") ? args[2] : null;
var msSymbols = !args.Contains("--no-ms-symbols");
var retained = args.Contains("--retained");
var depthAt = Array.IndexOf(args, "--depth");
var depth = depthAt >= 0 && depthAt + 1 < args.Length && int.TryParse(args[depthAt + 1], out var asked) ? asked : 6;
var ours = ourFolder != null
    ? Directory.GetFiles(ourFolder, "*.dll").ToDictionary(f => Path.GetFileName(f), f => f, StringComparer.OrdinalIgnoreCase)
    : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
var generic = new[] { "ntoskrnl", "ntdll", "kernelbase", "kernel32", "ucrtbase", "vcruntime140", "msvcp140", "hal" };

var clock = Stopwatch.StartNew();
using var trace = TraceProcessor.Create(path, new TraceProcessorSettings { AllowLostEvents = true });
var commits = trace.UseCommitData();
var symbols = trace.UseSymbols();
var processes = trace.UseProcesses();
var classic = trace.UseClassicEvents();
var threads = trace.UseThreads();
var genericEvents = retained ? trace.UseGenericEvents() : null;
trace.Process();
var processed = clock.Elapsed.TotalSeconds;

var target = processes.Result.Processes.FirstOrDefault(p => p.Id == pid);
// --window <from>-<to>: seconds into the trace; faults and commits outside it are left out (a cast's start
// and its steady part, apart).
var windowAt = Array.IndexOf(args, "--window");
var (windowFrom, windowTo) = (0.0, double.MaxValue);
if (windowAt >= 0 && windowAt + 1 < args.Length && args[windowAt + 1].Split('-') is [var from, var to])
{
    (windowFrom, windowTo) = (double.Parse(from, System.Globalization.CultureInfo.InvariantCulture),
                              double.Parse(to, System.Globalization.CultureInfo.InvariantCulture));
}
bool InWindow(TraceTimestamp? at) => at is { } t && (double)t.RelativeTimestamp.TotalSeconds >= windowFrom &&
                                     (double)t.RelativeTimestamp.TotalSeconds < windowTo;
var lifetimes = commits.Result.CommitLifetimes.Where(c => c.Process?.Id == pid && (windowAt < 0 || InWindow(c.CommitEvent?.Timestamp) || InWindow(c.DecommitEvent?.Timestamp))).ToList();
var pageFault = new Guid("3d6fa8d3-fe05-11d0-9dda-00c04fd7ba7c");
var faults = classic.Result.Events.Where(e => e.ProviderId == pageFault && (e.ProcessId == pid || e.Process?.Id == pid) && InWindow(e.Timestamp)).ToList();
if (windowAt >= 0)
{
    Console.WriteLine($"window: {windowFrom:F1}-{(windowTo == double.MaxValue ? "end" : windowTo.ToString("F1"))} s into the trace: {faults.Count} page-fault events of process {pid}");
}
// Names for the frames of this process's stacks (Symbols.cs): Microsoft's images from Microsoft's
// server (unless --no-ms-symbols), foobar2000's from its fetched PDBs; every other image left out.
var stacks = lifetimes.SelectMany(c => new[] { c.CommitEvent?.Stack, c.DecommitEvent?.Stack }).Concat(faults.Select(e => e.Stack))
    .Concat(threads.Result.Threads.Where(t => t.ProcessId == pid).Select(t => t.CreateStack))
    .Concat(genericEvents?.Result.Events.Where(e => e.ProcessId == pid).Select(e => e.Stack) ?? Enumerable.Empty<IStackSnapshot?>());
var named = await Symbols.LoadAsync(symbols.Result, processes.Result.Processes, target, stacks, msSymbols);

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
        // Kernel drivers (the graphics memory manager's backing store, say): the user-mode frames
        // below them say whose it is.
        if (module.EndsWith(".sys", StringComparison.OrdinalIgnoreCase)) continue;
        var offset = image != null ? frame.Address.Value - image.AddressRange.BaseAddress.Value : frame.Address.Value;
        frames.Add((module, offset, named ? frame.Symbol?.FunctionName : null));
        if (frames.Count == depth) break;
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
        foreach (var (offset, name) in offsets.Zip(Symbolizer.Names(dll, offsets))) names[(group.Key, offset)] = name;
    }
}

string Show(List<(string module, long offset, string? function)> frames) => frames.Count == 0
    ? "(allocator frames only)"
    : string.Join(" <- ", frames.Select(f => f.function != null ? $"{f.module}!{f.function}"
                                           : names.TryGetValue((f.module, f.offset), out var n) ? $"{f.module}!{n}" : $"{f.module}+0x{f.offset:x}"));

void Top(string title, string unit, List<(List<(string module, long offset, string? function)> frames, long bytes)> items)
{
    var groups = items.GroupBy(i => string.Join("|", i.frames.Select(f => $"{f.module}+{f.offset}")))
        .Select(g => (frames: g.First().frames, bytes: g.Sum(i => i.bytes), count: g.Count()))
        .OrderByDescending(g => g.bytes).ToList();
    NameOurs(groups.Take(12).Select(g => g.frames));
    var oursBytes = groups.Where(g => g.frames.Any(f => ours.ContainsKey(f.module))).Sum(g => g.bytes);
    var total = groups.Sum(g => g.bytes);
    Console.WriteLine($"== {title}: {total / 1048576.0:F1} MB in {groups.Sum(g => g.count)} {unit} - ours {oursBytes / 1048576.0:F1} MB, everything else {(total - oursBytes) / 1048576.0:F1} MB");
    foreach (var (frames, bytes, count) in groups.Take(12))
    {
        Console.WriteLine($"{bytes / 1048576.0,8:F1} MB {count,7}  {Show(frames)}");
    }
}

// Lifetimes: each committed byte from its commit to its decommit, so one call later freed in parts
// is several pieces, and "given back" counts only bytes that were committed (xperf counts each free
// call's whole range, reserved-only parts included).
Top("committed", "pieces", lifetimes.Where(c => c.CommitEvent != null).Select(c => (Frames(c.CommitEvent!.Stack), c.AddressRange.Size.Bytes)).ToList());
Top("given back", "pieces", lifetimes.Where(c => c.DecommitEvent != null).Select(c => (Frames(c.DecommitEvent!.Stack), c.AddressRange.Size.Bytes)).ToList());

Console.WriteLine("page-fault events by kind (id): " + string.Join(", ", faults.GroupBy(e => e.Id).OrderByDescending(g => g.Count())
    .Select(g => $"#{g.Key}{(string.IsNullOrEmpty(g.First().Name) ? "" : " " + g.First().Name)} {g.Count()} ({g.Count(e => e.Stack == null)} without a stack)")));
// The recorder's own memory buffers are zeroed as events fill them, on whichever thread writes
// the event (ours write many): faults under the kernel's ETW writer are the trace's, not anyone's
// churn. Told apart only with Microsoft's symbols (ntoskrnl's function names).
bool Recorders(IClassicEvent e) => named && e.Stack != null && e.Stack.Frames.Any(f =>
    (f.Image?.FileName?.StartsWith("ntoskrnl", StringComparison.OrdinalIgnoreCase) ?? false) &&
    (f.Symbol?.FunctionName?.StartsWith("Etwp", StringComparison.Ordinal) ?? false));
var recorder = faults.Count(e => e.Id == 11 && Recorders(e));
Console.WriteLine(named
    ? $"(the recorder's own buffers, first touched as events were written: {recorder * 4096 / 1048576.0:F1} MB in {recorder} faults - left out below)"
    : "(the recorder's own buffers are not told apart without Microsoft's symbols: they are in the figures below)");
Top("first touched (demand-zero faults, 4 KB each)", "faults", faults.Where(e => e.Id == 11 && !Recorders(e)).Select(e => (Frames(e.Stack), 4096L)).ToList());
// Pages still in memory but out of the process's view (trimmed, or a mapping made again): no
// zeroing, no disk, but each is a fault - a section mapped anew every frame shows up here.
Top("taken back (transition faults, 4 KB each)", "faults", faults.Where(e => e.Id == 10).Select(e => (Frames(e.Stack), 4096L)).ToList());
if (retained)
{
    // Committed during the trace and never given back by its end: what stays.
    Top("still committed at the end", "pieces",
        lifetimes.Where(c => c.CommitEvent != null && c.DecommitEvent == null)
            .Select(c => (Frames(c.CommitEvent!.Stack), c.AddressRange.Size.Bytes)).ToList());
    // Threads made during the trace and alive at its end, by the stack that made them.
    var made = threads.Result.Threads.Where(t => t.ProcessId == pid && t.CreateStack != null && t.ExitTime == null).ToList();
    Console.WriteLine($"== threads made during the trace and alive at its end: {made.Count}");
    foreach (var group in made.GroupBy(t => $"{(string.IsNullOrEmpty(t.Name) ? "(unnamed)" : t.Name)} | starts {StartOf(t)} | made by {Show(CreatorFrames(t.CreateStack))}")
                 .OrderByDescending(g => g.Count()).Take(16))
    {
        Console.WriteLine($"{group.Count(),5}  {group.Key}");
    }
    // The graphics kernel's events for this process, by kind: what GPU memory lifetimes are made of.
    var allGpu = genericEvents!.Result.Events.Where(e => e.ProviderName == "Microsoft-Windows-DxgKrnl").ToList();
    Console.WriteLine($"(graphics kernel events in the trace: {allGpu.Count}; by process: " +
                      string.Join(", ", allGpu.GroupBy(e => e.ProcessId).OrderByDescending(g => g.Count()).Take(6).Select(g => $"{g.Key} {g.Count()}")) + ")");
    var gpu = allGpu.Where(e => e.ProcessId == pid).ToList();
    Console.WriteLine($"== graphics kernel events for the process: {gpu.Count}");
    foreach (var group in gpu.GroupBy(e => $"{e.TaskName}/{e.OpcodeName} (id {e.Id}): " +
                                          string.Join(",", e.Fields.Select(f => f.Name).Take(8)))
                 .OrderByDescending(g => g.Count()).Take(14))
    {
        Console.WriteLine($"{group.Count(),7}  {group.Key}");
    }
}
Console.WriteLine($"processed in {processed:F1} s; all in {clock.Elapsed.TotalSeconds:F1} s");

// A thread's start: its function's name when known, else module+offset.
string StartOf(IThread thread)
{
    try
    {
        var frame = thread.StartFrame;
        if (named && frame.Symbol?.FunctionName != null) return $"{frame.Image?.FileName}!{frame.Symbol.FunctionName}";
        return frame.Image != null ? $"{frame.Image.FileName}+0x{frame.Address.Value - frame.Image.AddressRange.BaseAddress.Value:x}" : "?";
    }
    catch (InvalidOperationException) { return "?"; }
}

// Who made a thread: the creating stack's frames past the kernel's and the loader's own.
List<(string module, long offset, string? function)> CreatorFrames(IStackSnapshot? stack) => Frames(stack);

return 0;
