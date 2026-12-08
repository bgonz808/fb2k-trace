// --startup: a process's start-up, from the moment it was created (a cpu trace that was already
// recording - the trace task's recording.txt says when). For a stampeding herd and for hangs:
//
// - a timeline in slices (--slice-ms, 50): CPU used, the peak of its threads runnable at once
//   (ready or running) against the processors there are, the longest wait for a processor,
//   threads born, images loaded, how long the UI thread ran;
// - the threads born, by the stack that made them (whose code asked for each);
// - CPU by component: each sample charged to the first module on its stack that is neither the
//   system's runtime nor Microsoft's - so a DLL's initialization is the DLL's;
// - the UI thread: when it first sat waiting for its messages (--ready-ms, 200: ready for input),
//   its longest run, its long waits other than for messages and who ended them.
//
//   FbTrace <trace.etl> <pid> [folder with our DLLs and PDBs] --startup [--for <s>] [--slice-ms 50]
//           [--ready-ms 200] [--top 12] [--depth 4]
using System.Globalization;
using Microsoft.Windows.EventTracing;
using Microsoft.Windows.EventTracing.Cpu;
using Microsoft.Windows.EventTracing.Processes;
using Microsoft.Windows.EventTracing.Symbols;

static class Startup
{
    static readonly string[] Generic =
        { "ntoskrnl", "ntdll", "kernelbase", "kernel32", "ucrtbase", "vcruntime140", "msvcp140", "hal", "win32u" };

    static double Ms(TraceTimestamp t) => (double)t.RelativeTimestamp.TotalMilliseconds;

    static double Number(string[] args, string name, double fallback)
    {
        var at = Array.IndexOf(args, name);
        return at >= 0 && at + 1 < args.Length &&
               double.TryParse(args[at + 1], NumberStyles.Float, CultureInfo.InvariantCulture, out var v) ? v : fallback;
    }

    public static async Task<int> Run(string path, int pid, string[] args)
    {
        var ourFolder = args.Length > 2 && !args[2].StartsWith("--") ? args[2] : null;
        var ours = ourFolder != null
            ? Directory.GetFiles(ourFolder, "*.dll").ToDictionary(f => Path.GetFileName(f), f => f, StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var sliceMs = Math.Max(Number(args, "--slice-ms", 50), 1);
        var readyMs = Number(args, "--ready-ms", 200);
        var top = (int)Number(args, "--top", 12);
        var depth = (int)Number(args, "--depth", 4);

        using var trace = TraceProcessor.Create(path, new TraceProcessorSettings { AllowLostEvents = true });
        var scheduling = trace.UseCpuSchedulingData();
        var sampling = trace.UseCpuSamplingData();
        var processes = trace.UseProcesses();
        var threads = trace.UseThreads();
        var symbols = trace.UseSymbols();
        trace.Process();

        var process = processes.Result.Processes.FirstOrDefault(p => p.Id == pid);
        if (process?.CreateTime is not { } created)
        {
            Console.WriteLine($"process {pid} did not start inside this trace: start the trace first (the task's recording.txt), then the program");
            return 1;
        }
        var start = Ms(created);
        var activity = scheduling.Result.ThreadActivity.Where(x => x.Process?.Id == pid).ToList();
        var end = activity.Count > 0 ? activity.Max(x => Ms(x.StopTime)) : start;
        end = Math.Min(end, start + Number(args, "--for", (end - start) / 1000) * 1000);
        var span = Math.Max(end - start, sliceMs);
        var samples = sampling.Result.Samples.Where(s => s.Process?.Id == pid && Ms(s.Timestamp) >= start && Ms(s.Timestamp) < end).ToList();
        var born = threads.Result.Threads.Where(t => t.ProcessId == pid && t.CreateTime.HasValue &&
                                                     Ms(t.CreateTime.Value) >= start && Ms(t.CreateTime.Value) < end).ToList();
        var ui = threads.Result.Threads.Where(t => t.ProcessId == pid)
            .OrderBy(t => t.CreateTime.HasValue ? Ms(t.CreateTime.Value) : double.MaxValue).ThenBy(t => t.Id).FirstOrDefault()?.Id ?? -1;
        var named = await Symbols.LoadAsync(symbols.Result, processes.Result.Processes, process,
                                            samples.Select(s => s.Stack).Concat(born.Select(t => t.CreateStack))
                                                .Concat(activity.Select(x => x.SwitchIn.Stack)),
                                            !args.Contains("--no-ms-symbols"));

        // Frames past the system's runtime, named where names are loaded; ours after, in one go.
        var names = new Dictionary<(string, long), string>();
        var pending = new HashSet<(string module, long offset)>();
        List<(string module, long offset)> Frames(IStackSnapshot? stack, bool runtimeToo = false)
        {
            var frames = new List<(string, long)>();
            if (stack == null) return frames;
            foreach (var frame in stack.Frames)
            {
                var image = frame.Image;
                var module = image?.FileName ?? "?";
                if (!runtimeToo && Generic.Any(g => module.StartsWith(g, StringComparison.OrdinalIgnoreCase))) continue;
                if (module.EndsWith(".sys", StringComparison.OrdinalIgnoreCase)) continue;
                var offset = image != null ? frame.Address.Value - image.AddressRange.BaseAddress.Value : frame.Address.Value;
                if (named && frame.Symbol?.FunctionName is { } function) names[(module, offset)] = function;
                else if (ours.ContainsKey(module)) pending.Add((module, offset));
                frames.Add((module, offset));
                if (frames.Count == depth) break;
            }
            return frames;
        }
        string Show(List<(string module, long offset)> frames) => frames.Count == 0
            ? "(the kernel's and runtime's frames only)"
            : string.Join(" <- ", frames.Select(f => names.TryGetValue(f, out var n) ? $"{f.module}!{n}" : $"{f.module}+0x{f.offset:x}"));
        void NameOurs()
        {
            foreach (var group in pending.Where(f => !names.ContainsKey(f)).GroupBy(f => f.module))
            {
                var offsets = group.Select(f => f.offset).OrderBy(o => o).ToList();
                foreach (var (offset, name) in offsets.Zip(Symbolizer.Names(ours[group.Key], offsets))) names[(group.Key, offset)] = name;
            }
        }

        // The component a sample belongs to: the first module from the top that is neither the
        // runtime's nor Microsoft's (a Microsoft library called by a component is the component's).
        var microsofts = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        string ComponentOf(IStackSnapshot? stack)
        {
            if (stack == null) return "(no stack)";
            string? first = null;
            foreach (var frame in stack.Frames)
            {
                var image = frame.Image;
                if (image == null || (ulong)frame.Address.Value >= 0xFFFF800000000000UL) continue;
                first ??= image.FileName;
                if (!microsofts.TryGetValue(image.FileName, out var isMicrosofts))
                    microsofts[image.FileName] = isMicrosofts = Symbols.Microsofts(image) ||
                        (image.Path ?? "").Contains(@"\DriverStore\", StringComparison.OrdinalIgnoreCase);
                if (!isMicrosofts) return image.FileName;
            }
            return first != null ? $"{first} (Microsoft's only)" : "(the kernel's only)";
        }

        // == The timeline: each activity is one stretch ready-then-running, [ready, stop).
        var slices = (int)Math.Ceiling(span / sliceMs);
        var busy = new double[slices];
        var peak = new int[slices];
        var longestReady = new double[slices];
        var uiRun = new double[slices];
        var events = new List<(double at, int delta)>();
        foreach (var x in activity)
        {
            var run0 = Math.Max(Ms(x.StartTime), start);
            var run1 = Math.Min(Ms(x.StopTime), end);
            var readyFor = x.ReadyDuration is { } r ? (double)r.TotalMilliseconds : 0;
            var ready0 = Math.Max(Ms(x.StartTime) - readyFor, start);
            if (run1 <= start || ready0 >= end) continue;
            events.Add((ready0, +1));
            events.Add((run1, -1));
            for (var s = (int)((run0 - start) / sliceMs); s < slices && start + s * sliceMs < run1; ++s)
            {
                var overlap = Math.Min(run1, start + (s + 1) * sliceMs) - Math.Max(run0, start + s * sliceMs);
                if (overlap <= 0) continue;
                busy[s] += overlap;
                if (x.SwitchIn.ThreadId == ui) uiRun[s] += overlap;
            }
            if (readyFor > 0 && run0 >= start)
            {
                var s = Math.Min((int)((run0 - start) / sliceMs), slices - 1);
                longestReady[s] = Math.Max(longestReady[s], readyFor);
            }
        }
        var running = 0;
        foreach (var (at, delta) in events.OrderBy(e => e.at).ThenBy(e => e.delta))
        {
            running += delta;
            var s = Math.Clamp((int)((at - start) / sliceMs), 0, slices - 1);
            peak[s] = Math.Max(peak[s], running);
        }
        // (a slice no change landed in keeps the count it was entered with)
        running = 0;
        var marks = events.OrderBy(e => e.at).ThenBy(e => e.delta).ToList();
        var mark = 0;
        for (var s = 0; s < slices; ++s)
        {
            peak[s] = Math.Max(peak[s], running);
            while (mark < marks.Count && marks[mark].at < start + (s + 1) * sliceMs) running += marks[mark++].delta;
        }
        int SliceOf(double at) => Math.Clamp((int)((at - start) / sliceMs), 0, slices - 1);
        var bornIn = new int[slices];
        foreach (var t in born) ++bornIn[SliceOf(Ms(t.CreateTime!.Value))];
        var loadedIn = new int[slices];
        foreach (var image in process.Images)
        {
            TraceTimestamp? loaded = null;
            try { loaded = image.LoadTime; } catch (InvalidOperationException) { }
            if (loaded is { } at && Ms(at) >= start && Ms(at) < end) ++loadedIn[SliceOf(Ms(at))];
        }

        var processors = Environment.ProcessorCount;
        var totalReady = activity.Sum(x => x.ReadyDuration is { } r && Ms(x.StartTime) >= start && Ms(x.StartTime) < end ? (double)r.TotalMilliseconds : 0);
        var worst = Enumerable.Range(0, slices).OrderByDescending(s => peak[s]).First();
        Console.WriteLine($"== start-up of {process.ImageName} ({pid}), created {start / 1000:F2} s into the trace, over {span / 1000:F2} s: " +
                          $"CPU {busy.Sum():F0} ms; at most {peak.Max()} of its threads runnable at once ({worst * sliceMs / 1000:F2} s in; " +
                          $"{processors} processors here); {totalReady:F0} ms waiting for a processor in all; " +
                          $"{born.Count} threads born, {loadedIn.Sum()} images loaded");
        Console.WriteLine($"timeline, {sliceMs:F0} ms slices (quiet ones left out): s in | CPU ms | runnable peak | longest ready ms | born | loaded | UI ran ms");
        for (var s = 0; s < slices; ++s)
        {
            if (busy[s] < sliceMs * 0.02 && bornIn[s] == 0 && loadedIn[s] == 0) continue;  // (under 2 % busy)
            var herd = peak[s] > processors ? "  herd" : "";
            Console.WriteLine($"  {s * sliceMs / 1000,6:F2} {busy[s],7:F1} {peak[s],6} {longestReady[s],8:F1} {bornIn[s],6} {loadedIn[s],6} {uiRun[s],8:F1}{herd}");
        }

        // == Threads born, by the stack that made them.
        var withStacks = born.Count(t => t.CreateStack != null);
        string StartOf(IThread thread)
        {
            try
            {
                var frame = thread.StartFrame;
                if (named && frame.Symbol?.FunctionName is { } function) return $"{frame.Image?.FileName}!{function}";
                return frame.Image != null ? $"{frame.Image.FileName}+0x{frame.Address.Value - frame.Image.AddressRange.BaseAddress.Value:x}" : "?";
            }
            catch (InvalidOperationException) { return "?"; }
        }
        var births = born.Select(t => (frames: Frames(t.CreateStack), t)).ToList();
        // == CPU by component, and each component's busiest functions.
        var byComponent = samples.GroupBy(s => ComponentOf(s.Stack)).OrderByDescending(g => g.Count()).ToList();
        var inside = byComponent.Take(top).ToDictionary(g => g.Key,
            g => g.Select(s => Frames(s.Stack, g.Key.EndsWith("(Microsoft's only)", StringComparison.Ordinal)))
                  .GroupBy(f => string.Join("|", f.Select(x => $"{x.module}+{x.offset}")))
                  .OrderByDescending(h => h.Count()).Take(2).Select(h => (frames: h.First(), count: h.Count())).ToList());
        NameOurs();
        if (withStacks > 0)
        {
            Console.WriteLine($"threads born during start-up: {born.Count}, by the stack that made them:");
            foreach (var g in births.GroupBy(b => string.Join("|", b.frames.Select(f => $"{f.module}+{f.offset}"))).OrderByDescending(g => g.Count()).Take(top))
            {
                var first = g.Min(b => Ms(b.t.CreateTime!.Value)) - start;
                Console.WriteLine($"  {g.Count(),4} (first {first / 1000:F2} s in)  {Show(g.First().frames)}");
            }
        }
        else
        {
            // (the cpu profile records no creation stacks: the function each thread started in says whose it is)
            Console.WriteLine($"threads born during start-up: {born.Count}, by the function they started in (no creation stacks in this profile):");
            foreach (var g in born.GroupBy(StartOf).OrderByDescending(g => g.Count()).Take(top))
            {
                var first = g.Min(t => Ms(t.CreateTime!.Value)) - start;
                Console.WriteLine($"  {g.Count(),4} (first {first / 1000:F2} s in)  {g.Key}");
            }
        }
        Console.WriteLine($"CPU by component during start-up: {samples.Count} samples");
        foreach (var g in byComponent.Take(top).Concat(byComponent.Skip(top).Where(g => ours.ContainsKey(g.Key))))
        {
            Console.WriteLine($"  {g.Count(),6}  {g.Key}");
            if (!inside.TryGetValue(g.Key, out var busiest)) continue;
            foreach (var (frames, count) in busiest) Console.WriteLine($"          {count,6}  {Show(frames)}");
        }

        // == The UI thread: ready for input when it first waits for its messages that long.
        var uiActs = activity.Where(x => x.SwitchIn.ThreadId == ui).OrderBy(x => Ms(x.StartTime)).ToList();
        double? readyAt = null;
        double longestRun = 0, longestWait = 0;
        string longestWaitBy = "";
        foreach (var x in uiActs)
        {
            longestRun = Math.Max(longestRun, (double)x.Duration.TotalMilliseconds);
            var waited = x.WaitingDuration is { } w ? (double)w.TotalMilliseconds : 0;
            var (call, rest) = MessageWait(x.SwitchIn.Stack, named);
            if (rest && waited >= readyMs && readyAt == null) readyAt = Ms(x.StartTime) - waited - start;
            if (!rest && waited > longestWait && Ms(x.StartTime) - waited >= start)
            {
                longestWait = waited;
                var by = x.ReadyingProcess;
                longestWaitBy = x.ReadyThreadEvent is { IsExecutingDeferredProcedureCall: true } ? "a timer or device (DPC)"
                    : by == null ? "?" : by.Id == pid ? $"its thread {x.ReadyingThread?.Id}" : $"{by.ImageName} ({by.Id})";
                longestWaitBy += call != null ? $", in {call}" : "";
            }
        }
        Console.WriteLine(ui < 0 ? "UI thread: not known" :
            $"UI thread {ui}: " + (readyAt is { } r0 ? $"first waited {readyMs:F0} ms or more for its messages {r0 / 1000:F2} s after the process was created (ready for input)"
                                                     : $"never waited {readyMs:F0} ms for its messages in the window (still starting, or hung)") +
            $"; longest run {longestRun:F1} ms; longest other wait {longestWait:F1} ms" + (longestWait > 0 ? $" (ended by {longestWaitBy})" : ""));
        return 0;
    }

    // Whether a wait is the thread's own message wait (from the first user-mode frame: win32u's
    // retrieval stubs), and the window call when it is another (Wakes.Classify's reading).
    static (string? call, bool rest) MessageWait(IStackSnapshot? stack, bool named)
    {
        if (stack == null) return (null, false);
        string? syscall = null, api = null;
        foreach (var frame in stack.Frames)
        {
            if ((ulong)frame.Address.Value >= 0xFFFF800000000000UL) continue;
            var module = frame.Image?.FileName ?? "";
            var function = named ? frame.Symbol?.FunctionName : null;
            if (syscall == null)
            {
                if (!module.Equals("win32u.dll", StringComparison.OrdinalIgnoreCase)) return (null, false);
                syscall = function ?? "?";
                continue;
            }
            if (!module.Equals("user32.dll", StringComparison.OrdinalIgnoreCase)) break;
            api = function ?? api;
        }
        return Wakes.Classify(syscall, api);
    }
}
