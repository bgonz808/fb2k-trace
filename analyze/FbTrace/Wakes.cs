// --wakes: why a process's threads ran, from a trace of the Cpu profile (context switches and ready
// events with stacks, CPU samples). Idle should mean idle and work should be worth its wake:
//
// - Every wake (a thread leaving a wait - a preempted thread resuming is not one), by what ended the
//   wait: another of this process's threads (and the stack it did it from), another process, or a
//   timer or device (the kernel's DPC - then the thread that happened to be running is not charged);
//   the wait's reason and where the thread was waiting (the stack it resumed in); how long it had
//   waited (spread: a narrow one is a period - a timer or a poll) and how long it then ran.
// - Empty wakes: woke, ran under --empty-us and waited again - needless switches by definition.
// - The UI thread (--ui <tid>, else the process's first thread known): runs longer than --ui-ms (with
//   the CPU samples inside them: what it did), waits other than for its messages longer than --ui-ms
//   (who ended them), and time ready but not running (no processor free).
// - The threads of other processes this process woke (work we cause elsewhere counts as ours).
//
//   FbTrace <trace.etl> <pid> [folder with our DLLs and PDBs] --wakes [--window <from>-<to>]
//           [--empty-us 50] [--ui-ms 16] [--ui <tid>] [--top 12] [--depth 4]
//
// Frames: Microsoft's own modules (the kernel, ntdll, kernelbase...) and drivers are skipped, so a
// wait site reads from the first frame that chose to wait; ours are named from our PDBs, others are
// module+offset.
using System.Globalization;
using Microsoft.Windows.EventTracing;
using Microsoft.Windows.EventTracing.Cpu;
using Microsoft.Windows.EventTracing.Processes;
using Microsoft.Windows.EventTracing.Symbols;

static class Wakes
{
    sealed class Wake
    {
        public int Thread;
        public string ThreadName = "";
        public double StartMs;
        public double EndMs;
        public double WaitedMs = double.NaN;
        public double ReadyMs;
        public double RunUs;
        public string Cause = "";
        public string Reason = "";
        public string Site = "";
        public string ReadiedFrom = "";
        public string? Call;  // the window call it waited in (user32!SendMessageW...), "?" when unnamed
        public bool Rest;      // waiting for its own messages (GetMessage, MsgWaitForMultipleObjects...)
    }

    static readonly string[] Generic =
        { "ntoskrnl", "ntdll", "kernelbase", "kernel32", "ucrtbase", "vcruntime140", "msvcp140", "hal", "win32u" };

    // A thread's own message waits: rest, not a stall.
    static readonly HashSet<string> Retrieval = new(StringComparer.Ordinal)
    {
        "NtUserGetMessage", "NtUserPeekMessage", "NtUserMsgWaitForMultipleObjectsEx", "NtUserWaitMessage",
        "NtUserRealInternalGetMessage", "NtUserRealWaitMessageEx", "NtUserWaitForMsgAndEvent",
    };

    // A wait inside win32u, from its stub's name and the outermost user32 function above it: the
    // thread's own message wait (rest), a named window call, or "?" when the stub has no name.
    internal static (string? call, bool rest) Classify(string? syscall, string? api)
    {
        if (syscall == null) return (null, false);
        // win32u's PDB names each stub twice at one address (NtUser... and ZwUser...): either may come back.
        var stub = syscall.StartsWith("Zw", StringComparison.Ordinal) ? "Nt" + syscall[2..] : syscall;
        if (Retrieval.Contains(stub)) return (stub, true);
        return (syscall == "?" ? "?" : api != null ? $"user32!{api}" : $"win32u!{stub}", false);
    }

    // What a wait inside a window or graphics call waited for, from the kernel's reason.
    internal static string WaitedFor(string reason) => reason switch
    {
        nameof(KernelWaitReason.WrUserRequest) => "for another thread's window",
        nameof(KernelWaitReason.WrResource) or nameof(KernelWaitReason.WrPushLock) or nameof(KernelWaitReason.WrMutex)
            or nameof(KernelWaitReason.WrFastMutex) or nameof(KernelWaitReason.WrGuardedMutex) => "for a lock in the window manager",
        _ => $"in the kernel ({reason})",
    };

    static double Ms(TraceTimestamp t) => (double)t.RelativeTimestamp.TotalMilliseconds;

    static string Option(string[] args, string name, string fallback)
    {
        var at = Array.IndexOf(args, name);
        return at >= 0 && at + 1 < args.Length ? args[at + 1] : fallback;
    }

    static double Number(string[] args, string name, double fallback) =>
        double.TryParse(Option(args, name, ""), NumberStyles.Float, CultureInfo.InvariantCulture, out var v) ? v : fallback;

    static double Quantile(List<double> sorted, double q) =>
        sorted.Count == 0 ? double.NaN : sorted[Math.Min(sorted.Count - 1, (int)(q * sorted.Count))];

    public static async Task<int> Run(string path, int pid, string[] args)
    {
        var ourFolder = args.Length > 2 && !args[2].StartsWith("--") ? args[2] : null;
        var ours = ourFolder != null
            ? Directory.GetFiles(ourFolder, "*.dll").ToDictionary(f => Path.GetFileName(f), f => f, StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var emptyUs = Number(args, "--empty-us", 50);
        var uiMs = Number(args, "--ui-ms", 16);
        var sendMs = Number(args, "--send-ms", 15.6);  // (the default timer tick: a wait that long missed one)
        var top = (int)Number(args, "--top", 12);
        var depth = (int)Number(args, "--depth", 4);
        var (from, to) = (0.0, double.MaxValue);
        if (Option(args, "--window", "").Split('-') is [var a, var b] && a.Length > 0)
        {
            from = double.Parse(a, CultureInfo.InvariantCulture) * 1000;
            to = b.Length > 0 ? double.Parse(b, CultureInfo.InvariantCulture) * 1000 : double.MaxValue;
        }

        using var trace = TraceProcessor.Create(path, new TraceProcessorSettings { AllowLostEvents = true });
        var scheduling = trace.UseCpuSchedulingData();
        var sampling = trace.UseCpuSamplingData();
        var processes = trace.UseProcesses();
        var threads = trace.UseThreads();
        var symbols = trace.UseSymbols();
        trace.Process();

        var process = processes.Result.Processes.FirstOrDefault(p => p.Id == pid);
        var activity = scheduling.Result.ThreadActivity;
        var named = await Symbols.LoadAsync(symbols.Result, processes.Result.Processes, process,
                                            activity.Where(x => x.Process?.Id == pid).SelectMany(x => new[] { x.SwitchIn.Stack, x.ReadyThreadStack }),
                                            !args.Contains("--no-ms-symbols"));

        // Frames' names: Microsoft's and foobar2000's from the loaded symbols, ours looked up once
        // (llvm-symbolizer) for every stack shown.
        var names = new Dictionary<(string, long), string>();
        List<(string module, long offset)> Frames(IStackSnapshot? stack)
        {
            var frames = new List<(string, long)>();
            if (stack == null) return frames;
            foreach (var frame in stack.Frames)
            {
                var image = frame.Image;
                var module = image?.FileName ?? "?";
                if (Generic.Any(g => module.StartsWith(g, StringComparison.OrdinalIgnoreCase))) continue;
                if (module.EndsWith(".sys", StringComparison.OrdinalIgnoreCase)) continue;
                var offset = image != null ? frame.Address.Value - image.AddressRange.BaseAddress.Value : frame.Address.Value;
                if (named && frame.Symbol?.FunctionName is { } function) names[(module, offset)] = function;
                frames.Add((module, offset));
                if (frames.Count == depth) break;
            }
            return frames;
        }

        // The window call a wait happened in, from the first user-mode frame of the stack it resumed
        // in: not win32u - no window call; a message wait - rest; any other - the outermost user32
        // frame names the call (SendMessageW, SetWindowPos...). "?" when win32u is not named.
        (string? call, bool rest) WindowCall(IStackSnapshot? stack)
        {
            if (stack == null) return (null, false);
            string? syscall = null, api = null;
            foreach (var frame in stack.Frames)
            {
                if ((ulong)frame.Address.Value >= 0xFFFF800000000000UL) continue;  // the kernel's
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
            return Classify(syscall, api);
        }
        var pending = new List<List<(string module, long offset)>>();
        string Later(IStackSnapshot? stack)
        {
            var frames = Frames(stack);
            pending.Add(frames);
            return string.Join("|", frames.Select(f => $"{f.module}+{f.offset:x}"));
        }
        string Show(string key)
        {
            if (key.Length == 0) return "(the kernel's and runtime's frames only)";
            return string.Join(" <- ", key.Split('|').Select(part =>
            {
                var plus = part.LastIndexOf('+');
                var module = part[..plus];
                var offset = long.Parse(part[(plus + 1)..], NumberStyles.HexNumber);
                return names.TryGetValue((module, offset), out var n) ? $"{module}!{n}" : $"{module}+0x{offset:x}";
            }));
        }
        void NameAll()
        {
            foreach (var group in pending.SelectMany(f => f).Where(f => ours.ContainsKey(f.module)).Distinct()
                         .Where(f => !names.ContainsKey(f)).GroupBy(f => f.module))
            {
                var offsets = group.Select(f => f.offset).OrderBy(o => o).ToList();
                foreach (var (offset, name) in offsets.Zip(Symbolizer.Names(ours[group.Key], offsets))) names[(group.Key, offset)] = name;
            }
            pending.Clear();
        }

        string Label(IThread? thread, int id) =>
            thread != null && !string.IsNullOrEmpty(thread.Name) ? thread.Name : $"(unnamed {id})";

        string CauseOf(ICpuThreadActivity act, out bool byOurs)
        {
            byOurs = false;
            var ready = act.ReadyThreadEvent;
            if (ready == null) return "(no ready event: the trace's start)";
            if (ready.IsExecutingDeferredProcedureCall) return "a timer or device (DPC)";
            var by = act.ReadyingProcess;
            if (by == null) return "?";
            if (by.Id == pid)
            {
                byOurs = true;
                var readier = act.ReadyingThread;
                return readier != null && readier.Id == act.SwitchIn.ThreadId ? "itself" : $"thread {Label(readier, readier?.Id ?? 0)}";
            }
            return by.Id is 0 or 4 ? "the kernel (System)" : $"{by.ImageName} ({by.Id})";
        }

        // This process's wakes: a wake opens where the thread left a wait, and gathers its slices (a
        // preempted thread resumes in the same wake) until it waits again.
        var wakes = new List<Wake>();
        foreach (var thread in activity.Where(x => x.Process?.Id == pid).GroupBy(x => x.SwitchIn.ThreadId))
        {
            Wake? open = null;
            foreach (var act in thread.OrderBy(x => Ms(x.StartTime)))
            {
                var before = act.PreviousActivity?.SwitchOut;
                var woke = before == null ? act.ReadyThreadEvent != null : before.ThreadState == Microsoft.Windows.EventTracing.Cpu.ThreadState.Waiting;
                if (woke || open == null)
                {
                    if (open != null) wakes.Add(open);
                    var cause = CauseOf(act, out var byOurs);
                    var (call, rest) = WindowCall(act.SwitchIn.Stack);
                    open = new Wake
                    {
                        Thread = thread.Key,
                        ThreadName = Label(act.Thread, thread.Key),
                        StartMs = Ms(act.StartTime),
                        WaitedMs = act.WaitingDuration is { } waited ? (double)waited.TotalMilliseconds : double.NaN,
                        Cause = cause,
                        Reason = before?.WaitReason?.ToString() ?? "?",
                        Site = Later(act.SwitchIn.Stack),
                        ReadiedFrom = byOurs && cause != "itself" ? Later(act.ReadyThreadStack) : "",
                        Call = rest ? null : call,
                        Rest = rest,
                    };
                }
                open.RunUs += (double)act.Duration.TotalMicroseconds;
                open.ReadyMs += act.ReadyDuration is { } ready ? (double)ready.TotalMilliseconds : 0;
                open.EndMs = Ms(act.StopTime);
            }
            if (open != null) wakes.Add(open);
        }
        wakes = wakes.Where(w => w.StartMs >= from && w.StartMs < to).ToList();
        if (wakes.Count == 0)
        {
            Console.WriteLine($"no wakes of process {pid} in this trace{(to < double.MaxValue ? " window" : "")} (recorded with the Cpu profile?)");
            return 1;
        }
        var seconds = Math.Max((Math.Min(to, wakes.Max(w => w.EndMs)) - Math.Max(from, wakes.Min(w => w.StartMs))) / 1000, 1e-3);
        bool Empty(Wake w) => w.RunUs < emptyUs;

        // The threads of other processes this one woke.
        var others = activity.Where(x => x.ReadyingProcess?.Id == pid && x.Process?.Id != pid && x.ReadyThreadEvent is { IsExecutingDeferredProcedureCall: false }
                                         && Ms(x.StartTime) >= from && Ms(x.StartTime) < to)
            .Select(x => (woken: $"{x.Process?.ImageName ?? "?"} {Label(x.Thread, x.SwitchIn.ThreadId)}",
                          by: Label(x.ReadyingThread, x.ReadyingThread?.Id ?? 0), from: Later(x.ReadyThreadStack),
                          runUs: (double)x.Duration.TotalMicroseconds))
            .ToList();

        // The UI thread: asked for, else the process's first thread known to the trace.
        var uiAsked = (int)Number(args, "--ui", -1);
        var uiThread = uiAsked >= 0 ? uiAsked
            : threads.Result.Threads.Where(t => t.ProcessId == pid)
                .OrderBy(t => t.CreateTime.HasValue ? Ms(t.CreateTime.Value) : double.MaxValue).ThenBy(t => t.Id).FirstOrDefault()?.Id ?? -1;
        var uiWakes = wakes.Where(w => w.Thread == uiThread).ToList();
        var longRuns = uiWakes.Where(w => w.RunUs >= uiMs * 1000).OrderByDescending(w => w.RunUs).ToList();
        var samples = longRuns.Count == 0 ? new List<(double at, string key)>()
            : sampling.Result.Samples.Where(s => s.Thread?.Id == uiThread)
                .Select(s => (at: Ms(s.Timestamp), key: Later(s.Stack))).ToList();
        NameAll();

        // == The whole process.
        var cpuMs = wakes.Sum(w => w.RunUs) / 1000;
        if (process?.CreateTime is { } created)
            Console.WriteLine($"(process {pid} started {Ms(created) / 1000:F2} s into the trace: --window <from>-<to> parts its start-up from what follows)");
        Console.WriteLine($"== wakes of {process?.ImageName ?? "process"} ({pid}) over {seconds:F1} s: {wakes.Count / seconds:F0} a second, " +
                          $"{wakes.Count(Empty) / seconds:F0} empty (ran under {emptyUs:F0} us, then waited again), {cpuMs / seconds:F1} ms CPU a second");
        Console.WriteLine("by thread: wakes/s, empty/s, run per wake p50/p90 us, CPU ms/s");
        foreach (var t in wakes.GroupBy(w => w.Thread).OrderByDescending(g => g.Count()).Take(top))
        {
            var runs = t.Select(w => w.RunUs).OrderBy(r => r).ToList();
            Console.WriteLine($"  {t.Key,6} {t.Count() / seconds,8:F1} {t.Count(Empty) / seconds,7:F1}  {Quantile(runs, 0.5),7:F0} {Quantile(runs, 0.9),8:F0}  " +
                              $"{runs.Sum() / 1000 / seconds,7:F2}  {t.First().ThreadName}{(t.Key == uiThread ? "  [UI]" : "")}");
        }

        // == Why they woke.
        void Causes(string title, IEnumerable<Wake> chosen, Func<IGrouping<(string, string, string, string, string), Wake>, int> order)
        {
            var groups = chosen.GroupBy(w => (w.ThreadName, w.Cause, w.Reason, w.Site, w.ReadiedFrom)).OrderByDescending(order).Take(top).ToList();
            if (groups.Count == 0) return;
            Console.WriteLine(title);
            foreach (var g in groups)
            {
                var runs = g.Select(w => w.RunUs).OrderBy(r => r).ToList();
                var waits = g.Select(w => w.WaitedMs).Where(w => !double.IsNaN(w)).OrderBy(w => w).ToList();
                var spread = waits.Count > 0 ? $"waited p10/p50/p90 {Quantile(waits, 0.1):F1}/{Quantile(waits, 0.5):F1}/{Quantile(waits, 0.9):F1} ms" : "waited ?";
                Console.WriteLine($"  {g.Count() / seconds,7:F1}/s  empty {g.Count(Empty) / seconds,6:F1}/s  ran p50 {Quantile(runs, 0.5),6:F0} us  {spread}");
                Console.WriteLine($"           {g.Key.Item1} <- {g.Key.Item2}, {g.Key.Item3}; waiting in {Show(g.Key.Item4)}");
                if (g.Key.Item5.Length > 0) Console.WriteLine($"           readied from {Show(g.Key.Item5)}");
            }
        }
        Causes("why they woke (by wakes a second):", wakes, g => g.Count());
        Causes($"empty wakes (ran under {emptyUs:F0} us; by count):", wakes.Where(Empty), g => g.Count());

        // == The UI thread.
        if (uiThread < 0 || uiWakes.Count == 0)
        {
            Console.WriteLine($"UI thread: {(uiThread < 0 ? "not known (give --ui <tid>)" : $"{uiThread} did not run in the window")}");
        }
        else
        {
            Console.WriteLine($"== UI thread {uiThread} ({(uiAsked >= 0 ? "asked for" : "the process's first thread known")}): " +
                              $"{uiWakes.Count / seconds:F1} wakes a second, {uiWakes.Sum(w => w.RunUs) / 1000 / seconds:F1} ms CPU a second");
            Console.WriteLine($"runs of {uiMs:F0} ms or longer: {longRuns.Count} (longest {(longRuns.Count > 0 ? longRuns[0].RunUs / 1000 : 0):F1} ms)");
            foreach (var run in longRuns.Take(top))
            {
                var inside = samples.Where(s => s.at >= run.StartMs && s.at <= run.EndMs).GroupBy(s => s.key)
                    .OrderByDescending(g => g.Count()).Take(2).Select(g => $"{g.Count()} samples {Show(g.Key)}").ToList();
                Console.WriteLine($"  {run.StartMs / 1000,8:F2} s  ran {run.RunUs / 1000,6:F1} ms  after {run.Cause}" +
                                  (inside.Count > 0 ? "\n             " + string.Join("\n             ", inside) : "  (no samples inside)"));
            }
            // Waits for its messages are its rest; any other long wait - a lock, an event, a window
            // call blocked on another thread's window - is the window not answering. Without win32u's
            // names a window call cannot be told from rest: those are counted apart, not listed.
            bool Blocked(Wake w) => w.WaitedMs >= uiMs && !w.Rest && w.Call != "?" &&
                                    (w.Reason != nameof(KernelWaitReason.WrUserRequest) || w.Call != null);
            var blocked = uiWakes.Where(Blocked).ToList();
            var unsure = uiWakes.Count(w => w.WaitedMs >= uiMs && w.Call == "?");
            Console.WriteLine($"waits of {uiMs:F0} ms or longer (other than for its messages): {blocked.Count} (longest {(blocked.Count > 0 ? blocked.Max(w => w.WaitedMs) : 0):F1} ms)" +
                              (unsure > 0 ? $"; {unsure} in window calls not told apart (win32u unnamed)" : ""));
            foreach (var g in blocked.GroupBy(w => (w.Cause, w.Reason, w.Call, w.Site)).OrderByDescending(g => g.Sum(w => w.WaitedMs)).Take(top))
            {
                Console.WriteLine($"  {g.Count(),5} x, {g.Sum(w => w.WaitedMs),8:F1} ms in all, longest {g.Max(w => w.WaitedMs):F1} ms  ended by {g.Key.Cause}, " +
                                  $"{g.Key.Call ?? g.Key.Reason}; waiting in {Show(g.Key.Site)}");
            }
            var byOurs = uiWakes.Count(w => w.Cause.StartsWith("thread ", StringComparison.Ordinal));
            Console.WriteLine($"woken by this process's other threads: {byOurs / seconds:F1} a second (posted work, callbacks)");
            var readyWaits = uiWakes.Select(w => w.ReadyMs).OrderBy(r => r).ToList();
            Console.WriteLine($"ready but not running: p50 {Quantile(readyWaits, 0.5):F2} ms, p99 {Quantile(readyWaits, 0.99):F2} ms, " +
                              $"longest {readyWaits[^1]:F1} ms; {readyWaits.Count(r => r >= 4)} wakes waited 4 ms or more for a processor");
        }

        // == Waits inside window and graphics calls (win32u), other than for the thread's own
        // messages: another thread's window answering (SendMessage, and the calls that send behind
        // the caller's back to a window another thread owns: SetWindowPos, ShowWindow, SetParent,
        // DestroyWindow, SetFocus...), a lock in the window manager (whoever held it ended the wait),
        // or the graphics kernel. All counted; those of --send-ms (a timer tick) or longer listed.
        var calls =wakes.Where(w => w.Call is { } c && c != "?").ToList();
        var unnamedCalls = wakes.Count(w => w.Call == "?");
        if (calls.Count == 0 && unnamedCalls > 0)
        {
            Console.WriteLine($"window calls: not told apart from message waits - win32u's frames have no names ({unnamedCalls} waits)");
        }
        else if (calls.Count > 0)
        {
            var tick = calls.Where(w => w.WaitedMs >= sendMs).ToList();
            var forWindows = calls.Count(w => w.Reason == nameof(KernelWaitReason.WrUserRequest));
            Console.WriteLine($"== waits inside window and graphics calls: {calls.Count / seconds:F1} a second " +
                              $"({forWindows / seconds:F1} for another thread's window); {calls.Count(w => w.WaitedMs >= 1)} of 1 ms or longer, " +
                              $"{tick.Count} of {sendMs:F1} ms or longer (longest {calls.Max(w => double.IsNaN(w.WaitedMs) ? 0 : w.WaitedMs):F1} ms)");
            foreach (var g in tick.GroupBy(w => (w.ThreadName, w.Call, w.Reason, w.Cause, w.Site)).OrderByDescending(g => g.Sum(w => w.WaitedMs)).Take(top))
            {
                Console.WriteLine($"  {g.Count(),5} x, {g.Sum(w => w.WaitedMs),8:F1} ms in all, longest {g.Max(w => w.WaitedMs):F1} ms  " +
                                  $"{g.Key.ThreadName}: {g.Key.Call} waited {WaitedFor(g.Key.Reason)}, ended by {g.Key.Cause}; called from {Show(g.Key.Site)}");
            }
        }

        // == Other processes' threads this one woke.
        if (others.Count > 0)
        {
            Console.WriteLine($"== threads of other processes woken by {pid}: {others.Count / seconds:F1} a second, " +
                              $"{others.Sum(o => o.runUs) / 1000 / seconds:F1} ms CPU a second there");
            foreach (var g in others.GroupBy(o => (o.woken, o.by, o.from)).OrderByDescending(g => g.Count()).Take(top))
            {
                Console.WriteLine($"  {g.Count() / seconds,7:F1}/s  {g.Key.woken} <- {g.Key.by}, from {Show(g.Key.from)}");
            }
        }
        return 0;
    }
}
