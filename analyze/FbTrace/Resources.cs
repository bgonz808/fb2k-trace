// FbTrace --resources: what foo_out_chromecast's own Resources event says (its sampler, once a second or ten
// times while a trace has the provider on), as rates between samples - and the kernel's context switches for the
// same process, by thread. Reads the events as a stream; writes only the summary.
//
//   FbTrace <trace.etl> <pid> --resources
using Microsoft.Windows.EventTracing;
using Microsoft.Windows.EventTracing.Cpu;
using Microsoft.Windows.EventTracing.Events;

static class Resources
{
    static readonly Guid Ours = new("8dc9c1ef-3e87-4413-abb3-718295454a3a");
    // moved_bytes.h's stages, in its order.
    static readonly string[] Stages = { "sound in", "sound kept", "sound read", "picture copies", "canvas upload",
                                        "convert", "frame ring", "fragments", "sent" };

    sealed record Sample(double At, ulong Cycles, ulong Cpu, ulong OursCpu, uint OurThreads, ulong Private, ulong WorkingSet,
                         uint Faults, uint Handles, uint Gdi, uint User, ulong HeapBytes, ulong HeapBlocks, ulong Allocations,
                         ulong Requested, IReadOnlyList<ulong> Copied);

    static IGenericEventField Field(IGenericEvent e, string name) => e.Fields.First(f => f.Name == name);

    // A field's value as text, whatever its type (strings quoted only when they hold a space).
    static string Show(IGenericEventField field)
    {
        try
        {
            return field.Type switch
            {
                GenericEventFieldType.String => field.AsString.Contains(' ') ? $"\"{field.AsString}\"" : field.AsString,
                GenericEventFieldType.Boolean => field.AsBoolean ? "1" : "0",
                GenericEventFieldType.Double => field.AsDouble.ToString("F2"),
                GenericEventFieldType.UInt32 => field.AsUInt32.ToString(),
                GenericEventFieldType.Int32 => field.AsInt32.ToString(),
                GenericEventFieldType.UInt64 => field.AsUInt64.ToString(),
                GenericEventFieldType.Int64 => field.AsInt64.ToString(),
                _ => field.Type.ToString(),
            };
        }
        catch (Exception)
        {
            return "?";
        }
    }

    public static int Run(string path, int pid)
    {
        using var trace = TraceProcessor.Create(path, new TraceProcessorSettings { AllowLostEvents = true });
        var events = trace.UseGenericEvents();
        var switches = trace.UseContextSwitchData();
        trace.Process();

        var samples = events.Result.Events
            .Where(e => e.ProviderId == Ours && e.TaskName == "Resources" && e.ProcessId == pid)
            .Select(e => new Sample((double)e.Timestamp.RelativeTimestamp.TotalSeconds, Field(e, "ProcessCycles").AsUInt64,
                                    Field(e, "ProcessCpu100ns").AsUInt64, Field(e, "OursCpu100ns").AsUInt64,
                                    Field(e, "OurThreads").AsUInt32, Field(e, "PrivateBytes").AsUInt64,
                                    Field(e, "WorkingSetBytes").AsUInt64, Field(e, "PageFaults").AsUInt32,
                                    Field(e, "Handles").AsUInt32, Field(e, "GdiObjects").AsUInt32, Field(e, "UserObjects").AsUInt32,
                                    Field(e, "HeapBytes").AsUInt64, Field(e, "HeapBlocks").AsUInt64, Field(e, "Allocations").AsUInt64,
                                    Field(e, "RequestedBytes").AsUInt64, Field(e, "CopiedByStage").AsUInt64List))
            .OrderBy(s => s.At).ToList();
        var period = events.Result.Events.Where(e => e.ProviderId == Ours && e.TaskName == "Resources" && e.ProcessId == pid)
            .Select(e => Field(e, "PeriodMs").AsUInt32).DefaultIfEmpty(0u).Max();
        Console.WriteLine($"Resources samples of process {pid}: {samples.Count} (every {period} ms)" +
                          (samples.Count > 0 ? $", {samples[0].At:F1}-{samples[^1].At:F1} s into the trace" : ""));
        const double Mb = 1024.0 * 1024.0;
        if (samples.Count >= 2)
        {
            Console.WriteLine("   s   CPU %  ours %  Gcyc/s  private MB  WS MB  faults/s  handles  GDI  USER  heap MB  allocs/s  asked MB/s  copies MB/s");
            var rows = new List<double[]>();
            for (var i = 1; i < samples.Count; ++i)
            {
                var (a, b) = (samples[i - 1], samples[i]);
                var took = Math.Max(b.At - a.At, 1e-3);
                var copied = b.Copied.Zip(a.Copied, (x, y) => (double)(x - y)).Sum() / Mb / took;
                var row = new double[]
                {
                    b.At, (b.Cpu - a.Cpu) / 1e7 / took * 100, (b.OursCpu - a.OursCpu) / 1e7 / took * 100,
                    (b.Cycles - a.Cycles) / 1e9 / took, b.Private / Mb, b.WorkingSet / Mb, (b.Faults - a.Faults) / took,
                    b.Handles, b.Gdi, b.User, b.HeapBytes / Mb, (b.Allocations - a.Allocations) / took,
                    (b.Requested - a.Requested) / Mb / took, copied,
                };
                rows.Add(row);
            }
            // Every row when they are few; otherwise every n-th and every second of 100 faults or more (the bursts),
            // and the summary under them.
            var every = Math.Max(1, rows.Count / 30);
            const double Burst = 100;
            for (var i = 0; i < rows.Count; ++i)
            {
                var r = rows[i];
                if (i % every != 0 && r[6] < Burst) continue;
                Console.WriteLine($"{r[0],5:F1} {r[1],6:F1} {r[2],7:F1} {r[3],7:F2} {r[4],11:F0} {r[5],6:F0} {r[6],9:F0} {r[7],8:F0} {r[8],4:F0} {r[9],5:F0} {r[10],8:F1} {r[11],9:F0} {r[12],11:F2} {r[13],12:F1}");
            }
            string[] names = { "", "CPU %", "ours %", "G cycles/s", "private MB", "working set MB", "faults/s", "handles", "GDI", "USER",
                               "our heap MB", "allocations/s", "asked MB/s", "copies MB/s" };
            Console.WriteLine("median / max over the samples:");
            for (var c = 1; c < names.Length; ++c)
            {
                var sorted = rows.Select(r => r[c]).OrderBy(v => v).ToList();
                Console.WriteLine($"  {names[c],-15} {sorted[sorted.Count / 2],10:F2} / {sorted[^1],10:F2}");
            }
            var span = samples[^1].At - samples[0].At;
            var byStage = Enumerable.Range(0, Math.Min(Stages.Length, samples[0].Copied.Count))
                .Select(s => (Stages[s], (samples[^1].Copied[s] - samples[0].Copied[s]) / Mb / Math.Max(span, 1e-3)))
                .Where(s => s.Item2 >= 0.05).Select(s => $"{s.Item1} {s.Item2:F1}");
            Console.WriteLine($"copies by stage, MB/s over {span:F0} s: {string.Join(", ", byStage)}");
        }

        // What the component itself said happened (its other events), on the same time axis: the periodic ones
        // counted, the rest listed - a part set up or let go and why, a session's phases, a stream's gaps.
        var periodic = new HashSet<string> { "PictureSecond", "BufferLevel", "StreamStats", "MediaStatus", "StreamHealth" };
        var said = events.Result.Events.Where(e => e.ProviderId == Ours && e.TaskName != "Resources" && e.ProcessId == pid)
            .OrderBy(e => e.Timestamp.RelativeTimestamp.TotalSeconds).ToList();
        Console.WriteLine($"our other events: {said.Count}; periodic: " + string.Join(", ", said.Where(e => periodic.Contains(e.TaskName))
            .GroupBy(e => e.TaskName).Select(g => $"{g.Key} {g.Count()}")));
        foreach (var e in said.Where(e => !periodic.Contains(e.TaskName)).Take(80))
        {
            var fields = string.Join("  ", e.Fields.Select(f => $"{f.Name}={Show(f)}"));
            Console.WriteLine($"  {(double)e.Timestamp.RelativeTimestamp.TotalSeconds,7:F2} s  {e.TaskName}  {fields}");
        }

        // The kernel's context switches into this process's threads, over the trace.
        var into = switches.Result.ContextSwitches.Where(c => c.SwitchIn.Process?.Id == pid).ToList();
        if (into.Count > 0)
        {
            var first = into.Min(c => (double)c.Timestamp.RelativeTimestamp.TotalSeconds);
            var last = into.Max(c => (double)c.Timestamp.RelativeTimestamp.TotalSeconds);
            var seconds = Math.Max(last - first, 1e-3);
            Console.WriteLine($"context switches into process {pid}: {into.Count / seconds:F0} a second over {seconds:F1} s; by thread:");
            foreach (var group in into.GroupBy(c => c.SwitchIn.ThreadId).OrderByDescending(g => g.Count()).Take(12))
            {
                var thread = group.First().SwitchIn.Thread;
                var name = string.IsNullOrEmpty(thread?.Name) ? "(unnamed)" : thread!.Name;
                Console.WriteLine($"  {group.Key,6} {group.Count() / seconds,8:F0}/s  {name}");
            }
        }
        else
        {
            Console.WriteLine("context switches: none in this trace (a profile without them)");
        }
        return 0;
    }
}
