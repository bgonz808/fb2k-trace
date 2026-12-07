// FbTrace --gpu: the graphics kernel's events (the Gpu profile: Microsoft-Windows-DxgKrnl, level 5, 0x277) for one
// process - who had the card when, and who waited on whom:
//   - each kind of event with its count and its fields (a first value each): what the trace holds;
//   - each GPU context the process submitted to: the threads that submitted (by name), its packets' time on the
//     card (DMA packet start to stop), and its wait packets (queued until a fence reached a value) - how many, how
//     long in all, the longest;
//   - the long waits (over --wait-ms, 20 by default): each with the signal that ended it - from which context or
//     the processor, whose thread - and in all, waited time by waiter and signaller;
//   - the kernel calls the profiler times (Profiler Start/Stop, by function number), per thread.
// Reads the events once; writes only the summary.
//
//   FbTrace <trace.etl> <pid> --gpu [--wait-ms N] [--no-kinds]
using Microsoft.Windows.EventTracing;
using Microsoft.Windows.EventTracing.Events;
using Microsoft.Windows.EventTracing.Processes;

static class Gpu
{
    // A field's value as text, whatever its type.
    static string Show(IGenericEventField field)
    {
        try
        {
            return field.Type switch
            {
                GenericEventFieldType.String => field.AsString,
                GenericEventFieldType.Boolean => field.AsBoolean ? "1" : "0",
                GenericEventFieldType.UInt16 => field.AsUInt16.ToString(),
                GenericEventFieldType.UInt32 => field.AsUInt32.ToString(),
                GenericEventFieldType.Int32 => field.AsInt32.ToString(),
                GenericEventFieldType.UInt64 => $"0x{field.AsUInt64:x}",
                GenericEventFieldType.Int64 => field.AsInt64.ToString(),
                GenericEventFieldType.Address => $"0x{field.AsAddress.Value:x}",
                _ => field.Type.ToString(),
            };
        }
        catch (Exception)
        {
            return "?";
        }
    }

    static IGenericEventField? Find(IGenericEvent e, string name) => e.Fields.FirstOrDefault(f => f.Name == name);

    // A number field (UInt32, UInt64 or an address) as ulong; 0 when absent.
    static ulong Number(IGenericEvent e, string name)
    {
        var field = Find(e, name);
        if (field == null) return 0;
        try
        {
            return field.Type switch
            {
                GenericEventFieldType.UInt32 => field.AsUInt32,
                GenericEventFieldType.UInt64 => field.AsUInt64,
                GenericEventFieldType.Address => (ulong)field.AsAddress.Value,
                GenericEventFieldType.Int32 => (ulong)field.AsInt32,
                GenericEventFieldType.UInt16 => field.AsUInt16,
                _ => 0,
            };
        }
        catch (Exception)
        {
            return 0;
        }
    }

    // An address-list or number-list field as ulongs (empty when absent).
    static IReadOnlyList<ulong> Numbers(IGenericEvent e, string name)
    {
        var field = Find(e, name);
        if (field == null) return Array.Empty<ulong>();
        try
        {
            return field.Type switch
            {
                GenericEventFieldType.AddressList => field.AsAddressList.Select(a => (ulong)a.Value).ToList(),
                GenericEventFieldType.UInt64List => field.AsUInt64List.ToList(),
                GenericEventFieldType.Address => new[] { (ulong)field.AsAddress.Value },
                GenericEventFieldType.UInt64 => new[] { field.AsUInt64 },
                _ => Array.Empty<ulong>(),
            };
        }
        catch (Exception)
        {
            return Array.Empty<ulong>();
        }
    }

    static double Ms(IGenericEvent e) => (double)e.Timestamp.RelativeTimestamp.TotalMilliseconds;

    sealed record Wait(ulong Context, double Start, double End, IReadOnlyList<ulong> Objects, int Thread);
    sealed record Signal(string Kind, double At, IReadOnlyList<ulong> Contexts, IReadOnlyList<ulong> Objects, int Process, int Thread);

    public static int Run(string path, int pid, double waitMs)
    {
        using var trace = TraceProcessor.Create(path, new TraceProcessorSettings { AllowLostEvents = true });
        var generic = trace.UseGenericEvents();
        var threadData = trace.UseThreads();
        trace.Process();
        var all = generic.Result.Events.Where(e => e.ProviderName == "Microsoft-Windows-DxgKrnl").OrderBy(Ms).ToList();
        var names = threadData.Result.Threads.Where(t => t.ProcessId == pid)
                              .GroupBy(t => t.Id)
                              .ToDictionary(g => g.Key, g => g.Select(t => t.Name).FirstOrDefault(n => !string.IsNullOrEmpty(n)) ?? "(unnamed)");
        string Thread(int id) => names.TryGetValue(id, out var name) ? $"{name} [{id}]" : $"[{id}]";
        var span = all.Count > 0 ? (Ms(all[^1]) - Ms(all[0])) / 1000 : 0;
        Console.WriteLine($"graphics kernel events: {all.Count} over {span:F1} s; by process: " +
                          string.Join(", ", all.GroupBy(e => e.ProcessId).OrderByDescending(g => g.Count()).Take(8)
                                               .Select(g => $"{g.Key} {g.Count()}")));
        if (!Environment.GetCommandLineArgs().Contains("--no-kinds"))
        {
            foreach (var kind in all.GroupBy(e => (e.Id, e.TaskName, e.OpcodeName)).OrderByDescending(g => g.Count()).Take(30))
            {
                var first = kind.First();
                Console.WriteLine($"{kind.Count(),8} all {kind.Count(e => e.ProcessId == pid),7} ours  {kind.Key.TaskName}/{kind.Key.OpcodeName} " +
                                  $"(id {kind.Key.Id})  " + string.Join(", ", first.Fields.Take(10).Select(f => $"{f.Name}={Show(f)}")));
            }
        }

        // Each context's engine: its node (Context start or rundown), the node's engine type and name (NodeMetadata,
        // by adapter), the adapter by the context's device (Device events).
        string[] engineTypes = { "other", "3D", "video decode", "video encode", "video processing", "scene assembly", "copy",
                                 "overlay", "crypto" };
        var nodeOf = new Dictionary<ulong, (ulong Device, ulong Node)>();
        foreach (var e in all.Where(e => e.TaskName == "Context" && Find(e, "NodeOrdinal") != null))
        {
            nodeOf[Number(e, "hContext")] = (Number(e, "hDevice"), Number(e, "NodeOrdinal"));
        }
        var adapterOf = new Dictionary<ulong, ulong>();
        foreach (var e in all.Where(e => e.TaskName == "Device" && Find(e, "pDxgAdapter") != null))
        {
            adapterOf[Number(e, "hDevice")] = Number(e, "pDxgAdapter");
        }
        var engineName = new Dictionary<(ulong, ulong), string>();
        foreach (var e in all.Where(e => e.TaskName == "NodeMetadata"))
        {
            var type = (int)Number(e, "EngineType");
            var friendly = Find(e, "FriendlyName")?.AsString ?? "";
            engineName[(Number(e, "pDxgAdapter"), Number(e, "NodeOrdinal"))] =
                (type >= 0 && type < engineTypes.Length ? engineTypes[type] : $"type {type}") + (friendly.Length > 0 ? $" '{friendly}'" : "");
        }
        string Engine(ulong context)
        {
            if (!nodeOf.TryGetValue(context, out var at)) return "engine ?";
            var adapter = adapterOf.GetValueOrDefault(at.Device);
            return engineName.TryGetValue((adapter, at.Node), out var name) ? $"node {at.Node}: {name}" : $"node {at.Node}";
        }

        // Contexts: whose (the process that queued to it), and its submitting threads.
        var owner = new Dictionary<ulong, int>();
        var submitters = new Dictionary<ulong, Dictionary<int, int>>();
        foreach (var e in all.Where(e => e.TaskName == "QueuePacket" && e.OpcodeName == "win:Start"))
        {
            var context = Number(e, "hContext");
            if (context == 0 || e.ProcessId <= 4) continue;
            owner.TryAdd(context, e.ProcessId);
            if (!submitters.TryGetValue(context, out var byThread)) submitters[context] = byThread = new Dictionary<int, int>();
            byThread[e.ThreadId] = byThread.GetValueOrDefault(e.ThreadId) + 1;
        }
        var ours = owner.Where(o => o.Value == pid).Select(o => o.Key).ToHashSet();

        // Time on the card: DMA packets, start to stop, by context.
        var dmaStart = new Dictionary<(ulong, ulong), double>();
        var onCard = new Dictionary<ulong, (int Packets, double Ms, double Longest, int Preempted)>();
        foreach (var e in all.Where(e => e.TaskName == "DmaPacket"))
        {
            var key = (Number(e, "hContext"), Number(e, "ulQueueSubmitSequence"));
            if (e.OpcodeName == "win:Start")
            {
                dmaStart.TryAdd(key, Ms(e));
            }
            else if (e.OpcodeName == "win:Stop" && dmaStart.Remove(key, out var began))
            {
                var took = Ms(e) - began;
                var was = onCard.GetValueOrDefault(key.Item1);
                onCard[key.Item1] = (was.Packets + 1, was.Ms + took, Math.Max(was.Longest, took),
                                     was.Preempted + (Number(e, "bPreempted") != 0 ? 1 : 0));
            }
        }

        // Wait packets (queued until a fence reaches a value): QueuePacket Start with objects, to its Stop.
        var queued = new Dictionary<(ulong, ulong), IGenericEvent>();
        var waits = new List<Wait>();
        foreach (var e in all.Where(e => e.TaskName == "QueuePacket"))
        {
            var key = (Number(e, "hContext"), Number(e, "SubmitSequence"));
            if (e.OpcodeName == "win:Start" && Find(e, "ObjectArray") != null)
            {
                queued[key] = e;
            }
            else if (e.OpcodeName == "win:Stop" && queued.Remove(key, out var start))
            {
                var objects = Numbers(start, "DxgSyncObjectArray").Concat(Numbers(start, "ObjectArray")).ToList();
                waits.Add(new Wait(key.Item1, Ms(start), Ms(e), objects, start.ThreadId));
            }
        }

        // Signals: any event about signalling that names objects.
        var signals = all.Where(e => e.TaskName.Contains("Signal", StringComparison.OrdinalIgnoreCase) &&
                                     (Find(e, "ObjectArray") != null || Find(e, "DxgSyncObjectArray") != null ||
                                      Find(e, "VidSchSyncObjectArray") != null))
                         .Select(e => new Signal(e.TaskName, Ms(e),
                                                 Numbers(e, "hContext").Count > 0 ? Numbers(e, "hContext") : new[] { Number(e, "hContext") },
                                                 Numbers(e, "ObjectArray").Concat(Numbers(e, "DxgSyncObjectArray"))
                                                                          .Concat(Numbers(e, "VidSchSyncObjectArray")).ToList(),
                                                 e.ProcessId, e.ThreadId))
                         .OrderBy(s => s.At).ToList();
        var signalsByObject = new Dictionary<ulong, List<Signal>>();
        foreach (var s in signals)
        {
            foreach (var o in s.Objects.Distinct())
            {
                if (!signalsByObject.TryGetValue(o, out var list)) signalsByObject[o] = list = new List<Signal>();
                list.Add(s);
            }
        }

        string Who(ulong context) =>
            context == 0 ? "the processor" :
            !owner.TryGetValue(context, out var p) ? $"ctx {context & 0xffffffff:x8} (owner unseen)" :
            p != pid ? $"ctx {context & 0xffffffff:x8} of pid {p}" :
            $"ctx {context & 0xffffffff:x8} ({string.Join(", ", submitters[context].OrderByDescending(t => t.Value).Take(2).Select(t => Thread(t.Key)))})";

        Console.WriteLine($"== contexts of pid {pid}: {ours.Count} (the threads that queue to each; time on the card; wait packets)");
        foreach (var context in ours.OrderByDescending(c => onCard.GetValueOrDefault(c).Ms))
        {
            var card = onCard.GetValueOrDefault(context);
            var mine = waits.Where(w => w.Context == context).ToList();
            var waited = mine.Sum(w => w.End - w.Start);
            Console.WriteLine($"  {Who(context)}  [{Engine(context)}]");
            Console.WriteLine($"      on the card {card.Ms,8:F1} ms in {card.Packets,5} packets ({card.Ms / Math.Max(span, 0.001) / 10,5:F1} %), " +
                              $"longest {card.Longest,6:F1} ms, preempted {card.Preempted}; waits {mine.Count,5}, {waited,8:F1} ms in all, " +
                              $"longest {(mine.Count > 0 ? mine.Max(w => w.End - w.Start) : 0),6:F1} ms");
        }

        // The long waits of ours, each with the signal that ended it.
        var longWaits = waits.Where(w => ours.Contains(w.Context) && w.End - w.Start >= waitMs).OrderBy(w => w.Start).ToList();
        Console.WriteLine($"== waits of pid {pid} over {waitMs} ms: {longWaits.Count} - the signal that ended each (the last on its objects before its end)");
        var byPair = new Dictionary<(string, string), (int Count, double Ms)>();
        var shown = 0;
        foreach (var wait in longWaits)
        {
            Signal? ender = null;
            foreach (var o in wait.Objects.Distinct())
            {
                if (!signalsByObject.TryGetValue(o, out var list)) continue;
                var candidate = list.LastOrDefault(s => s.At <= wait.End + 0.05 && s.At >= wait.Start - 0.05);
                if (candidate != null && (ender == null || candidate.At > ender.At)) ender = candidate;
            }
            var signaller = ender == null ? "(no signal seen)" :
                            ender.Contexts.Any(c => c != 0) ? string.Join(" + ", ender.Contexts.Where(c => c != 0).Distinct().Select(Who)) :
                            ender.Process == pid ? $"the processor ({Thread(ender.Thread)})" : $"the processor (pid {ender.Process})";
            var pair = (Who(wait.Context), signaller);
            var was = byPair.GetValueOrDefault(pair);
            byPair[pair] = (was.Count + 1, was.Ms + (wait.End - wait.Start));
            if (shown++ < 25)
            {
                Console.WriteLine($"  {wait.Start / 1000,8:F3} s  {wait.End - wait.Start,7:F1} ms  {Who(wait.Context)} queued by {Thread(wait.Thread)}" +
                                  $"  <- {(ender == null ? "?" : ender.Kind)} by {signaller}{(ender == null ? "" : $" at {ender.At - wait.End:+0.00;-0.00} ms")}");
            }
        }
        Console.WriteLine("== long waits in all, by waiter <- signaller");
        foreach (var pair in byPair.OrderByDescending(p => p.Value.Ms))
        {
            Console.WriteLine($"  {pair.Value.Count,5} waits {pair.Value.Ms,9:F1} ms  {pair.Key.Item1}  <-  {pair.Key.Item2}");
        }

        // --timeline <seconds> <ms>: our contexts' packets and waits, and their signals, in that window, in order.
        var timelineAt = Array.IndexOf(Environment.GetCommandLineArgs(), "--timeline");
        if (timelineAt >= 0)
        {
            var arguments = Environment.GetCommandLineArgs();
            var from = double.Parse(arguments[timelineAt + 1]) * 1000;
            var to = from + double.Parse(arguments[timelineAt + 2]);
            Console.WriteLine($"== timeline {from / 1000:F3} s + {to - from:F0} ms: our contexts' packets (DMA: on the engine; queue: waits), signals");
            foreach (var e in all.Where(e => Ms(e) >= from && Ms(e) <= to))
            {
                var context = Number(e, "hContext");
                var contexts = Numbers(e, "hContext");
                var mine = ours.Contains(context) || contexts.Any(ours.Contains);
                var line = (e.TaskName, e.OpcodeName) switch
                {
                    ("DmaPacket", "win:Start") when mine => $"DMA start  seq {Number(e, "ulQueueSubmitSequence")}",
                    ("DmaPacket", "win:Stop") when mine => $"DMA stop   seq {Number(e, "ulQueueSubmitSequence")}",
                    ("QueuePacket", "win:Start") when mine && Find(e, "ObjectArray") != null =>
                        $"wait queued seq {Number(e, "SubmitSequence")} for {string.Join(",", Numbers(e, "DxgSyncObjectArray").Select(o => $"{o & 0xffffff:x6}"))} = {string.Join(",", Numbers(e, "FenceValue"))}",
                    ("QueuePacket", "win:Start") when mine => $"work queued seq {Number(e, "SubmitSequence")} ({Number(e, "DmaBufferSize")} bytes{(Number(e, "bPresent") != 0 ? ", present" : "")})",
                    ("QueuePacket", "win:Stop") when mine => $"queue done seq {Number(e, "SubmitSequence")}",
                    ("SignalSynchronizationObjectFromGpu", _) when mine =>
                        $"signals {string.Join(",", Numbers(e, "ObjectArray").Select(o => $"{o & 0xffffff:x6}"))} = {string.Join(",", Numbers(e, "MonitoredFenceValue"))}",
                    _ => null,
                };
                if (line == null) continue;
                var who = context != 0 ? context : contexts.FirstOrDefault(ours.Contains);
                Console.WriteLine($"  {Ms(e) / 1000,9:F4}  {Engine(who),-22} ctx {who & 0xffffffff:x8}  {line}");
            }
        }

        // The kernel calls the profiler times, per thread of ours.
        Console.WriteLine($"== timed kernel calls of pid {pid} (Profiler Start/Stop), by function and thread");
        var opened = new Dictionary<(int, ulong), double>();
        var calls = new Dictionary<(ulong, int), (int Count, double Ms, double Longest)>();
        foreach (var e in all.Where(e => e.TaskName == "Profiler" && e.ProcessId == pid))
        {
            var key = (e.ThreadId, Number(e, "Function"));
            if (e.OpcodeName == "win:Start")
            {
                opened[key] = Ms(e);
            }
            else if (e.OpcodeName == "win:Stop" && opened.Remove(key, out var began))
            {
                var took = Ms(e) - began;
                var was = calls.GetValueOrDefault((key.Item2, key.Item1));
                calls[(key.Item2, key.Item1)] = (was.Count + 1, was.Ms + took, Math.Max(was.Longest, took));
            }
        }
        foreach (var call in calls.OrderByDescending(c => c.Value.Ms).Take(12))
        {
            Console.WriteLine($"  function {call.Key.Item1,5}  {Thread(call.Key.Item2),-48} {call.Value.Count,6} calls " +
                              $"{call.Value.Ms,9:F1} ms, longest {call.Value.Longest,7:F1} ms");
        }
        return 0;
    }
}
