# fb2k-trace

Kernel-level tracing and analysis for foobar2000 components - ours (foo_out_chromecast and
the other projects) and anyone's we need to understand (a third-party visualizer, two
versions of a plugin side by side, a behavior bisected across releases). Recording needs an
administrator once; everything after runs as the user, with no prompt on the screen.

## Layout

- `record/` - what an administrator installs once (`dev-setup.cmd`, run as administrator;
  `dev-undo.cmd` takes it all away):
  - the scheduled task "foo_out_chromecast trace" (`trace-task.ps1`, run as SYSTEM, on demand
    only, by this user without a prompt), installed into
    `C:\ProgramData\foo_out_chromecast-dev\trace\` (administrators and SYSTEM write; users read
    and run; traces and results in `out\`, which this user alone reads and deletes);
  - heap stack collection (UMDH, gflags +ust) for one sandbox copy only, matched by its full
    path (`umdh-enable.cmd`); `heapflags.ps1` shows whether a process collects them;
  - private-network firewall rules for the sandbox copies (they never prompt).
- `analyze/` - reading traces as streams, never writing them out as text:
  - `trace_stacks.py` - who commits memory, gives it back and touches it first, by call
    stack, in one process: `xperf -i x.etl -quiet -a dumper | python trace_stacks.py --pid N
    --dll ours.dll` (our frames named from the PDB beside the DLL with llvm-symbolizer).

## A trace, from a script

Write the request (data only: `profile` = cpu | faults | gpu | heap, `seconds` = 5-120,
`pid` for heap - a sandbox's process only) to
`%LOCALAPPDATA%\foo_out_chromecast-dev\trace-request.txt`, run
`schtasks /run /tn "foo_out_chromecast trace"`, and wait for `out\latest.txt` to change: one line,
always - complete, size limit reached (the newest part kept), events lost, refused (why), or
failed.

Limits, held by the task itself: 5-120 s (the task is stopped after 5 minutes); 1 GB in all;
it starts only with the trace's size plus 8 GB free on the disk and its buffers plus 4 GB of
memory free; traces older than a day go, at most one is kept from before; none within 2
minutes of the last. Delete a trace once it is summarized.

## The plan (agreed 2026-12-04)

1. Now: xperf, piped. Record in memory and write once at the stop (WPR memory mode: the
   trace written once, with the images' identities, so every module's functions can be
   named - to be verified before adopting); let xperf join each stack's kernel and user
   halves (`dumper -stacktimeshifting`); a stateful pre-filter before Python; time slices
   decoded in parallel. Target: seconds per GB.
2. When that is outgrown - windows set by our own events (per skip), wait chains, routine
   comparisons of two traces, or decoding still too slow: a C# (.NET 8) tool on
   TraceProcessing (WPA's engine as a library), here.
3. C++ or Rust only for a need that forces them (analysis live inside a component, no
   managed runtime).

Then: a flight recorder - memory buffers always on at low cost, a snapshot written only when
something happens (a stutter seen by a component, or on request) - for rare bugs.

## Rules

- No full text dumps and no copies of a trace: read it as a stream, keep only summaries.
- Measure ours apart from everything else in the process: totals mix foobar2000's, Windows'
  and other components' work and vary from run to run.
