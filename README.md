# fb2k-trace

Kernel-level tracing and analysis for foobar2000 and whichever component is under scrutiny -
ones being developed and anyone's we need to understand (a third-party visualizer, two
versions of a plugin side by side, a behavior bisected across releases). Recording needs an
administrator once; everything after runs as the user, with no prompt on the screen.

## Layout

- `record/` - what an administrator installs once (`dev-setup.cmd`, run as administrator;
  `dev-undo.cmd` takes it all away):
  - the scheduled task \foobar2000\fb2k-trace (`trace-task.ps1`, run as SYSTEM, on demand
    only, by this user without a prompt), installed into
    `%ProgramData%\fb2k-trace\trace\` (administrators and SYSTEM write; users read
    and run; traces and results in `out\`, which this user alone reads and deletes);
  - heap stack collection (UMDH, gflags +ust) for one sandbox copy only, matched by its full
    path (`umdh-enable.cmd`); `heapflags.ps1` shows whether a process collects them;
  - private-network firewall rules for the sandbox copies (they never prompt).
- `.claude/skills/fb2k-trace/SKILL.md` - the audit method for Claude Code sessions: work is done
  efficiently, idle means idle - states and budgets, the sandbox, the cascade, reading each mode,
  the pitfalls already paid for.
- `analyze/` - reading traces as streams, never writing them out as text:
  - `FbTrace/` (C#, .NET 10, on TraceProcessing - WPA's engine as a library) - the standard:
    who commits memory, gives it back and touches it first, by call stack, in one process, with
    ours apart from everything else: `dotnet FbTrace.dll x.etl <pid> <folder with our DLLs and
    PDBs> [--no-ms-symbols]`. Function names: Microsoft's images from Microsoft's public symbol
    server - only those this process's stacks pass through, and never an image not made by
    Microsoft (ours and other plugins' names stay on this machine); each PDB transcoded once to
    a compact symcache and deleted, the cache under 2 GB in
    `%LOCALAPPDATA%\fb2k-trace\symbols`, its size reported every run. Ours: from the
    PDB beside each DLL (llvm-symbolizer). foobar2000's: from the PDBs its developer publishes,
    fetched once per version (`FbTrace --fb2k-symbols <version> <x64|x86|arm64ec>`), each image
    let into the lookup only when a local PDB's identity matches the trace's (so it is never
    asked of Microsoft's server). Other vendors' modules: module+offset (Symbols.cs).
    First touches under the kernel's ETW writer (`ntoskrnl!Etwp*`) are the recorder's own
    memory buffers, zeroed as events fill them on whichever thread writes the event - ours write
    many. They are counted apart, not as anyone's churn (one trace: 28.9 MB of 142.3 MB, 23 MB
    of it on our threads). Telling them apart needs Microsoft's symbols.
    Modes: `--retained`, `--resources`, `--gpu [--wait-ms N]`, and `--wakes` (a `cpu` trace): every
    wake of the process's threads by what ended its wait (which thread and from where, another
    process, or a timer or device) and where it waited; empty wakes (ran under `--empty-us`, then
    waited again); the UI thread's long runs (with the samples inside them), long waits and who
    ended them, and waits for a processor; waits inside window and graphics calls (`SendMessage`
    and the calls that send behind the caller's back, window-manager locks, GDI) with what they
    waited for and who ended them; the threads of other processes it woke.
    `[--window <from>-<to>] [--empty-us 50] [--ui-ms 16] [--ui <tid>] [--send-ms 15.6] [--top 12]
    [--depth 4]`. `tests/probes/send_probe.py` is a known workload to check it against.
    `--startup` (a `cpu` trace started before the program: the task's `out\recording.txt` says
    when the recorder runs): the start-up from the process's creation - a timeline of CPU,
    threads runnable at once against the processors (a herd), waits for a processor, threads born
    and images loaded; threads born by their creating stack (or start function); CPU by component
    (the first module on a stack that is neither Microsoft's nor a driver's); when the UI thread
    first waited for its messages. `[--for <s>] [--slice-ms 50] [--ready-ms 200]`.
    `FbTrace --ms-modules <pid>`: a running process's Microsoft-made modules (whose symbols may
    come from Microsoft) - the same rule the lookups use.
  - Building it: `powershell -NoProfile -ExecutionPolicy Bypass -File bootstrap.ps1` gets the
    SDK that `global.json` names into `.dotnet\` (git-ignored; no administrator, nothing
    machine-wide; Microsoft's `dotnet-install.ps1`, run only when its signature is Microsoft's),
    builds FbTrace and runs `FbTrace.Tests` (xunit v3, on Microsoft.Testing.Platform). Then
    `.dotnet\dotnet.exe analyze\FbTrace\bin\Release\net10.0\FbTrace.dll ...`.
  - The Python tools (`src/fb2k_trace`, standard library only, typed) run in uv's environment:
    `uv sync` once, then `uv run <tool>`. Checks: `uv run ruff check`, `uv run mypy`,
    `uv run bandit -r src`, `uv run pytest`. Besides the census below, for any component under
    scrutiny (a component's own tools import them):
    - `fb2k_trace.winreads` (`fb2k-winreads`): Windows read directly through ctypes - processes,
      their figures and handles, a card's memory, power - and `HiddenDesktop`, a desktop never
      shown, to run a sandbox player with nothing on the user's screen; `terminate` refuses any
      pattern that names no folder, so it never reaches the user's own player.
    - `fb2k-threads`: a process's threads - names, wakes, cycles, where each waits (symbols from
      `fb2k_trace.symbols`); `fb2k_trace.by_component` places each with its component, "ours"
      being the one named by `by_component.scrutinize`.
    - `fb2k-faults`: page faults by place, from the working set's watch (no administrator).
  - `fb2k-census` - what a running foobar2000 is doing, thread by thread, without a trace or an
    administrator: `uv run fb2k-census --pid N --seconds 10 --handles` - per thread (its name, or
    the module it started in) context switches a second, cycles a second and CPU time, ours
    apart; handles by type at the start and end. Read-only (the system's process and handle
    lists; threads opened for limited query). For "ours", compare against the same test with
    our component away (foobar2000 alone): work we cause on others' threads shows only there.
  - (Retired 2026-12-07: `trace_stacks.py`, xperf's text piped through Python - the cascade's
    first step, kept as a cross-check until FbTrace had proved itself: ~15x slower, no module
    names in a WPR trace, and without `-stacktimeshifting` a third of the faults lost their
    user-mode half. With it, every stack had matched FbTrace's to the fault. In git history.)

  The measures differ, and each is said by name: FbTrace follows each committed byte's lifetime
  (one call later freed in parts is several *pieces*; "given back" is only bytes that were
  committed), while xperf counts *calls*, each free with its whole range - reserved-only parts
  included. On one trace (528 MB, 2026-12-04): first touches identical (142.3 MB, 36,424
  faults), committed within 0.2 %, given back 355 MB (FbTrace) against 452 MB (xperf: 96 MB of
  it never committed).

## A trace, from a script

Write the request (data only: `profile` = cpu | faults | gpu | heap, `seconds` = 5-120,
`pid` for heap - a sandbox's process only) to
`%LOCALAPPDATA%\fb2k-trace\trace-request.txt`, run
`schtasks /run /tn "\foobar2000\fb2k-trace"`, and wait for `out\latest.txt` to change: one line,
always - complete, size limit reached (the newest part kept), events lost, refused (why), or
failed.

Limits, held by the task itself: 5-120 s (the task is stopped after 5 minutes); 1 GB in all;
it starts only with the trace's peak on disk plus 8 GB free (WPR's stop writes each
collector's buffers to its own file, then merges them: twice the trace for ~30 s, then deleted)
and its buffers plus 4 GB of memory free; traces older than a day go, at most one is kept from before; none within 2
minutes of the last. Delete a trace once it is summarized.

## The plan (agreed 2026-12-04)

1. xperf, piped - done, and outgrown: its dumper reads the whole trace whatever the range
   (~3-4 min a GB, measured). Recording settled on WPR memory mode (verified 2026-12-04):
   nothing written while recording, the images' identities kept (Microsoft's frames named),
   one trace left at the stop.
2. Now: `FbTrace` on TraceProcessing - 528 MB decoded in 11 s against the pipe's 232 s, with
   every frame of Windows named. Next for it: windows set by our own events (per skip), wait
   chains, routine comparisons of two traces.
3. C++ or Rust only for a need that forces them (analysis live inside a component, no
   managed runtime).

Then: a flight recorder - memory buffers always on at low cost, a snapshot written only when
something happens (a stutter seen by a component, or on request) - for rare bugs.

## Rules

- No full text dumps and no copies of a trace: read it as a stream, keep only summaries.
- Measure ours apart from everything else in the process: totals mix foobar2000's, Windows'
  and other components' work and vary from run to run.

A component under scrutiny points here: its repository answers the skill's contract
(`.claude/skills/fb2k-trace/SKILL.md`, section 0b) - its sandbox, its name, its runner, budgets,
events and pitfalls. Nothing here names a component.

## Privacy and license

- **Telemetry is off:** FbTrace switches off every .NET EventSource in its process
  (`EventSourceSupport` in `FbTrace.csproj`, kept off by a test), which is how Microsoft's
  TraceProcessing library writes its usage telemetry; `bootstrap.ps1` switches off the .NET
  command line's.
- **Symbols come from Microsoft's public symbol server** (for Microsoft's modules only) and from
  foobar2000.org: those servers see the requests, as any download does.
- Traces stay on this machine. MIT license (`LICENSE`).
