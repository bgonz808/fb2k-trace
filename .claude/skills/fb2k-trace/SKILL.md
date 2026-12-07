---
name: fb2k-trace
description: Audit a foobar2000 component (foo_out_chromecast first) for wasted work and stalls - wakes, context switches, cycles, page faults, allocations, memory and threads held, GPU time, the UI thread, start-up - with prompt-free ETW traces (FbTrace) and the no-trace census. Use to prove work is done efficiently and idle means idle, before a release, after any change to a hot path, and whenever something stutters, churns, leaks, holds on after stop, or makes the player sluggish - not only when it feels slow.
---

# fb2k-trace: work is done efficiently; idle means idle

The two tenets (the user's words). Everything below serves them:

- **Work is done efficiently.** Every wake, cycle, fault, allocation and byte held is paid for by
  output someone needs. "Fast enough" is not the bar; *no needless work* is.
- **Idle means idle.** Stopped, paused, primed or between tracks, our threads sleep until something
  real happens: no polls, no timers ticking for nothing, memory and threads given back.

This is an **audit**, not a symptom hunt: a regression nobody feels is still a regression. Run it on
a schedule (before each release, after each change to a hot path), not only when something is felt.

## 1. Where: the sandbox, never the user's player

Audit a **sandbox foobar2000**: a portable copy with its own profile, only the stock components and
ours - `%LOCALAPPDATA%\foo_out_chromecast-dev\fb2k-helper` (`fb2k-umdh` beside it has heap stacks on:
never time the picture there).
- **Attribution is clean:** no other plugins' threads, timers or memory to subtract.
- **The user's player is untouched:** never clicked, messaged, attached to or configured. Their
  running foobar2000 is read-only: the census, thread readouts and ETW are passive and fine to run;
  anything that sends it a message needs their yes first.
- **No windows on their screen:** run the sandbox on a hidden desktop (the component repo's
  `tools/soak/desk.ps1`: `-Hold <s>` keeps the desktop alive, `-Exe`/`-Arguments` start the player
  or hand it a command line such as `/exit` or `"/command:Chromecast picture test"`).
- **Baseline = foobar2000 alone:** the same run with our DLL parked (`foc_perf.py` does this). Work
  that appears only with ours - on any thread, in any process - is ours.
- Known sandbox artifact: after `/stop` on a hidden desktop, foobar2000's own main thread spins
  (foo_ui_std's Direct2D drawing, with or without us). Its CPU there is not ours.

## 2. States and budgets

Each state gets a budget per resource, written down (the component repo's
`docs/measurements/perf-baseline.tsv`, checked by `python -I tools/soak/foc_perf.py gate`). Zero is a
budget. States:

| State | What "idle means idle" or "efficient" means there |
|---|---|
| Start-up (to the main window answering) | foobar2000 alone vs with ours: image load, init, threads and memory made before anything plays |
| Never played / stopped | our threads asleep; no periodic wakes; nothing held for a cast that isn't happening |
| Paused, primed, between tracks | waits on real events only; whatever is held has a reason and an expiry |
| Playing, sound only | the sound's cost and nothing for a picture nobody asked for |
| Casting, per visualizer kind | cycles, wakes and allocations per *new picture*; the UI thread never waits on us |
| After stop (5, 30, 60 s) | threads gone, memory and GPU memory back to baseline, handles flat |
| Start/stop/seek/skip loops | nothing accumulates (memory, handles, threads, GPU memory) |

Resources: wakes/s per thread (and empty ones), cycles/s, page faults by kind, allocations/s, heap
blocks, private and working set, handles, GDI/USER objects, GPU memory, GPU engine time.

## 3. The cascade: cheapest look first

1. **Live figures, no trace, no administrator.**
   - `uv run fb2k-census --pid N --seconds 10 --handles` (this repo): per thread wakes/s, cycles/s,
     CPU, ours apart; handles by type.
   - The component's own `Resources` event / Resources page; `foc_perf.py audit|gate|threads`.
   These say *which state and which thread* is over budget.
2. **One trace, with the profile that answers that question** (section 4).
3. **Attribute every item:** each wake, fault, allocation or held byte gets a cause - fixed, or
   justified in writing. Then **A/B**: old and new builds alternated (A, B, A, B) in one power mode,
   compared in **cycles**, not milliseconds or CPU %. Believe only changes larger than the noise
   between two runs of the same build.

## 4. Recording a trace (no prompt)

The user ran `record\dev-setup.cmd` once as administrator (a scheduled task). If it is missing, say
so and ask them to run it - never trigger a UAC prompt yourself.

1. Write the request as data to `%LOCALAPPDATA%\foo_out_chromecast-dev\trace-request.txt`:
   `profile=cpu|faults|gpu|retained|heap`, `seconds=5..120` (`retained` up to 240; `heap` also
   `pid=` of a sandbox).
2. `schtasks /run /tn "foo_out_chromecast trace"`.
3. Wait for `%ProgramData%\foo_out_chromecast-dev\trace\out\latest.txt` to change: one line -
   complete, size limit reached, events lost, refused (why) or failed.

Limits held by the task: 1 GB a trace, disk and memory headroom to start, 2 minutes between traces,
traces older than a day deleted. **Delete each ETL once summarized**, by its literal path.

**Start-up:** ask for the trace first, start the sandbox ~8 s later (the recorder takes a few seconds
to come up). `--wakes` prints when the process started inside the trace; `--window` parts start-up
from what follows. Compare against the same run with ours parked.

| Question | Profile | Analysis |
|---|---|---|
| Why does a thread run? Needless switches? Idle not idle? UI stalls? | `cpu` | `FbTrace … --wakes` |
| CPU by thread from our own sampler, context switches | any (our provider is in every profile) | `FbTrace … --resources` |
| Who commits, frees and first-touches memory? Fault storms? | `faults` | `FbTrace x.etl <pid> <our folder>` |
| What is still held after a cast stops? | `retained` (span cast, stop, after) | `FbTrace … --retained` |
| Who has the GPU, who waits on whom? | `gpu` | `FbTrace … --gpu [--wait-ms N]` |
| Heap allocations by stack | `heap` (sandbox pid) | WPA / the heap trace |

FbTrace: `dotnet analyze/FbTrace/bin/Release/net8.0/FbTrace.dll <x.etl> <pid> [folder with our DLL
and its PDB] [mode]` - build it with `dotnet build -c Release` in `analyze/FbTrace`. The folder
must hold the **exact** DLL that ran (compare hashes) with its PDB, or our frames stay unnamed.

## 5. Reading `--wakes`

- **A wake** is a thread leaving a wait; a preempted thread resuming is not a new wake.
- **"why they woke"** groups wakes by thread, cause, wait reason and wait site:
  - *thread X* - another of our threads readied it; "readied from" is the stack that did.
  - *a timer or device (DPC)* - the kernel's; the thread that happened to be running is not charged.
  - *another process (pid)* - cross-process signaling (audio engine, DWM, a driver's service).
  - *waited p10/p50/p90*: a **narrow spread is a period** - a timer or a poll. In an idle state
    every period of ours needs a reason.
- **"empty wakes"** (ran under `--empty-us`, default 50 us, then waited again): needless switches
  by definition - a wake that found nothing to do.
- **UI thread** (`--ui <tid>`, else the process's first thread known to the trace; say which):
  - *runs of `--ui-ms` or longer* (default 16, a frame), with the CPU samples inside: what it did;
  - *waits of `--ui-ms` or longer* other than for its messages, and **who ended them** - if one of
    our threads ended a long UI wait, the UI waited on us (a lock, a join at stop, a synchronous
    call);
  - *woken by this process's other threads* - posted work and callbacks: each costs the UI a wake;
  - *ready but not running* - waiting for a processor (CPU starvation: what else ran then?).
- **"threads of other processes woken"**: work we cause elsewhere counts as ours.

## 6. Pitfalls already paid for

- **The observer:** foo_out_chromecast's Resources sampler is a thread-pool timer started by its
  provider's enable callback - it runs only while a trace listens (every profile here enables it).
  Its ~1 wake a second (a pool thread, so unnamed, waiting in `resource_sampler::take`) is the
  trace's cost, not idle's. Idle with no trace: zero wakes of ours.
- **foobar2000's own idle is not zero:** in the sandbox, stopped, it wakes ~31 times a second -
  21 of them the stock UPnP output (`foo_out_upnp`) polling its sockets every ~110 ms, half of them
  empty. That is the baseline to subtract, not ours to fix (2026-12-07).
- **Start-up stalls on Defender:** the UI thread's long waits at start-up (8 over 16 ms, longest
  73.5 ms) were ended by `MsMpEng.exe` - files being scanned as they open. Compare against
  foobar2000 alone before charging start-up time to a component.
- **Recorder's own memory:** first touches under `ntoskrnl!Etwp*` are the ETW buffers being filled
  on whichever thread writes an event - FbTrace counts them apart (needs Microsoft's symbols). Never
  claim "our" first touches without that split.
- **Faults by kind first:** a storm can be *transition* faults (PrintWindow remapping a DIB each
  call: 99.7 % of 67k/s once), not demand-zero. Read the "by kind" line before the tables.
- **The graphics kernel provider** records nothing without level 5, its keywords and state captured
  at start (the `gpu` profile has them).
- **The xperf pipe** (`fb2k-trace-stacks`) is a cross-check only: it needs `-stacktimeshifting` (else
  a third of the stacks lose their user half) and names no module in WPR traces.
- **The working-set watch** (no-admin fault finder) is a sample, blind to the graphics driver's
  write-combined memory; the address-space walk catches that kind.
- **Timer resolution** quantizes waits (15.6 ms by default): a narrow wait spread at ~15.6 ms or
  ~1 ms may be the clock, not the code. Say which resolution was in force.
- **Short tests mislead:** a 2160p visualizer fills for 60-70 s; report the climb and the settled
  part apart.
- **Never wake the discrete GPU** to measure (it idles by design): Intel's adapter only, unless it is
  already awake.
- **Never build during a measuring run.**

## 7. Symbols: whose names come from where

| Modules | Source | Kept in | Never |
|---|---|---|---|
| Microsoft's (ntdll, kernelbase, user32, win32u, combase, d3d11, dxgi, the kernel...) | Microsoft's public server (`https://msdl.microsoft.com/download/symbols`): only Microsoft-made images the process's stacks pass through | `%LOCALAPPDATA%\foo_out_chromecast-dev\symbols\symcache` (each PDB transcoded once, then deleted) | asked for any image that is not Microsoft's |
| Ours (`foo_out_chromecast.dll`) | the PDB beside the **exact** DLL that ran (llvm-symbolizer); pass that folder to FbTrace | the build folder (e.g. `build\x64\src\component\Release`) | named from another build; sent anywhere |
| foobar2000's (`foobar2000.exe`, `shared.dll`, its bundled components) | [foobar2000.org/PDB](https://www.foobar2000.org/PDB/), a folder per version: `PDB-x64-<date>.7z`, `PDB-ARM64EC-<date>.7z`, the unlabeled one probably x86 (`Mac.7z` is macOS). Older versions on request from its developer (contacting them is the user's call) | `%LOCALAPPDATA%\foo_out_chromecast-dev\symbols\foobar2000\<version>\<arch>\` | committed to this repo or passed on (no license is stated) |
| Other plugins | none public: module+offset. A PDB an author shares privately is used like ours | local only | sent anywhere |

- **Match before use:** a PDB's identity (GUID and age) must equal the one the trace recorded for
  that module (WPR records the images' identities). A mismatch is reported and the PDB not used -
  wrong names are worse than none. Versions drift: check the player's version
  (`(Get-Item foobar2000.exe).VersionInfo.ProductVersion`); the sandbox and the user's player can
  differ, and each needs its own folder.
- **One source per lookup:** a symbol path is a fall-through list - a miss in a local folder asks the
  next server, with the module's PDB name. Microsoft's server gets its own lookup with every
  non-Microsoft image excluded; foobar2000's and ours are local-only lookups.
- **Theirs is not ours:** foobar2000's named frames stay foobar2000's in every "ours apart" figure.
  Never pass foobar2000's folder as the folder of our DLLs.
- `uv run fb2k-ms-modules --pid N` lists which loaded modules are Microsoft's.
- Never set `_NT_SYMBOL_PATH` globally: every debugger and profiler on the machine would then fetch
  symbols for every module. FbTrace passes its path itself.
- Unpack with Windows' own `tar -xf <archive>.7z` (its libarchive reads 7z).
- The whole symbol folder stays under 2 GB (FbTrace trims it, oldest first).
- **State (2026-12-07):** FbTrace names Microsoft's frames and ours. foobar2000's PDBs are not wired
  in yet (planned: a local-only lookup, matched by identity) - until then its frames are
  module+offset. Release builds ship no PDB and none are archived yet, so a trace of a *released*
  build cannot name our frames: keep each release's PDBs (x86, x64, ARM64EC) privately, outside
  the package (planned in BuildRelease).

## 8. Rules

- Symbols: section 7.
- No full text dumps of traces: pipe and filter; no multi-GB files left behind.
- No paths written out in this repo: `%LOCALAPPDATA%`, `%ProgramData%`, `%ProgramFiles%`, the PATH.
- Traces and results stay on this machine; outward reports (to other plugins' authors) are the
  user's call.

## 9. The report

One block per state:

| Metric | Budget | Measured | vs last release | Attributed to |
|---|---|---|---|---|

Every number with its run conditions (build, power mode, visualizer, resolution, trace length), and
every over-budget item with its cause, or "unexplained" - never left blank.

## Worked example (2026-12-07)

A visualizer stalled the cast at 2160p HEVC. `gpu` trace -> `FbTrace --gpu`: the encoder's context
on the video engine was busy 78 % in ~130 ms packets. A bench with a fixed shader load reproduced
it: Intel's HEVC *Better/Balanced* run on the shader cores and collapse under visualizer load
(6.5 pictures/s at 40 % load); *Faster* is fixed-function and immune. Cause attributed, measured,
then fixed - in that order.
