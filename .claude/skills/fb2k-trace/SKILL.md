---
name: fb2k-trace
description: Audit foobar2000 and whichever component is under scrutiny for wasted work and stalls - wakes, context switches, cycles, page faults, allocations, memory and threads held, GPU time, the UI thread, start-up - with prompt-free ETW traces (FbTrace) and the no-trace census. Use in any session developing, profiling or debugging a foobar2000 (fb2k) component or plugin (foo_*.dll, the foobar2000 SDK): to prove work is done efficiently and idle means idle, before a release, after any change to a hot path, and whenever something stutters, churns, leaks, holds on after stop, or makes the player sluggish - not only when it feels slow.
---

# fb2k-trace: work is done efficiently; idle means idle

The two tenets (the user's words). Everything below serves them:

- **Work is done efficiently.** Every wake, cycle, fault, allocation and byte held is paid for by
  output someone needs. "Fast enough" is not the bar; *no needless work* is.
- **Idle means idle.** Stopped, paused, primed or between tracks, our threads sleep until something
  real happens: no polls, no timers ticking for nothing, memory and threads given back.

This is an **audit**, not a symptom hunt: a regression nobody feels is still a regression. Run it on
a schedule (before each release, after each change to a hot path), not only when something is felt.

## 0. Ready? Run this first, every time

`uv run fb2k-ready --fix --sandbox <the component's sandbox foobar2000.exe>` in this repository's
checkout. It is idempotent: it changes nothing when everything is in place, does what is missing and
needs no administrator (FbTrace built, or built again when its sources are newer), and names the rest:
- **Ready (exit 0):** go on.
- **The user is needed (exit 1):** show the user exactly what it printed and stop until it is done -
  usually the recorder's setup, run once by them in an elevated PowerShell (again when a pull
  changed the recorder: the installed copy is compared with this repository's). Never trigger an
  administrator prompt yourself. For a missing sandbox: ask for its path (0b, item 1), or help them
  make one.
- **Exit 2** (without --fix): run it with --fix.

## 0a. What comes from where

fb2k-trace audits foobar2000 and whichever component is under scrutiny; everything that is not
about one component is here.
- **This repository (fb2k-trace):** recording (`record/`: the task, its profile, dev-setup); the
  analysis (`analyze/FbTrace`); and the Python package `fb2k_trace` (`uv sync`, then `uv run ...`):
  `winreads` (the hidden desktop, the process readers, `terminate`; `fb2k-winreads`), the thread
  readout (`fb2k-threads`), the fault watch (`fb2k-faults`), `symbols`, the census
  (`fb2k-census`), and `by_component` - each thread placed with its component, "ours" being the
  component named by `by_component.scrutinize(name, also)` (none named: foobar2000 alone).
- **The component under scrutiny:** what only it knows - the contract below (0b). Its repository
  points to this skill and answers the contract; this skill names no component. "Ours" below
  means the component under scrutiny.

## 0b. The contract: what the component under scrutiny supplies

Before auditing, find these in the component's repository (its developer docs or CLAUDE.md point
here and answer them); ask the user for any that are missing:
1. **Its sandbox:** the path of a portable foobar2000 (the installer's portable mode) with its own
   profile, the stock components and this component only (`profile\user-components-x64\<name>\`),
   in a folder **named `fb2k-helper`** - e.g. `%LOCALAPPDATA%\<component>-dev\fb2k-helper`. The
   name matters: `winreads.terminate` and the fault watch refuse any foobar2000 outside a folder
   named `fb2k-helper` (or `fb2k-probe`), so the user's own player is never reached.
2. **Its name, for "ours":** `by_component.scrutinize("<name>", also)` (its threads, `<name>.dll`,
   other modules that are its); `fb2k-census --ours <its threads' name prefix>` (no default:
   nothing set apart); FbTrace's third argument, the folder holding the exact DLL that ran and its
   PDB.
3. **Its runner:** how to set up and play each scenario in the sandbox on a hidden desktop, and the
   same with its DLL parked (moved out of `user-components-x64`) - foobar2000 alone, the baseline.
4. **Its budgets:** per state and resource (section 2), written down where its runner gates them.
5. **Its own events, if any:** its ETW provider. The recording profile (`record/fb2k-trace.wprp`)
   enables only the providers listed there, and `FbTrace --resources` reads one component's own
   Resources event; another component's provider is added there (a request naming providers is
   still to come).
6. **Its known pitfalls:** what its notes say is the trace's cost, the warm-up, the states that
   differ.

Once per PC, not per component: section 0 covers it (the recorder's task serves every component).

## 1. Where: the sandbox, never the user's player

Audit a **sandbox foobar2000** (0b): a portable copy with its own profile, only the stock
components and ours. A second copy kept for heap stacks (`fb2k-umdh` beside it) is never timed:
collecting stacks slows everything it does.
- **Attribution is clean:** no other plugins' threads, timers or memory to subtract.
- **The user's player is untouched:** never clicked, messaged, attached to or configured. Their
  running foobar2000 is read-only: the census, thread readouts and ETW are passive and fine to run;
  anything that sends it a message needs their yes first.
- **No windows on their screen:** run the sandbox on a hidden desktop - this repository's
  `fb2k_trace.winreads`: `HiddenDesktop(name)` (the desktop lives while it is open; the
  player started on it holds it too), `.start(exe, arguments)` starts the player or hands it a
  command line such as `/exit` or `"/command:<a menu command>"`. Its readers (`find`,
  `procstat`, `procfacts`, `handles`, all ctypes: ~3 ms a read, no process started) and
  `terminate(like)` - which refuses a pattern that names no folder, so it never reaches the
  user's own player.
- **Baseline = foobar2000 alone:** the same run with our DLL parked (the component's runner). Work
  that appears only with ours - on any thread, in any process - is ours.
- Known sandbox artifact: after `/stop` on a hidden desktop, foobar2000's own main thread spins
  (foo_ui_std's Direct2D drawing, with or without us). Its CPU there is not ours.

## 2. States and budgets

Each state gets a budget per resource, written down where the component's runner checks it (0b).
Zero is a budget. States:

| State | What "idle means idle" or "efficient" means there |
|---|---|
| Start-up (to the main window answering) | foobar2000 alone vs with ours: image load, init, threads and memory made before anything plays |
| Never played / stopped | our threads asleep; no periodic wakes; nothing held for work that isn't happening |
| Paused, primed, between tracks | waits on real events only; whatever is held has a reason and an expiry |
| Playing, sound only | the sound's cost and nothing for a picture nobody asked for |
| Working, per kind of work | cycles, wakes and allocations per unit of output (a picture, a page, a file); the UI thread never waits on us |
| After stop (5, 30, 60 s) | threads gone, memory and GPU memory back to baseline, handles flat |
| Start/stop/seek/skip loops | nothing accumulates (memory, handles, threads, GPU memory) |

Resources: wakes/s per thread (and empty ones), cycles/s, page faults by kind, allocations/s, heap
blocks, private and working set, handles, GDI/USER objects, GPU memory, GPU engine time.

## 3. The cascade: cheapest look first

1. **Live figures, no trace, no administrator.**
   - `uv run fb2k-census --pid N --seconds 10 --handles` (this repo): per thread wakes/s, cycles/s,
     CPU, ours apart; handles by type.
   - The component's own figures, if it has them (its events, pages, runner).
   These say *which state and which thread* is over budget.
2. **One trace, with the profile that answers that question** (section 4).
3. **Attribute every item:** each wake, fault, allocation or held byte gets a cause - fixed, or
   justified in writing. Then **A/B**: old and new builds alternated (A, B, A, B) in one power mode,
   compared in **cycles**, not milliseconds or CPU %. Believe only changes larger than the noise
   between two runs of the same build.

## 4. Recording a trace (no prompt)

The user ran the recorder's setup once as administrator (0b; the task \foobar2000\fb2k-trace). If it is missing, say
so and ask them to run it - never trigger a UAC prompt yourself.

1. Write the request as data to `%LOCALAPPDATA%\fb2k-trace\trace-request.txt`:
   `profile=cpu|faults|gpu|retained|heap`, `seconds=5..120` (`retained` up to 240; `heap` also
   `pid=` of a sandbox).
2. `schtasks /run /tn "\foobar2000\fb2k-trace"`.
3. Wait for `%ProgramData%\fb2k-trace\trace\out\latest.txt` to change: one line -
   complete, size limit reached, events lost, refused (why) or failed. Its seconds are the whole
   run - WPR's stop and merge take most of a short one (5 s asked: "cpu 47 s") - not the recording.

Limits held by the task: 1 GB a trace, disk and memory headroom to start, 2 minutes between traces,
traces older than a day deleted - and **a new trace deletes every earlier one but the last**: at most
two exist at once, so read each trace before the request after next (a batch of six read at the
end lost four, 2026-12-07). **Delete each ETL once summarized**, by its literal path.

**Start-up, the whole of it:** ask for the trace first; start the program only once
`%ProgramData%\fb2k-trace\trace\out\recording.txt` is newer than the request - the task
writes it the moment the recorder runs (time, profile, seconds) and removes it when the run ends,
however it ends. The task runs as SYSTEM: it never starts the player itself - the component's
runner does, on its hidden desktop, as the user, once the marker appears (and parked, for the
baseline: foobar2000 alone); it then gives the `--startup` command to run.
`FbTrace … --startup` reads it from the process's creation (section 5b); `--wakes` prints when
the process started, and `--window` parts start-up from what follows. Compare against the same run
with ours parked. A hang longer than the trace needs a trigger instead (the flight recorder).

| Question | Profile | Analysis |
|---|---|---|
| Why does a thread run? Needless switches? Idle not idle? UI stalls? | `cpu` | `FbTrace … --wakes` |
| What does start-up cost, who spends it, a herd, when is the UI ready? | `cpu` (started before the program) | `FbTrace … --startup` |
| CPU by thread from the component's own sampler, context switches | any (its provider in the profile: 0b) | `FbTrace … --resources` |
| Who commits, frees and first-touches memory? Fault storms? | `faults` | `FbTrace x.etl <pid> <our folder>` |
| What is still held after the work stops? | `retained` (span the work, its stop, after) | `FbTrace … --retained` |
| Who has the GPU, who waits on whom? | `gpu` | `FbTrace … --gpu [--wait-ms N]` |
| Heap allocations by stack | `heap` (sandbox pid) | WPA / the heap trace |

FbTrace: `.dotnet\dotnet.exe analyze\FbTrace\bin\Release\net10.0\FbTrace.dll <x.etl> <pid> [folder
with our DLL and its PDB] [mode]` - `bootstrap.ps1` gets the pinned .NET 10 SDK into `.dotnet\`
(no administrator), builds it and runs its tests. The folder
must hold the **exact** DLL that ran (compare hashes) with its PDB, or our frames stay unnamed.
`--no-ms-symbols` skips Microsoft's server (foobar2000's fetched names still load);
`FbTrace --fb2k-symbols <version> <arch>` fetches foobar2000's (section 7).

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
    call, a `SendMessage` to a window our thread owns);
  - *woken by this process's other threads* - posted work and callbacks: each costs the UI a wake;
  - *ready but not running* - waiting for a processor (CPU starvation: what else ran then?).
- **"waits inside window and graphics calls"** (every thread): a wait whose first user-mode frame
  is in `win32u` and is not the thread's own message wait (`GetMessage`, `PeekMessage`,
  `MsgWaitForMultipleObjects`, `WaitMessage` - those are rest). The call is named by its outermost
  `user32` frame (`SendMessageW`, `SetWindowPos`...). What it waited *for*, from the kernel's
  reason: *another thread's window* (a send, or a call that sends behind the caller's back to a
  window another thread owns), *a lock in the window manager* (whoever held it ended the wait), or
  *the kernel* (GDI, the graphics kernel). All counted, with a band at 1 ms; those of `--send-ms`
  (default 15.6, a timer tick) or longer listed with who ended them and the call site. Needs
  `user32`/`win32u` names: without them the line says "not told apart", never guesses.
  Proved 2026-12-07 with `tests/probes/send_probe.py` (24 sends blocked 50 ms, 96 quick, posts):
  exactly the 24 listed, the quick ones only counted, the window thread's `GetMessage` as rest.
- **"threads of other processes woken"**: work we cause elsewhere counts as ours.

## 5b. Reading `--startup`

`[--for <s>] [--slice-ms 50] [--ready-ms 200]`, from the process's creation:
- **The timeline** (quiet slices - under 2 % busy, nothing born or loaded - left out): CPU used,
  the **peak of its threads runnable at once** (ready or running) against the processors there are
  - over that count is a *herd*, marked - the longest wait for a processor, threads born, images
  loaded, how long the UI thread ran.
- **Threads born:** by the stack that made them when the profile records creation stacks (the `cpu`
  profile does from 2026-12-08, `ThreadCreate`, once the task is reinstalled), else by the function
  each started in (`TppWorkerThread` is the thread pool; `thread_start` the C runtime's - whose,
  only the creation stack says).
- **CPU by component:** each sample charged to the first module on its stack that is neither
  Microsoft's nor a driver's (the driver store) - a DLL's initialization is the DLL's, a device
  the UI creates is the UI's. "(Microsoft's only)" groups (the loader, window creation) show their
  own frames. Ours always gets a line.
- **The UI thread:** "ready for input" is when it first waited `--ready-ms` or more for its
  messages; its longest run; its longest other wait and who ended it.

First reading (2026-12-07, the sandbox, idle start, a machine busy building): 1.35 s CPU, nearly all
in the first 1.3 s; at most 5 of 20 processors' worth runnable (no herd); ready for input 1.25 s
after creation; the loader 332 samples, foo_ui_std 400 (its windows and list painting - and calls
into an NVIDIA user-mode driver module, `nvdlistx.dll`, at start: foobar2000's own UI touching the
discrete card's driver - to check against the "never wake the dGPU" rule), foo_out_upnp 69 (device
discovery), components loaded through `shared.dll!uLoadLibrary` 67; ours 14.

## 6. Pitfalls already paid for

- **Never trace while anything builds:** WPR's save waited ~200 s behind a three-architecture
  build - a 35 s trace became 239 s and 763 MB (2026-12-07). Ask what is running first.

- **The observer:** a component that samples itself when its ETW provider is enabled (an enable
  callback starting a timer) wakes only while a trace listens: those wakes are the trace's cost,
  not idle's. Check its notes (0b) before calling idle not idle.
- **foobar2000's own idle is not zero:** in the sandbox, stopped, it wakes ~31 times a second -
  21 of them the stock UPnP output (`foo_out_upnp.dll!PP::waitForFD::waitPoll`, a `select` with a
  timeout) polling its sockets every ~110 ms, half of them empty. That is the baseline to
  subtract, not ours to fix (2026-12-07).
- **Start-up stalls on Defender:** the UI thread's long waits at start-up (8 over 16 ms, longest
  73.5 ms) were ended by `MsMpEng.exe` scanning each component DLL as it loads
  (`component_manager::on_app_init <- CComponentLoader::Finalize <- CComponentModule::Load <-
  shared.dll!uLoadLibrary`). Compare against foobar2000 alone before charging start-up to one.
- **Other programs hold the window manager's locks:** on this machine `HDJSeriesCPL.exe` (the
  Hercules DJ control panel) and `procexp64.exe` ended short `WrResource` waits inside window
  calls of every process traced - ours included.
  Sub-millisecond so far; a long one would show in the window-calls list, ended by them.
- **win32u's stubs have two names** (`NtUser...` and `ZwUser...` at one address); either comes
  back from the symbols. FbTrace normalizes them; anything matching stub names must too.
- **Recorder's own memory:** first touches under `ntoskrnl!Etwp*` are the ETW buffers being filled
  on whichever thread writes an event - FbTrace counts them apart (needs Microsoft's symbols). Never
  claim "our" first touches without that split.
- **Faults by kind first:** a storm can be *transition* faults (PrintWindow remapping a DIB each
  call: 99.7 % of 67k/s once), not demand-zero. Read the "by kind" line before the tables.
- **The graphics kernel provider** records nothing without level 5, its keywords and state captured
  at start (the `gpu` profile has them).
- **xperf's text dumper**, if ever used again (the Python pipe over it is retired): it needs
  `-stacktimeshifting` (else a third of the stacks lose their user half) and names no module in
  WPR traces.
- **The working-set watch** (no-admin fault finder) is a sample, blind to the graphics driver's
  write-combined memory; the address-space walk catches that kind.
- **Timer resolution** quantizes waits (15.6 ms by default): a narrow wait spread at ~15.6 ms or
  ~1 ms may be the clock, not the code. Say which resolution was in force.
- **Short tests mislead:** caches and pools fill over the first minute of work; report the climb
  and the settled part apart.
- **Never wake the discrete GPU** to measure (it idles by design): Intel's adapter only, unless it is
  already awake.
- **Never build during a measuring run.**

## 7. Symbols: whose names come from where

| Modules | Source | Kept in | Never |
|---|---|---|---|
| Microsoft's (ntdll, kernelbase, user32, win32u, combase, d3d11, dxgi, the kernel...) | Microsoft's public server (`https://msdl.microsoft.com/download/symbols`): only Microsoft-made images the process's stacks pass through | `%LOCALAPPDATA%\fb2k-trace\symbols\symcache` (each PDB transcoded once, then deleted) | asked for any image that is not Microsoft's |
| Ours (the component's DLL, `<name>.dll`) | the PDB beside the **exact** DLL that ran (llvm-symbolizer); pass that folder to FbTrace | its build folder | named from another build; sent anywhere |
| foobar2000's (`foobar2000.exe`, `shared.dll`, its bundled components) | [foobar2000.org/PDB](https://www.foobar2000.org/PDB/), a folder per version: `PDB-x64-<date>.7z`, `PDB-ARM64EC-<date>.7z`, the unlabeled one probably x86 (`Mac.7z` is macOS). Older versions on request from its developer (contacting them is the user's call) | `%LOCALAPPDATA%\fb2k-trace\symbols\foobar2000\<version>\<arch>\` | committed to this repo or passed on (no license is stated) |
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
- `FbTrace --ms-modules <pid>` lists which of a running process's modules are Microsoft's (the
  same rule the lookups use - one owner, Symbols.cs).
- Never set `_NT_SYMBOL_PATH` globally: every debugger and profiler on the machine would then fetch
  symbols for every module. FbTrace passes its path itself.
- **Fetching foobar2000's:** `FbTrace --fb2k-symbols <version> <x64|x86|arm64ec>` downloads that
  version's archive from foobar2000.org, unpacks it with Windows' own `tar` (its libarchive reads
  7z) and deletes the archive. 2.26.3 x64 (2026-12-07): 11 PDBs, 232 MB - `foobar2000.exe`,
  `shared.dll`, `sqlite3.dll` and the bundled components (`foo_ui_std`, `foo_out_upnp`,
  `foo_input_std`, `foo_dsp_std`, `foo_converter`, `foo_fileops`, `foo_freedb2`, `foo_unpack`).
  A trace of a version not fetched says so and names the command.
- **How one lookup stays safe:** TraceProcessing loads symbols once per trace, so Microsoft's server
  and foobar2000's folder share a path. FbTrace reads each local PDB's own identity (its info and
  DBI streams) first and lets an image into the lookup only when they match the trace's; the
  local folder comes first, so a matched image is found there and never reaches the server. Every
  other non-Microsoft image is excluded. The run says how many of each were named
  ("(names: N Microsoft images from Microsoft's server; M of foobar2000 2.26.3's images ...)").
- The whole symbol folder stays under 2 GB (FbTrace trims it, oldest first).
- FbTrace names Microsoft's frames, foobar2000's (fetched versions) and ours, in every mode. A
  *released* build's frames are named only with that release's own PDBs, kept privately outside
  its package (x86, x64, ARM64EC).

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

Every number with its run conditions (build, power mode, the component's settings, trace length), and
every over-budget item with its cause, or "unexplained" - never left blank.

## How a finding goes

A stall is seen; the cascade picks the profile (a GPU stall: `gpu`, then `FbTrace --gpu`); the
trace names who held what and for how long; a bench with that load held fixed reproduces it; the
cause is written down with its numbers - and only then fixed, the fix measured against the same
bench. Cause attributed, measured, then fixed, in that order.
