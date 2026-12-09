"""faults.ps1 in Python (ctypes): who makes a process's page faults - each fault the system adds a
page for, with the instruction that made it, the address it touched and the thread (Windows'
working-set watch: InitializeProcessForWsWatch, GetWsChangesEx - no administrator, no ETW). Counted
by thread, by code (module!function), by memory (image, mapped file, heap, a thread's stack, other
private memory by its allocation's size), and how many landed on a page that had already faulted
in the window (memory given back and taken again).

A sample, not a count: measured against the process's own count (2026-12-03), the watch records
every fault on mapped memory, about two in three on heap memory given back and taken again, one in
three on heap memory touched the first time, and one in eight on fresh private memory (the
system's fast way for those skips the watch). Within one kind of memory its shares are right; "the
process's own count" in the first line says how much it missed. (Each fault's call stack needs
ETW: an elevated trace.)

NOT read-only: the watch, once on, stays on in that process until it ends. Sandbox only: run()
refuses any foobar2000 outside a folder named fb2k-helper or fb2k-probe (never the user's own
player).

    run(like="fb2k-helper", delay=14, seconds=16, top=25, symbols="", every=0) -> str
    every: also the faults of the busiest threads every so many seconds (what changes when)

The text is faults.ps1's as foc_perf printed it (PowerShell 7 ran it: numbers as .NET prints them,
winreads.fixed_core). One difference by intent: faults.ps1 put Microsoft's symbol server in front
of every module; here it is asked for Microsoft-made modules only (symbols.py) - the names are the
same, as that server holds no one else's.

    fb2k-faults [--like fb2k-helper] [--delay 14] [--seconds 16] [--top 25]
           [--symbols PATH] [--every 5] [--out FILE]
"""

import argparse
import ctypes
import ctypes.wintypes as wt
import os
import struct
import time
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from fb2k_trace import symbols as symbols_
from fb2k_trace import winreads
from fb2k_trace.winreads import fixed_core

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = winreads.ntdll

DEBUGGERS = Path(r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64")
KERNEL = 0xFFFF800000000000  # addresses from here on are the kernel's
# PSAPI_WS_WATCH_INFORMATION_EX: the instruction, the address, the thread (then flags).
ENTRY = struct.Struct("<QQQ8x")
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_NO_MORE_ITEMS = 259
MEM_COMMIT, MEM_MAPPED, MEM_IMAGE = 0x1000, 0x40000, 0x1000000
TEB_DEALLOCATION_STACK = 0x1478  # x64 TEB: where its stack's allocation begins
PEB_NUMBER_OF_HEAPS, PEB_PROCESS_HEAPS = 0xE8, 0xF0  # x64 PEB


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_uint64),
        ("AllocationBase", ctypes.c_uint64),
        ("AllocationProtect", wt.DWORD),
        ("PartitionId", wt.WORD),
        ("RegionSize", ctypes.c_uint64),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
    ]


class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
    _fields_ = [
        ("cb", wt.DWORD),
        ("PageFaultCount", wt.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivateUsage", ctypes.c_size_t),
    ]


kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.OpenProcess.restype = wt.HANDLE
kernel32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.OpenThread.restype = wt.HANDLE
kernel32.CloseHandle.argtypes = [wt.HANDLE]
kernel32.K32InitializeProcessForWsWatch.argtypes = [wt.HANDLE]
kernel32.K32GetWsChangesEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(wt.DWORD)]
kernel32.K32GetProcessMemoryInfo.argtypes = [
    wt.HANDLE,
    ctypes.POINTER(PROCESS_MEMORY_COUNTERS_EX),
    wt.DWORD,
]
kernel32.VirtualQueryEx.argtypes = [
    wt.HANDLE,
    ctypes.c_void_p,
    ctypes.POINTER(MEMORY_BASIC_INFORMATION),
    ctypes.c_size_t,
]
kernel32.VirtualQueryEx.restype = ctypes.c_size_t
kernel32.K32GetMappedFileNameW.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.LPWSTR, wt.DWORD]
kernel32.K32GetMappedFileNameW.restype = wt.DWORD
kernel32.ReadProcessMemory.argtypes = [
    wt.HANDLE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
ntdll.NtQueryInformationProcess.argtypes = [
    wt.HANDLE,
    ctypes.c_int,
    ctypes.c_void_p,
    wt.ULONG,
    ctypes.POINTER(wt.ULONG),
]
ntdll.NtQueryInformationProcess.restype = ctypes.c_long


@dataclass(frozen=True, kw_only=True, slots=True)
class Fault:
    """A fault the watch recorded: the instruction, the address, the thread, seconds into the
    window, and what the address was when it was read."""

    pc: int
    va: int
    tid: int
    at: float
    memory: str


@dataclass(frozen=True, kw_only=True, slots=True)
class SeenThread:
    """A faulting thread: its name ("[description] start module", or "(gone)") and where its
    stack's allocation begins (0 if unknown)."""

    name: str
    stack: int


def kb(size: int) -> str:
    return f"{fixed_core(size / 1048576.0, 1)} MB" if size >= 1 << 20 else f"{size // 1024} KB"


def report(
    *,
    faults: Sequence[Fault],
    names: Mapping[int, str],
    code: Callable[[int], str],
    elapsed: float,
    own: int,
    lost: int,
    top: int,
    every: int,
) -> str:
    """faults.ps1's lines: the faults counted by thread (`names`: each tid's), by code (`code`: an
    instruction's module!function), by memory, the three together, the pages faulted again, and
    (every > 0) the busiest threads' faults a second. `own`: the process's own count of faults in
    the window."""
    lines = [
        f"watched {fixed_core(elapsed, 1)} s: {len(faults)} faults recorded"
        f" ({fixed_core(len(faults) / elapsed, 0)}/s), the process's own count"
        f" {fixed_core(own / elapsed, 0)}/s, lost {lost}"
    ]

    def table(title: str, keys: Iterable[str]) -> None:
        lines.append(title)
        lines.extend(rates(Counter(keys), elapsed, top))

    table("by thread:", (f"{fault.tid} {names[fault.tid]}" for fault in faults))
    table("by code:", (code(fault.pc) for fault in faults))
    table("by memory:", (fault.memory for fault in faults))
    table(
        "by thread | code | memory:",
        (f"{names[fault.tid]} | {code(fault.pc)} | {fault.memory}" for fault in faults),
    )
    # Pages faulted more than once in the window: given back (decommitted, trimmed, unmapped) and
    # touched again.
    seen: set[int] = set()
    again: Counter[str] = Counter()
    for fault in faults:
        page = fault.va >> 12
        if page in seen:
            again[fault.memory] += 1
        seen.add(page)
    repeated = len(faults) - len(seen)
    lines.append(
        f"pages: {len(seen)} distinct; {repeated} faults ({fixed_core(repeated / elapsed, 1)}/s)"
        " on a page already faulted in the window"
    )
    lines.append("faulted again, by memory:")
    lines.extend(rates(again, elapsed, top))
    if every > 0:
        lines.extend(timeline(faults, names, elapsed, every))
    return "\n".join(lines)


def rates(counts: Counter[str], elapsed: float, top: int) -> list[str]:
    """The most counted first (ties in the order first seen), a second each."""
    ranked = sorted(counts.items(), key=lambda item: -item[1])[: max(top, 0)]
    return [f"  {fixed_core(count / elapsed, 1):>7}/s  {key}" for key, count in ranked]


def timeline(
    faults: Sequence[Fault], names: Mapping[int, str], elapsed: float, every: int
) -> list[str]:
    """The busiest threads, a column each, a row every `every` seconds (faults a second)."""
    by_thread = Counter(fault.tid for fault in faults)
    busiest = [tid for tid, _ in sorted(by_thread.items(), key=lambda item: -item[1])[:6]]
    lines = [f"faults a second, every {every} s, by thread:"]
    lines.extend(f"  [{column}] {tid} {names[tid]}" for column, tid in enumerate(busiest))
    # A row from each start (summed as faults.ps1 summed them: whole seconds, exact) while before
    # the window's end; a fault in the row with start <= at < start + every (floor: exact).
    rows: list[float] = []
    start = 0.0
    while start < elapsed:
        rows.append(start)
        start += every
    counts: Counter[tuple[int, int]] = Counter()
    for fault in faults:
        index = int(fault.at // every)
        if 0 <= index < len(rows):
            counts[(index, fault.tid)] += 1
            counts[(index, -1)] += 1  # (-1: all threads)
    for index, start in enumerate(rows):
        line = f"  {fixed_core(start, 0):>5} s"
        for tid in busiest:
            line += f" {fixed_core(counts[(index, tid)] / float(every), 0):>7}"
        line += f"   all {fixed_core(counts[(index, -1)] / float(every), 0):>7}"
        lines.append(line)
    return lines


class Watch:
    """The watched process: its modules, heaps, the threads and allocations seen."""

    def __init__(self, process: int):
        self.process = process
        self.modules: list[winreads.ModuleSpan] = []
        self.threads: dict[int, SeenThread] = {}
        self.sizes: dict[int, int] = {}
        self.heaps: set[int] = set()
        self.region = MEMORY_BASIC_INFORMATION()
        self.word = ctypes.c_uint64()
        self.mapped = ctypes.create_unicode_buffer(1024)

    def where(self, address: int) -> str:
        return "(kernel)" if address >= KERNEL else winreads.where(self.modules, address)

    def pointer(self, address: int) -> int:
        """8 bytes of the process's memory, or 0 if they cannot be read."""
        done = ctypes.c_size_t(0)
        if not kernel32.ReadProcessMemory(
            self.process, address, ctypes.byref(self.word), 8, ctypes.byref(done)
        ):
            return 0
        return int(self.word.value)

    def find_heaps(self) -> None:
        """The process's heaps, from its PEB (NumberOfHeaps, ProcessHeaps)."""
        basic = ctypes.create_string_buffer(48)
        if ntdll.NtQueryInformationProcess(self.process, 0, basic, 48, None) != 0:
            return
        peb = struct.unpack_from("<Q", basic, 8)[0]
        count = ctypes.c_uint32(0)
        done = ctypes.c_size_t(0)
        if not kernel32.ReadProcessMemory(
            self.process, peb + PEB_NUMBER_OF_HEAPS, ctypes.byref(count), 4, ctypes.byref(done)
        ):
            return
        listed = self.pointer(peb + PEB_PROCESS_HEAPS)
        for index in range(min(count.value, 256)):
            self.heaps.add(self.pointer(listed + 8 * index))

    def thread(self, tid: int) -> SeenThread:
        """A faulting thread, read the first time it is seen (later: as it was then)."""
        known = self.threads.get(tid)
        if known is not None:
            return known
        seen = SeenThread(name="(gone)", stack=0)
        handle = kernel32.OpenThread(0x40 | 0x800, False, tid)  # query information, limited
        if handle:
            description = winreads.description_of(handle)
            address = winreads.start_of(handle)
            began = "?" if address is None else self.where(address)
            basic = ctypes.create_string_buffer(48)
            stack = 0
            if ntdll.NtQueryInformationThread(handle, 0, basic, 48, None) == 0:
                stack = self.pointer(struct.unpack_from("<Q", basic, 8)[0] + TEB_DEALLOCATION_STACK)
            named = f"[{description}] " if description else ""
            seen = SeenThread(name=f"{named}start {began.split('+')[0]}", stack=stack)
            kernel32.CloseHandle(handle)
        self.threads[tid] = seen
        return seen

    def query(self, address: int) -> bool:
        return bool(
            kernel32.VirtualQueryEx(
                self.process,
                address,
                ctypes.byref(self.region),
                ctypes.sizeof(MEMORY_BASIC_INFORMATION),
            )
        )

    def allocation_size(self, base: int) -> int:
        """An allocation's whole reserved size: its regions walked from its base."""
        known = self.sizes.get(base)
        if known is not None:
            return known
        at, size = base, 0
        for _ in range(4096):
            if not self.query(at) or self.region.AllocationBase != base:
                break
            size += self.region.RegionSize
            at = self.region.BaseAddress + self.region.RegionSize
        self.sizes[base] = size
        return size

    def memory(self, va: int) -> str:
        """What an address is now: image, mapped file, heap, stack or private memory."""
        if va >= KERNEL:
            return "(kernel)"
        if not self.query(va):
            return "(not queried)"
        region = self.region
        if region.State != MEM_COMMIT:
            return "(freed since)"
        if region.Type == MEM_IMAGE:
            module = winreads.module_at(self.modules, va)
            return f"image {'?' if module is None else module.name}"
        base = int(region.AllocationBase)
        if region.Type == MEM_MAPPED:
            if kernel32.K32GetMappedFileNameW(self.process, va, self.mapped, 1024) > 0:
                return "mapped " + self.mapped.value.replace("/", "\\").rsplit("\\", 1)[-1]
            return f"mapped section (no file) {kb(self.allocation_size(base))}"
        if base in self.heaps:
            return "heap (its first segment)"
        if any(thread.stack == base for thread in self.threads.values()):
            return "stack"
        executable = " exec" if region.Protect & 0xF0 else ""
        return f"private {kb(self.allocation_size(base))}{executable}"


def page_faults(process: int) -> int:
    counters = PROCESS_MEMORY_COUNTERS_EX()
    kernel32.K32GetProcessMemoryInfo(process, ctypes.byref(counters), ctypes.sizeof(counters))
    return int(counters.PageFaultCount)


def sandbox_pid(like: str, most_s: float = 120) -> int | None:
    """The sandbox foobar2000 whose path holds `like` (ignoring case) and a folder named fb2k-helper
    or fb2k-probe - never another player - waited for up to `most_s` (the last one listed)."""
    began = time.monotonic()
    while time.monotonic() - began < most_s:
        found = None
        for record in winreads.processes():
            if record.image.lower() != "foobar2000.exe":
                continue
            path = winreads.image_path(record.pid).lower()
            if "fb2k-helper" not in path and "fb2k-probe" not in path:
                continue
            if like.lower() in path:
                found = record.pid
        if found is not None:
            return found
        time.sleep(0.2)
    return None


def run(
    like: str = "fb2k-helper",
    delay: int = 14,
    seconds: int = 16,
    top: int = 25,
    symbols: str = "",
    every: int = 0,
) -> str:
    """faults.ps1: the sandbox found, `delay` seconds waited, then watched (see watch)."""
    pid = sandbox_pid(like)
    if pid is None:
        return "no sandbox foobar2000 seen"
    time.sleep(delay)
    return watch(pid, seconds=seconds, top=top, symbols=symbols, every=every)


def watch(pid: int, *, seconds: int, top: int, symbols: str = "", every: int = 0) -> str:
    """The working-set watch on `pid` for `seconds`, and its report. symbols: dbghelp's search path
    ("": Microsoft's server through a store in %LOCALAPPDATA%\\foc-symbols, as faults.ps1's)."""
    if not symbols:
        local = Path(os.environ.get("LOCALAPPDATA", ".")) / "foc-symbols"
        symbols = f"srv*{local}*https://msdl.microsoft.com/download/symbols"
    process = kernel32.OpenProcess(0x400 | 0x200 | 0x10, False, pid)  # query, set, read memory
    if not process:
        return f"cannot open {pid}"
    try:
        watched = Watch(process)
        watched.modules = winreads.module_spans(process, 4096)
        watched.find_heaps()
        if not kernel32.K32InitializeProcessForWsWatch(process):
            return f"watch refused: {ctypes.get_last_error()}"
        faults: list[Fault] = []
        capacity = 1 << 20
        buffer = ctypes.create_string_buffer(capacity)
        lost = 0
        before = page_faults(process)
        began = time.perf_counter()
        while time.perf_counter() - began < seconds:
            size = wt.DWORD(capacity)
            if kernel32.K32GetWsChangesEx(process, buffer, ctypes.byref(size)):
                offset = 0
                while True:
                    pc, va, tid = ENTRY.unpack_from(buffer, offset)
                    if pc == 0:
                        lost += va
                        break
                    at = time.perf_counter() - began
                    watched.thread(tid)
                    faults.append(Fault(pc=pc, va=va, tid=tid, at=at, memory=watched.memory(va)))
                    offset += ENTRY.size
            else:
                error = ctypes.get_last_error()
                if error == ERROR_INSUFFICIENT_BUFFER:
                    capacity = max(capacity * 2, size.value)
                    buffer = ctypes.create_string_buffer(capacity)
                    continue
                if error != ERROR_NO_MORE_ITEMS:
                    return f"GetWsChangesEx failed: {error}"
            time.sleep(0.005)
        elapsed = time.perf_counter() - began
        own = (page_faults(process) - before) & 0xFFFFFFFF
        watched.modules = winreads.module_spans(process, 4096)
        # Names for the code that faulted.
        options = (
            symbols_.SYMOPT_UNDNAME
            | symbols_.SYMOPT_DEFERRED_LOADS
            | symbols_.SYMOPT_LOAD_LINES
            | symbols_.SYMOPT_FAIL_CRITICAL_ERRORS
        )
        with symbols_.Symbols(
            symbols_.dbghelp(DEBUGGERS), process, options=options, path=symbols
        ) as names:
            for module in watched.modules:
                names.load(
                    image=module.path, module=module.name, base=module.base, size=module.size
                )
            code: dict[int, str] = {}

            def named(pc: int) -> str:
                known = code.get(pc)
                if known is not None:
                    return known
                text = watched.where(pc)
                if pc < KERNEL:
                    found = names.name(pc, winreads.module_at(watched.modules, pc), 1024)
                    if found is not None:
                        text = f"{text.split('+')[0]}!{found.name}"
                code[pc] = text
                return text

            return report(
                faults=faults,
                names={tid: seen.name for tid, seen in watched.threads.items()},
                code=named,
                elapsed=elapsed,
                own=own,
                lost=lost,
                top=top,
                every=every,
            )
    finally:
        kernel32.CloseHandle(process)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--like", default="fb2k-helper")
    parser.add_argument("--delay", type=int, default=14)
    parser.add_argument("--seconds", type=int, default=16)
    parser.add_argument("--top", type=int, default=25)
    parser.add_argument("--symbols", default="")
    parser.add_argument("--every", type=int, default=0)
    parser.add_argument("--out")
    arguments = parser.parse_args()
    text = run(
        arguments.like,
        arguments.delay,
        arguments.seconds,
        arguments.top,
        arguments.symbols,
        arguments.every,
    )
    if arguments.out:
        Path(arguments.out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)


if __name__ == "__main__":
    main()
