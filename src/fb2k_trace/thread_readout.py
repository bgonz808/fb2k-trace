"""threads.ps1 in Python (ctypes): a read-only readout of one process's threads - per thread,
context switches and cycles a second over a sampling window, user and kernel time, base priority,
start address, thread description, and where it waits now (the top frames of its stack, as
module+offset) and its root: the frame nearest its start that is a component's, not the system's
(whose thread it is). Does not suspend, signal or message anything. The figures are of a window in
which the process is not touched; the looks that place pool threads (each makes the thread looked
at run once) come after it, for `place_seconds`.

    readout(pid, seconds=10, top=25, detail=0, symbols="", place_seconds=2) -> str

detail: also ten looks at one thread's stack, its frames named (1: the busiest thread; 2: the
busiest visualizer's copy; else a thread id). symbols: dbghelp's search path ("": its default).

The text is threads.ps1's as foc_perf read it (by_component.py parses it): its numbers as .NET
Framework printed them (winreads.fixed) and its rows in the order .NET Framework's List.Sort left
them - an unstable quicksort, so threads with the same figures (idle ones) are in its order.

    fb2k-threads <pid> [--seconds 10] [--top 25] [--detail 0] [--symbols PATH]
           [--place-seconds 2]
"""

import argparse
import ctypes
import ctypes.wintypes as wt
import math
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from fb2k_trace import symbols as symbols_
from fb2k_trace import winreads
from fb2k_trace.winreads import fixed

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.OpenThread.restype = wt.HANDLE
kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.OpenProcess.restype = wt.HANDLE
kernel32.CloseHandle.argtypes = [wt.HANDLE]
kernel32.QueryThreadCycleTime.argtypes = [wt.HANDLE, ctypes.POINTER(ctypes.c_uint64)]
kernel32.GetThreadTimes.argtypes = [
    wt.HANDLE,
    ctypes.POINTER(ctypes.c_int64),
    ctypes.POINTER(ctypes.c_int64),
    ctypes.POINTER(ctypes.c_int64),
    ctypes.POINTER(ctypes.c_int64),
]

THREAD_QUERY_INFORMATION = 0x40
THREAD_QUERY_LIMITED = 0x800
THREAD_GET_CONTEXT = 0x8
PROCESS_QUERY_INFORMATION = 0x400
PROCESS_VM_READ = 0x10
LOOKS = 150  # how often, after the window, each thread not yet placed is looked at
QUICKSORT_DEPTH = 32  # .NET Framework's IntrospectiveSortUtilities.QuickSortDepthThreshold
# Where a thread only waits, and the modules a thread passes through on its way to someone's code:
# never its owner (threads.ps1's lists).
SYSTEM = {"ntdll.dll", "kernelbase.dll", "kernel32.dll", "win32u.dll", "user32.dll"}
RUNTIMES = {
    "ucrtbase.dll",
    "msvcrt.dll",
    "msvcp140.dll",
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "combase.dll",
    "rpcrt4.dll",
    "ole32.dll",
    "mswsock.dll",
    "ws2_32.dll",
    "sechost.dll",
    "gdi32.dll",
    "gdi32full.dll",
    "shcore.dll",
    "rtworkq.dll",
}


@dataclass(frozen=True, kw_only=True, slots=True)
class Switched:
    """A thread in the system's process list: its context switches so far, its base priority."""

    switches: int
    priority: int


@dataclass(frozen=True, kw_only=True, slots=True)
class Counted:
    """A thread's counters at one end of the window: 0 where unreadable (threads.ps1's defaults).
    Cycles as QueryThreadCycleTime has them; times in FILETIME ticks (100 ns)."""

    switches: int
    cycles: int
    kernel: int
    user: int


@dataclass(frozen=True, kw_only=True, slots=True)
class Row:
    """A thread's line, and where it sorts: switches a second + M cycles a second / 1000."""

    key: float
    text: str
    tid: int


def switches(pid: int) -> dict[int, Switched]:
    """Every thread of `pid` in the system's list, in its order (empty if it cannot be read)."""
    try:
        buffer = winreads.query_system(winreads.SYSTEM_PROCESS_INFORMATION_CLASS, 4 << 20)
    except OSError:
        return {}
    base = ctypes.addressof(buffer)
    found: dict[int, Switched] = {}
    offset = 0
    while True:
        info = winreads.SYSTEM_PROCESS_INFORMATION.from_address(base + offset)
        if int(info.UniqueProcessId or 0) == pid:
            first = base + offset + ctypes.sizeof(winreads.SYSTEM_PROCESS_INFORMATION)
            for index in range(info.NumberOfThreads):
                thread = winreads.SYSTEM_THREAD_INFORMATION.from_address(
                    first + index * ctypes.sizeof(winreads.SYSTEM_THREAD_INFORMATION)
                )
                found[int(thread.UniqueThread or 0)] = Switched(
                    switches=int(thread.ContextSwitches), priority=int(thread.BasePriority)
                )
        if info.NextEntryOffset == 0:
            return found
        offset += info.NextEntryOffset


def counted(tid: int, switches_so_far: int) -> Counted:
    """A thread's cycles and times now (opened for limited queries only)."""
    cycles = ctypes.c_uint64(0)
    kernel = user = 0
    thread = kernel32.OpenThread(THREAD_QUERY_LIMITED, False, tid)
    if thread:
        try:
            kernel32.QueryThreadCycleTime(thread, ctypes.byref(cycles))
            created, exited, in_kernel, in_user = (ctypes.c_int64() for _ in range(4))
            if kernel32.GetThreadTimes(
                thread,
                ctypes.byref(created),
                ctypes.byref(exited),
                ctypes.byref(in_kernel),
                ctypes.byref(in_user),
            ):
                kernel, user = in_kernel.value, in_user.value
        finally:
            kernel32.CloseHandle(thread)
    return Counted(switches=switches_so_far, cycles=cycles.value, kernel=kernel, user=user)


def row(
    *,
    tid: int,
    before: Counted,
    after: Counted,
    priority: int,
    elapsed: float,
    description: str,
    start: str,
    stack: str,
    root: str,
) -> Row:
    """A thread's line, reckoned as threads.ps1 reckoned it: switches as a 32-bit difference and
    cycles as a 64-bit one (a thread id reused in the window wraps around, as it did there)."""
    wakes = ((after.switches - before.switches) & 0xFFFFFFFF) / elapsed
    mcycles = ((after.cycles - before.cycles) & 0xFFFFFFFFFFFFFFFF) / elapsed / 1e6
    kernel_ms = (after.kernel - before.kernel) / 10000.0 / elapsed
    user_ms = (after.user - before.user) / 10000.0 / elapsed
    return Row(
        key=wakes + mcycles / 1000.0,
        text=(
            f"{tid:>6} {fixed(wakes, 1):>7}/s {fixed(mcycles, 2):>7} Mcyc/s"
            f" user {fixed(user_ms, 0):>5} kernel {fixed(kernel_ms, 0):>5} ms/s"
            f" pri {priority:>2} [{description}] start {start} | waits in {stack} | root {root}"
        ),
        tid=tid,
    )


def compare_doubles(first: float, second: float) -> int:
    """.NET's Double.CompareTo: NaN below every number and equal to itself."""
    if first < second:
        return -1
    if first > second:
        return 1
    if first == second:
        return 0
    if math.isnan(first):
        return 0 if math.isnan(second) else -1
    return 1


def order(rows: list[Row]) -> None:
    """rows.Sort((a, b) => b.Item1.CompareTo(a.Item1)), most first, as Windows PowerShell's .NET
    Framework 4.8 does it: its quicksort from before 4.5 (the host names no framework version, so
    Array.Sort keeps the old behavior), unstable - rows with the same key end in its order.
    Checked against powershell.exe on 400 lists full of ties, sorted up to three times: no
    difference (2026-12-07)."""
    if len(rows) > 1:
        quicksort(
            rows, lambda a, b: compare_doubles(b.key, a.key), 0, len(rows) - 1, QUICKSORT_DEPTH
        )


def quicksort(
    keys: list[Row], compare: Callable[[Row, Row], int], left: int, right: int, depth: int
) -> None:
    """.NET Framework's ArraySortHelper<T>.DepthLimitedQuickSort, step for step."""

    def swap_if_greater(a: int, b: int) -> None:
        if a != b and compare(keys[a], keys[b]) > 0:
            keys[a], keys[b] = keys[b], keys[a]

    while True:
        if depth == 0:
            heapsort(keys, compare, left, right)
            return
        i, j = left, right
        middle = i + ((j - i) >> 1)
        swap_if_greater(i, middle)
        swap_if_greater(i, j)
        swap_if_greater(middle, j)
        pivot = keys[middle]
        while True:
            while compare(keys[i], pivot) < 0:
                i += 1
            while compare(pivot, keys[j]) < 0:
                j -= 1
            if i > j:
                break
            if i < j:
                keys[i], keys[j] = keys[j], keys[i]
            i += 1
            j -= 1
            if i > j:
                break
        depth -= 1
        if j - left <= right - i:
            if left < j:
                quicksort(keys, compare, left, j, depth)
            left = i
        else:
            if i < right:
                quicksort(keys, compare, i, right, depth)
            right = j
        if left >= right:
            return


def heapsort(keys: list[Row], compare: Callable[[Row, Row], int], low: int, high: int) -> None:
    """.NET Framework's ArraySortHelper<T>.Heapsort (the quicksort's way out when too deep)."""
    count = high - low + 1

    def down_heap(i: int, n: int) -> None:
        moved = keys[low + i - 1]
        while i <= n // 2:
            child = 2 * i
            if child < n and compare(keys[low + child - 1], keys[low + child]) < 0:
                child += 1
            if not compare(moved, keys[low + child - 1]) < 0:
                break
            keys[low + i - 1] = keys[low + child - 1]
            i = child
        keys[low + i - 1] = moved

    for i in range(count // 2, 0, -1):
        down_heap(i, count)
    for i in range(count, 1, -1):
        keys[low], keys[low + i - 1] = keys[low + i - 1], keys[low]
        down_heap(1, i - 1)


def placed(frames: Sequence[str]) -> tuple[str, str]:
    """(where it waits, its root) of a stack's frames (module+offset, the top first): the first four
    frames that are not the system's - led by the system's top frame if it waits in the system -
    and the frame nearest its start that is neither the system's nor a runtime's."""
    seen: list[str] = []
    root = ""
    for frame in frames:
        module = frame.split("+")[0].lower()
        system = module in SYSTEM
        if not system and not module.startswith("0x") and module not in RUNTIMES:
            root = frame
        if len(seen) >= 4:
            continue
        if system:
            if not seen:
                seen.append(frame)
            continue
        seen.append(frame)
    return " < ".join(seen), root


class Readout:
    """One readout's process, its modules and its symbol handler."""

    def __init__(self, process: int, modules: list[winreads.ModuleSpan], names: symbols_.Symbols):
        self.process = process
        self.modules = modules
        self.names = names

    def walk(self, thread: int) -> tuple[str, str]:
        """(where it waits, its root) of an open thread; ("", "") if its context cannot be read."""
        frames = self.names.stack(thread, 96)
        if frames is None:
            return "", ""
        return placed([winreads.where(self.modules, pc) for pc in frames])

    def named(self, address: int) -> str:
        """module!function+0xdisplacement, or module+0xoffset where no name is known."""
        where = winreads.where(self.modules, address)
        found = self.names.name(address, winreads.module_at(self.modules, address), 512)
        if found is None:
            return where
        return f"{where.split('+')[0]}!{found.name}+0x{found.displacement:x}"

    def samples(self, tid: int) -> list[str]:
        """Ten looks at a thread's stack, 37 ms apart, every frame named."""
        lines: list[str] = []
        thread = kernel32.OpenThread(THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT, False, tid)
        if not thread:
            return lines
        try:
            for sample in range(10):
                frames = self.names.stack(thread, 16)
                if frames is not None:
                    lines.append(
                        f"  sample {sample}: " + " < ".join(self.named(pc) for pc in frames)
                    )
                time.sleep(0.037)
        finally:
            kernel32.CloseHandle(thread)
        return lines


def readout(
    pid: int,
    seconds: int = 10,
    top: int = 25,
    detail: int = 0,
    symbols: str = "",
    place_seconds: int = 2,
) -> str:
    """threads.ps1's text, as foc_perf read it (its lines, the ends stripped)."""
    process = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not process:
        return f"cannot open process {pid}"
    try:
        modules = winreads.module_spans(process, 2048)
        first = switches(pid)
        before = {tid: counted(tid, seen.switches) for tid, seen in first.items()}
        options = (
            symbols_.SYMOPT_UNDNAME | symbols_.SYMOPT_DEFERRED_LOADS | symbols_.SYMOPT_LOAD_LINES
        )
        with symbols_.Symbols(
            symbols_.dbghelp(None), process, options=options, path=symbols or None
        ) as names:
            for module in modules:
                names.load(image=module.name, module=None, base=module.base, size=module.size)
            reading = Readout(process, modules, names)
            # The window: nothing of the process is touched while it is counted. (Reading a
            # thread's context makes that thread run - the kernel has it hand over its own - so a
            # look would be counted as one of its switches.)
            began = time.perf_counter()
            time.sleep(seconds)
            second = switches(pid)
            elapsed = time.perf_counter() - began
            after = {tid: counted(tid, seen.switches) for tid, seen in second.items()}
            # After it, for place_seconds: every thread not yet placed is looked at again and
            # again - a pool thread is whose work it is seen doing (between two pieces of work its
            # stack says nothing).
            roots: dict[int, str] = {}
            look = 0
            while look < LOOKS and place_seconds > 0:
                for tid in second:
                    if tid in roots:
                        continue
                    thread = kernel32.OpenThread(
                        THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT, False, tid
                    )
                    if not thread:
                        continue
                    _, root = reading.walk(thread)
                    if root:
                        roots[tid] = root
                    kernel32.CloseHandle(thread)
                time.sleep((place_seconds * 1000 // LOOKS) / 1000)
                look += 1
            rows: list[Row] = []
            for tid, seen in second.items():
                if tid not in first:
                    continue
                description, start, stack, root = "", "?", "", ""
                thread = kernel32.OpenThread(
                    THREAD_QUERY_INFORMATION | THREAD_QUERY_LIMITED | THREAD_GET_CONTEXT, False, tid
                )
                if thread:
                    description = winreads.description_of(thread)
                    address = winreads.start_of(thread)
                    if address is not None:
                        start = winreads.where(modules, address)
                    # Where it waits now; and whose it is - as seen now, else as seen after the
                    # window.
                    stack, root = reading.walk(thread)
                    root = root or roots.get(tid, "")
                    kernel32.CloseHandle(thread)
                rows.append(
                    row(
                        tid=tid,
                        before=before[tid],
                        after=after[tid],
                        priority=seen.priority,
                        elapsed=elapsed,
                        description=description,
                        start=start,
                        stack=stack,
                        root=root,
                    )
                )
            if detail == 1 and rows:
                order(rows)
                detail = rows[0].tid
            if detail == 2 and rows:
                order(rows)
                detail = next((r.tid for r in rows if "start foc-vis-copy" in r.text), detail)
            details = (
                [f"stacks of thread {detail}:", *reading.samples(detail)] if detail != 0 else []
            )
    finally:
        kernel32.CloseHandle(process)
    order(rows)
    return text(rows, elapsed, top, details)


def text(rows: Sequence[Row], elapsed: float, top: int, details: Sequence[str]) -> str:
    """The readout's lines (rows in the order given), as foc_perf read them: ends stripped."""
    lines = [
        f"{len(rows)} threads, sampled {fixed(elapsed, 1)} s",
        *(r.text for r in rows[: max(top, 0)]),
        *details,
    ]
    return "\n".join(lines).strip()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("pid", type=int)
    parser.add_argument("--seconds", type=int, default=10)
    parser.add_argument("--top", type=int, default=25)
    parser.add_argument("--detail", type=int, default=0)
    parser.add_argument("--symbols", default="")
    parser.add_argument("--place-seconds", type=int, default=2)
    arguments = parser.parse_args()
    print(
        readout(
            arguments.pid,
            arguments.seconds,
            arguments.top,
            arguments.detail,
            arguments.symbols,
            arguments.place_seconds,
        )
    )


if __name__ == "__main__":
    main()
