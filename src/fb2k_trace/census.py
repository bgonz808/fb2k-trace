"""What a running foobar2000 is doing, thread by thread - read-only, no administrator, no trace.

    uv run fb2k-census --pid N [--seconds 10] [--handles] [--json out.json]

For each thread, over the window: its name (SetThreadDescription; else the module its code
started in), context switches a second, CPU cycles a second (QueryThreadCycleTime: work done,
whatever the clock speed) and CPU time. Threads are grouped by name with the numbers summed,
the component under scrutiny's (--ours: its threads' name prefix; none: nothing set
apart) apart from everything else. With --handles, the
process's handles counted by type at the start and the end (a growing type is a leak to find).

Reads only: NtQuerySystemInformation (the system's process and handle lists), and each thread
opened for limited query. Nothing is written to the process, nothing is shown on the screen.
"""

import argparse
import ctypes
import ctypes.wintypes as wt
import json
import time
from collections import defaultdict
from dataclasses import dataclass

# A module's range: (base, end, name).
ModuleRange = tuple[int, int, str]

ntdll = ctypes.WinDLL("ntdll")
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)

SystemProcessInformation = 5
SystemExtendedHandleInformation = 64
ObjectTypesInformation = 3
STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
THREAD_QUERY_LIMITED_INFORMATION = 0x0800
THREAD_QUERY_INFORMATION = 0x0040
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
ThreadQuerySetWin32StartAddress = 9


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [("Length", wt.USHORT), ("MaximumLength", wt.USHORT), ("Buffer", ctypes.c_void_p)]


class SYSTEM_THREAD_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("KernelTime", ctypes.c_int64),
        ("UserTime", ctypes.c_int64),
        ("CreateTime", ctypes.c_int64),
        ("WaitTime", wt.ULONG),
        ("StartAddress", ctypes.c_void_p),
        ("UniqueProcess", ctypes.c_void_p),
        ("UniqueThread", ctypes.c_void_p),
        ("Priority", ctypes.c_long),
        ("BasePriority", ctypes.c_long),
        ("ContextSwitches", wt.ULONG),
        ("ThreadState", wt.ULONG),
        ("WaitReason", wt.ULONG),
    ]


class SYSTEM_PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("NextEntryOffset", wt.ULONG),
        ("NumberOfThreads", wt.ULONG),
        ("WorkingSetPrivateSize", ctypes.c_int64),
        ("HardFaultCount", wt.ULONG),
        ("NumberOfThreadsHighWatermark", wt.ULONG),
        ("CycleTime", ctypes.c_uint64),
        ("CreateTime", ctypes.c_int64),
        ("UserTime", ctypes.c_int64),
        ("KernelTime", ctypes.c_int64),
        ("ImageName", UNICODE_STRING),
        ("BasePriority", ctypes.c_long),
        ("UniqueProcessId", ctypes.c_void_p),
        ("InheritedFromUniqueProcessId", ctypes.c_void_p),
        ("HandleCount", wt.ULONG),
        ("SessionId", wt.ULONG),
        ("UniqueProcessKey", ctypes.c_void_p),
        ("PeakVirtualSize", ctypes.c_size_t),
        ("VirtualSize", ctypes.c_size_t),
        ("PageFaultCount", wt.ULONG),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivatePageCount", ctypes.c_size_t),
        ("ReadOperationCount", ctypes.c_int64),
        ("WriteOperationCount", ctypes.c_int64),
        ("OtherOperationCount", ctypes.c_int64),
        ("ReadTransferCount", ctypes.c_int64),
        ("WriteTransferCount", ctypes.c_int64),
        ("OtherTransferCount", ctypes.c_int64),
    ]


class HANDLE_ENTRY(ctypes.Structure):
    _fields_ = [
        ("Object", ctypes.c_void_p),
        ("UniqueProcessId", ctypes.c_size_t),
        ("HandleValue", ctypes.c_size_t),
        ("GrantedAccess", wt.ULONG),
        ("CreatorBackTraceIndex", wt.USHORT),
        ("ObjectTypeIndex", wt.USHORT),
        ("HandleAttributes", wt.ULONG),
        ("Reserved", wt.ULONG),
    ]


def query(info_class: int, size: int = 1 << 20) -> ctypes.Array[ctypes.c_char]:
    while True:
        buffer = ctypes.create_string_buffer(size)
        needed = wt.ULONG(0)
        status = (
            ntdll.NtQuerySystemInformation(info_class, buffer, size, ctypes.byref(needed))
            & 0xFFFFFFFF
        )
        if status == STATUS_INFO_LENGTH_MISMATCH:
            size = max(size * 2, needed.value + (1 << 16))
            continue
        if status != 0:
            raise OSError(f"NtQuerySystemInformation({info_class}) failed: 0x{status:08X}")
        return buffer


@dataclass(frozen=True, kw_only=True, slots=True)
class ThreadFigures:
    """A thread's totals since it started, from the system's process list."""

    switches: int  # context switches into it
    cpu_100ns: int  # kernel + user time, in 100 ns units


def process_snapshot(pid: int) -> tuple[dict[str, int], dict[int, ThreadFigures]]:
    """The process's figures and each thread's (by its id)."""
    buffer = query(SystemProcessInformation)
    base = ctypes.addressof(buffer)
    offset = 0
    while True:
        info = SYSTEM_PROCESS_INFORMATION.from_address(base + offset)
        if (info.UniqueProcessId or 0) == pid:
            threads: dict[int, ThreadFigures] = {}
            first = base + offset + ctypes.sizeof(SYSTEM_PROCESS_INFORMATION)
            for index in range(info.NumberOfThreads):
                thread = SYSTEM_THREAD_INFORMATION.from_address(
                    first + index * ctypes.sizeof(SYSTEM_THREAD_INFORMATION)
                )
                threads[thread.UniqueThread or 0] = ThreadFigures(
                    switches=int(thread.ContextSwitches),
                    cpu_100ns=int(thread.KernelTime + thread.UserTime),
                )
            figures = {
                "handles": info.HandleCount,
                "threads": info.NumberOfThreads,
                "page_faults": info.PageFaultCount,
                "cycles": info.CycleTime,
                "private_bytes": info.PrivatePageCount,
                "working_set": info.WorkingSetSize,
            }
            return figures, threads
        if info.NextEntryOffset == 0:
            raise SystemExit(f"no process {pid}")
        offset += info.NextEntryOffset


def module_ranges(pid: int) -> list[ModuleRange]:
    """[(base, end, name)] of the process's modules (for naming a thread by where it started)."""
    process = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not process:
        return []
    try:
        modules = (ctypes.c_void_p * 4096)()
        needed = wt.DWORD(0)
        if not psapi.EnumProcessModulesEx(
            process, modules, ctypes.sizeof(modules), ctypes.byref(needed), 3
        ):
            return []

        class MODULEINFO(ctypes.Structure):
            _fields_ = [
                ("lpBaseOfDll", ctypes.c_void_p),
                ("SizeOfImage", wt.DWORD),
                ("EntryPoint", ctypes.c_void_p),
            ]

        ranges: list[ModuleRange] = []
        name = ctypes.create_unicode_buffer(260)
        for handle in modules[: needed.value // ctypes.sizeof(ctypes.c_void_p)]:
            if not handle:
                continue
            info = MODULEINFO()
            if psapi.GetModuleInformation(
                process, ctypes.c_void_p(handle), ctypes.byref(info), ctypes.sizeof(info)
            ):
                psapi.GetModuleBaseNameW(process, ctypes.c_void_p(handle), name, 260)
                ranges.append((info.lpBaseOfDll, info.lpBaseOfDll + info.SizeOfImage, name.value))
        return ranges
    finally:
        kernel32.CloseHandle(process)


def thread_facts(tid: int, modules: list[ModuleRange]) -> tuple[str | None, int | None]:
    """(name, cycles) of a thread: its description, else 'module' where its code started."""
    kernel32.OpenThread.restype = wt.HANDLE
    handle = kernel32.OpenThread(
        THREAD_QUERY_LIMITED_INFORMATION | THREAD_QUERY_INFORMATION, False, tid
    ) or kernel32.OpenThread(THREAD_QUERY_LIMITED_INFORMATION, False, tid)
    if not handle:
        return None, None
    try:
        cycles = ctypes.c_uint64(0)
        got_cycles = kernel32.QueryThreadCycleTime(handle, ctypes.byref(cycles))
        text = ctypes.c_wchar_p()
        name = ""
        if kernel32.GetThreadDescription(handle, ctypes.byref(text)) >= 0 and text.value:
            name = text.value
            kernel32.LocalFree(text)
        if not name:
            start = ctypes.c_void_p(0)
            if (
                ntdll.NtQueryInformationThread(
                    handle,
                    ThreadQuerySetWin32StartAddress,
                    ctypes.byref(start),
                    ctypes.sizeof(start),
                    None,
                )
                == 0
                and start.value
            ):
                for base, end, module in modules:
                    if base <= start.value < end:
                        name = f"[{module}+0x{start.value - base:x}]"
                        break
                else:
                    name = f"[0x{start.value:x}]"
        return name or "[?]", cycles.value if got_cycles else None
    finally:
        kernel32.CloseHandle(handle)


def handle_types(pid: int) -> dict[str, int]:
    """{type name: count} of the process's handles."""
    names: dict[int, str] = {}
    buffer = ctypes.create_string_buffer(1 << 16)
    needed = wt.ULONG(0)
    while (
        ntdll.NtQueryObject(None, ObjectTypesInformation, buffer, len(buffer), ctypes.byref(needed))
        & 0xFFFFFFFF
    ) == STATUS_INFO_LENGTH_MISMATCH:
        buffer = ctypes.create_string_buffer(max(len(buffer) * 2, needed.value))
    count = ctypes.c_ulong.from_buffer(buffer).value
    pointer = ctypes.addressof(buffer) + ctypes.sizeof(ctypes.c_void_p)  # (aligned past the count)
    for _ in range(count):
        name = UNICODE_STRING.from_address(pointer)
        type_index = ctypes.c_ubyte.from_address(
            pointer + 0x58 + 2
        ).value  # OBJECT_TYPE_INFORMATION.TypeIndex
        names[type_index] = ctypes.wstring_at(name.Buffer, name.Length // 2) if name.Buffer else "?"
        size = 0x68 + (
            (name.MaximumLength + ctypes.sizeof(ctypes.c_void_p) - 1)
            & ~(ctypes.sizeof(ctypes.c_void_p) - 1)
        )
        pointer += size
    data = query(SystemExtendedHandleInformation, 1 << 22)
    total = ctypes.c_size_t.from_buffer(data).value
    first = ctypes.addressof(data) + 2 * ctypes.sizeof(ctypes.c_size_t)
    counts: defaultdict[str, int] = defaultdict(int)
    for index in range(total):
        entry = HANDLE_ENTRY.from_address(first + index * ctypes.sizeof(HANDLE_ENTRY))
        if entry.UniqueProcessId == pid:
            counts[names.get(entry.ObjectTypeIndex, f"type {entry.ObjectTypeIndex}")] += 1
    return dict(counts)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--seconds", type=float, default=10.0)
    parser.add_argument(
        "--ours", default="", help="name prefix of the threads of the component under scrutiny"
    )
    parser.add_argument("--handles", action="store_true")
    parser.add_argument("--json", help="also write the figures here")
    args = parser.parse_args()

    kernel32.QueryThreadCycleTime.argtypes = [wt.HANDLE, ctypes.POINTER(ctypes.c_uint64)]
    kernel32.GetThreadDescription.argtypes = [wt.HANDLE, ctypes.POINTER(ctypes.c_wchar_p)]
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.argtypes = [wt.HANDLE]
    ntdll.NtQueryInformationThread.argtypes = [
        wt.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wt.ULONG,
        ctypes.c_void_p,
    ]
    ntdll.NtQuerySystemInformation.argtypes = [
        ctypes.c_int,
        ctypes.c_void_p,
        wt.ULONG,
        ctypes.POINTER(wt.ULONG),
    ]
    ntdll.NtQueryObject.argtypes = [
        wt.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wt.ULONG,
        ctypes.POINTER(wt.ULONG),
    ]
    psapi.EnumProcessModulesEx.argtypes = [
        wt.HANDLE,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.POINTER(wt.DWORD),
        wt.DWORD,
    ]
    psapi.GetModuleInformation.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, wt.DWORD]
    psapi.GetModuleBaseNameW.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_wchar_p, wt.DWORD]
    kernel32.OpenProcess.restype = wt.HANDLE

    modules = module_ranges(args.pid)
    handles_before = handle_types(args.pid) if args.handles else None
    figures_before, before = process_snapshot(args.pid)
    cycles_before = {tid: thread_facts(tid, modules) for tid in before}
    started = time.perf_counter()
    time.sleep(args.seconds)
    figures_after, after = process_snapshot(args.pid)
    cycles_after = {tid: thread_facts(tid, modules) for tid in after}
    seconds = time.perf_counter() - started
    handles_after = handle_types(args.pid) if args.handles else None

    groups: defaultdict[str, dict[str, float]] = defaultdict(
        lambda: {"threads": 0, "cswitch": 0.0, "mcycles": 0.0, "cpu_ms": 0.0}
    )
    for tid, now in after.items():
        name, cycles = cycles_after.get(tid, (None, None))
        name = name or "[gone]"
        old = before.get(tid)
        old_cycles = (cycles_before.get(tid) or (None, None))[1]
        group = groups[name]
        group["threads"] += 1
        group["cswitch"] += (now.switches - (old.switches if old else 0)) / seconds
        group["cpu_ms"] += (now.cpu_100ns - (old.cpu_100ns if old else 0)) / 10000.0 / seconds
        if cycles is not None:
            group["mcycles"] += (cycles - (old_cycles or 0)) / 1e6 / seconds
    ours = {name: g for name, g in groups.items() if args.ours and name.startswith(args.ours)}
    rest = {name: g for name, g in groups.items() if name not in ours}

    def total(part: dict[str, dict[str, float]]) -> dict[str, float]:
        return {
            key: sum(g[key] for g in part.values())
            for key in ("threads", "cswitch", "mcycles", "cpu_ms")
        }

    handles = figures_after["handles"]
    handles_more = handles - figures_before["handles"]
    faults = (figures_after["page_faults"] - figures_before["page_faults"]) / seconds
    mcycles = (figures_after["cycles"] - figures_before["cycles"]) / 1e6 / seconds
    private_mb = figures_after["private_bytes"] / 1048576
    print(
        f"== pid {args.pid}, {seconds:.1f} s: {figures_after['threads']} threads, "
        f"{handles} handles ({handles_more:+d}), page faults {faults:.0f}/s, "
        f"process {mcycles:.0f} M cycles/s, private {private_mb:.0f} MB"
    )
    for title, part in (("ours", ours), ("everything else", rest)):
        sums = total(part)
        print(
            f"-- {title}: {sums['threads']} threads, {sums['cswitch']:.0f} context switches/s, "
            f"{sums['mcycles']:.0f} M cycles/s, {sums['cpu_ms']:.0f} ms CPU/s"
        )
        for name, group in sorted(part.items(), key=lambda item: -item[1]["mcycles"])[:16]:
            if group["cswitch"] < 0.5 and group["mcycles"] < 0.5:
                continue
            print(
                f"   {group['mcycles']:8.1f} Mc/s {group['cswitch']:7.0f} cs/s "
                f"{group['cpu_ms']:6.1f} ms/s x{group['threads']:<3} {name}"
            )
    if handles_after is not None and handles_before is not None:
        changed = {
            kind: handles_after.get(kind, 0) - handles_before.get(kind, 0)
            for kind in set(handles_after) | set(handles_before)
        }
        print(
            "-- handles by type (now, change): "
            + ", ".join(
                f"{kind} {handles_after.get(kind, 0)} ({changed[kind]:+d})"
                for kind in sorted(handles_after, key=lambda kind: -handles_after[kind])
            )
        )
    if args.json:
        with open(args.json, "w", encoding="utf-8") as out:
            json.dump(
                {
                    "pid": args.pid,
                    "seconds": seconds,
                    "figures": figures_after,
                    "groups": groups,
                    "handles": handles_after,
                },
                out,
                indent=1,
            )


if __name__ == "__main__":
    main()
