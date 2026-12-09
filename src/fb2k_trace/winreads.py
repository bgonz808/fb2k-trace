"""Windows read directly (ctypes) for the soak tools, in place of the PowerShell readers: no process
started and nothing compiled per read. Each function returns the text its .ps1 printed, so a caller
swaps `ps("procstat.ps1", "-Like", like)` for `procstat(like)`:

    procstat(like)          one line: private MB, working set MB, handles, threads, GDI, USER,
                            the card's dedicated MB, shared MB - or "gone"
    procfacts(like)         "module <name>" and "thread <description>" lines, sorted - or "gone"
    procfacts_counters(like) one line: pid, page faults, CPU seconds - or "gone"
    handles(like)           "<Kind> <count>" lines (every kind named) - or "gone"
    startup(like)           one line: seconds to settle after the launch, CPU seconds, page faults,
                            modules - or "none" (startup.ps1)
    HiddenDesktop(name)     a desktop never shown; .start(exe, arguments) runs a program on it and
                            the desktop lives while the object is open (no holder process)
    terminate(like)         ends the matching foobar2000.exe (the last resort after /exit)

`like` is PowerShell's -like pattern on the full path of foobar2000.exe (case-insensitive).
Read-only, apart from HiddenDesktop (starts what it is asked to) and terminate - which refuses a
pattern that names no folder, so that it can never reach a player other than the sandbox. Also the
pieces thread_readout.py and fault_watch.py share: a process's modules with where each lies, a
thread's description and start, an address as module+offset, and numbers as .NET printed them.

    fb2k-winreads procstat|procfacts|counters|handles|startup [--like PATTERN]
"""

import argparse
import ctypes
import ctypes.wintypes as wt
import fnmatch
import time
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from decimal import ROUND_HALF_EVEN, ROUND_HALF_UP, Context, Decimal
from pathlib import Path
from types import TracebackType

ntdll = ctypes.WinDLL("ntdll")
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)
pdh = ctypes.WinDLL("pdh")

SYSTEM_PROCESS_INFORMATION_CLASS = 5
SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS = 64
OBJECT_TYPES_INFORMATION_CLASS = 3
STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010
PROCESS_TERMINATE = 0x0001
THREAD_QUERY_LIMITED_INFORMATION = 0x0800
LIST_MODULES_ALL = 3
GR_GDIOBJECTS, GR_USEROBJECTS = 0, 1
GENERIC_ALL = 0x10000000
SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX = 0x0001, 0x0002
PDH_FMT_DOUBLE = 0x00000200
PDH_MORE_DATA = 0x800007D2
SYNCHRONIZE = 0x00100000
WAIT_OBJECT_0 = 0
THREAD_QUERY_SET_WIN32_START_ADDRESS = 9
MB = 1 << 20
# .NET's numbers are printed with this much room: a double's whole integer part fits.
WIDE = Context(prec=400)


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


class HANDLE_ENTRY(ctypes.Structure):  # SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX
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


class PDH_FMT_VALUE(ctypes.Union):
    _fields_ = [
        ("longValue", ctypes.c_long),
        ("doubleValue", ctypes.c_double),
        ("largeValue", ctypes.c_int64),
        ("WideStringValue", ctypes.c_wchar_p),
    ]


class PDH_FMT_COUNTERVALUE(ctypes.Structure):
    _fields_ = [("CStatus", wt.DWORD), ("value", PDH_FMT_VALUE)]


class PDH_FMT_COUNTERVALUE_ITEM_W(ctypes.Structure):
    _fields_ = [("szName", ctypes.c_wchar_p), ("FmtValue", PDH_FMT_COUNTERVALUE)]


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wt.DWORD),
        ("lpReserved", wt.LPWSTR),
        ("lpDesktop", wt.LPWSTR),
        ("lpTitle", wt.LPWSTR),
        ("dwX", wt.DWORD),
        ("dwY", wt.DWORD),
        ("dwXSize", wt.DWORD),
        ("dwYSize", wt.DWORD),
        ("dwXCountChars", wt.DWORD),
        ("dwYCountChars", wt.DWORD),
        ("dwFillAttribute", wt.DWORD),
        ("dwFlags", wt.DWORD),
        ("wShowWindow", wt.WORD),
        ("cbReserved2", wt.WORD),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wt.HANDLE),
        ("hStdOutput", wt.HANDLE),
        ("hStdError", wt.HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wt.HANDLE),
        ("hThread", wt.HANDLE),
        ("dwProcessId", wt.DWORD),
        ("dwThreadId", wt.DWORD),
    ]


class MODULEINFO(ctypes.Structure):
    _fields_ = [
        ("lpBaseOfDll", ctypes.c_void_p),
        ("SizeOfImage", wt.DWORD),
        ("EntryPoint", ctypes.c_void_p),
    ]


ntdll.NtQuerySystemInformation.argtypes = [
    ctypes.c_int,
    ctypes.c_void_p,
    wt.ULONG,
    ctypes.POINTER(wt.ULONG),
]
ntdll.NtQuerySystemInformation.restype = ctypes.c_long
ntdll.NtQueryObject.argtypes = [
    wt.HANDLE,
    ctypes.c_int,
    ctypes.c_void_p,
    wt.ULONG,
    ctypes.POINTER(wt.ULONG),
]
ntdll.NtQueryObject.restype = ctypes.c_long
kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.OpenProcess.restype = wt.HANDLE
kernel32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.OpenThread.restype = wt.HANDLE
kernel32.CloseHandle.argtypes = [wt.HANDLE]
kernel32.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]
kernel32.QueryFullProcessImageNameW.argtypes = [
    wt.HANDLE,
    wt.DWORD,
    wt.LPWSTR,
    ctypes.POINTER(wt.DWORD),
]
kernel32.GetThreadDescription.argtypes = [wt.HANDLE, ctypes.POINTER(ctypes.c_void_p)]
kernel32.GetThreadDescription.restype = ctypes.c_long
kernel32.LocalFree.argtypes = [ctypes.c_void_p]
kernel32.SetErrorMode.argtypes = [wt.UINT]
kernel32.SetErrorMode.restype = wt.UINT
kernel32.CreateProcessW.argtypes = [
    wt.LPCWSTR,
    wt.LPWSTR,
    ctypes.c_void_p,
    ctypes.c_void_p,
    wt.BOOL,
    wt.DWORD,
    ctypes.c_void_p,
    wt.LPCWSTR,
    ctypes.POINTER(STARTUPINFOW),
    ctypes.POINTER(PROCESS_INFORMATION),
]
psapi.EnumProcessModulesEx.argtypes = [
    wt.HANDLE,
    ctypes.c_void_p,
    wt.DWORD,
    ctypes.POINTER(wt.DWORD),
    wt.DWORD,
]
psapi.GetModuleBaseNameW.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.LPWSTR, wt.DWORD]
psapi.GetModuleFileNameExW.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.LPWSTR, wt.DWORD]
psapi.GetModuleInformation.argtypes = [
    wt.HANDLE,
    ctypes.c_void_p,
    ctypes.POINTER(MODULEINFO),
    wt.DWORD,
]
kernel32.GetProcessTimes.argtypes = [
    wt.HANDLE,
    ctypes.POINTER(ctypes.c_int64),
    ctypes.POINTER(ctypes.c_int64),
    ctypes.POINTER(ctypes.c_int64),
    ctypes.POINTER(ctypes.c_int64),
]
kernel32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
kernel32.WaitForSingleObject.restype = wt.DWORD
ntdll.NtQueryInformationThread.argtypes = [
    wt.HANDLE,
    ctypes.c_int,
    ctypes.c_void_p,
    wt.ULONG,
    ctypes.POINTER(wt.ULONG),
]
ntdll.NtQueryInformationThread.restype = ctypes.c_long
user32.GetGuiResources.argtypes = [wt.HANDLE, wt.DWORD]
user32.GetGuiResources.restype = wt.DWORD
user32.CreateDesktopW.argtypes = [
    wt.LPCWSTR,
    wt.LPCWSTR,
    ctypes.c_void_p,
    wt.DWORD,
    wt.DWORD,
    ctypes.c_void_p,
]
user32.CreateDesktopW.restype = wt.HANDLE
user32.CloseDesktop.argtypes = [wt.HANDLE]
user32.WaitForInputIdle.argtypes = [wt.HANDLE, wt.DWORD]
user32.WaitForInputIdle.restype = wt.DWORD
pdh.PdhOpenQueryW.argtypes = [wt.LPCWSTR, ctypes.c_size_t, ctypes.POINTER(wt.HANDLE)]
pdh.PdhOpenQueryW.restype = wt.DWORD
pdh.PdhAddEnglishCounterW.argtypes = [
    wt.HANDLE,
    wt.LPCWSTR,
    ctypes.c_size_t,
    ctypes.POINTER(wt.HANDLE),
]
pdh.PdhAddEnglishCounterW.restype = wt.DWORD
pdh.PdhCollectQueryData.argtypes = [wt.HANDLE]
pdh.PdhCollectQueryData.restype = wt.DWORD
pdh.PdhGetFormattedCounterArrayW.argtypes = [
    wt.HANDLE,
    wt.DWORD,
    ctypes.POINTER(wt.DWORD),
    ctypes.POINTER(wt.DWORD),
    ctypes.c_void_p,
]
pdh.PdhGetFormattedCounterArrayW.restype = wt.DWORD
pdh.PdhCloseQuery.argtypes = [wt.HANDLE]
pdh.PdhCloseQuery.restype = wt.DWORD


def fixed(value: float, digits: int) -> str:
    """As Windows PowerShell's .NET Framework prints a number with "F<digits>" (powershell.exe ran
    the .ps1 readers, faults.ps1 aside): rounded to 15 significant digits first, then a midpoint
    away from zero (Python's own format rounds the exact value, a midpoint to even), and a zero
    without its sign. Checked against powershell.exe on 12,000 values (2026-12-07): the same."""
    if value == 0:
        return f"{0:.{digits}f}"
    rounded = Decimal(f"{value:.14e}").quantize(
        Decimal(1).scaleb(-digits), rounding=ROUND_HALF_UP, context=WIDE
    )
    return f"{abs(rounded) if rounded == 0 else rounded:f}"


def fixed_core(value: float, digits: int) -> str:
    """As PowerShell 7's .NET prints a number with "F<digits>" (faults.ps1 ran there when it could):
    the exact value, a midpoint to even, and a negative that rounds to zero still "-0". Checked
    against pwsh.exe (.NET 11) on 12,000 values (2026-12-07): the same."""
    rounded = Decimal(value).quantize(
        Decimal(1).scaleb(-digits), rounding=ROUND_HALF_EVEN, context=WIDE
    )
    return f"{rounded:f}"


def query_system(info_class: int, size: int = 1 << 20) -> ctypes.Array[ctypes.c_char]:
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


@dataclass
class ProcessRecord:
    """One process as the system's process list has it."""

    pid: int
    image: str
    handles: int
    page_faults: int
    cpu_100ns: int
    working_set: int
    private_bytes: int
    threads: list[int] = field(default_factory=list)


def processes() -> list[ProcessRecord]:
    """Every process, from one read of the system's process list (no process is opened)."""
    buffer = query_system(SYSTEM_PROCESS_INFORMATION_CLASS)
    base = ctypes.addressof(buffer)
    records: list[ProcessRecord] = []
    offset = 0
    while True:
        info = SYSTEM_PROCESS_INFORMATION.from_address(base + offset)
        image = (
            ctypes.wstring_at(info.ImageName.Buffer, info.ImageName.Length // 2)
            if info.ImageName.Buffer
            else ""
        )
        record = ProcessRecord(
            int(info.UniqueProcessId or 0),
            image,
            int(info.HandleCount),
            int(info.PageFaultCount),
            int(info.KernelTime + info.UserTime),
            int(info.WorkingSetSize),
            int(info.PrivatePageCount),
        )
        first = base + offset + ctypes.sizeof(SYSTEM_PROCESS_INFORMATION)
        for index in range(info.NumberOfThreads):
            thread = SYSTEM_THREAD_INFORMATION.from_address(
                first + index * ctypes.sizeof(SYSTEM_THREAD_INFORMATION)
            )
            record.threads.append(int(thread.UniqueThread or 0))
        records.append(record)
        if info.NextEntryOffset == 0:
            return records
        offset += info.NextEntryOffset


def image_path(pid: int) -> str:
    process = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not process:
        return ""
    try:
        size = wt.DWORD(32768)
        path = ctypes.create_unicode_buffer(size.value)
        return (
            path.value
            if kernel32.QueryFullProcessImageNameW(process, 0, path, ctypes.byref(size))
            else ""
        )
    finally:
        kernel32.CloseHandle(process)


def matching(like: str, outside: bool = False) -> list[ProcessRecord]:
    """Every foobar2000.exe whose full path matches `like` - or, `outside`, does not (the user's
    own player, for read-only looks) - lowest pid first."""
    pattern = like.lower()
    return [
        record
        for record in sorted(processes(), key=lambda r: r.pid)
        if record.image.lower() == "foobar2000.exe"
        and fnmatch.fnmatchcase(image_path(record.pid).lower(), pattern) != outside
    ]


class SYSTEM_POWER_STATUS(ctypes.Structure):
    _fields_ = [
        ("ACLineStatus", ctypes.c_ubyte),
        ("BatteryFlag", ctypes.c_ubyte),
        ("BatteryLifePercent", ctypes.c_ubyte),
        ("SystemStatusFlag", ctypes.c_ubyte),
        ("BatteryLifeTime", wt.DWORD),
        ("BatteryFullLifeTime", wt.DWORD),
    ]


def power_source() -> str:
    """What this computer runs on now - "mains", "mains (no battery)" or "battery (63 %)": a
    laptop on battery is held back by Windows, and a run says which it was."""
    status = SYSTEM_POWER_STATUS()
    if not kernel32.GetSystemPowerStatus(ctypes.byref(status)):
        return "unknown"
    if status.BatteryFlag & 128:  # no system battery
        return "mains (no battery)"
    if status.ACLineStatus == 0:  # offline: on the battery
        percent = status.BatteryLifePercent
        return f"battery ({percent if percent != 255 else '?'} %)"
    return "mains"


def find(like: str) -> ProcessRecord | None:
    """The foobar2000.exe whose full path matches `like` (lowest pid if several)."""
    found = matching(like)
    return found[0] if found else None


def terminate(like: str) -> int:
    """Ends every foobar2000.exe matching `like` at once; how many. Refuses a pattern that names no
    folder ("*", "", "?*"...): that would reach the user's own player."""
    if len(like.replace("*", "").replace("?", "").strip()) < 3:
        raise ValueError(f"terminate: {like!r} names no folder - it could reach another player")
    ended = 0
    for record in matching(like):
        process = kernel32.OpenProcess(PROCESS_TERMINATE, False, record.pid)
        if not process:
            continue
        try:
            ended += 1 if kernel32.TerminateProcess(process, 1) else 0
        finally:
            kernel32.CloseHandle(process)
    return ended


@dataclass(frozen=True, kw_only=True, slots=True)
class CardMemory:
    """The graphics card's memory a process holds, summed over its adapters ("GPU Process
    Memory"). A process that holds none has 0 in both. Keyword-only and not a tuple: it can be
    neither made nor unpacked by position, so the two can never be swapped unseen."""

    dedicated_mb: float
    shared_mb: float


def card_memory(pid: int) -> CardMemory | None:
    """What the card holds for `pid`; None when the counters cannot be read at all."""
    query = wt.HANDLE()
    if pdh.PdhOpenQueryW(None, 0, ctypes.byref(query)) != 0:
        return None
    try:
        counters: dict[str, wt.HANDLE] = {}
        for kind in ("Dedicated Usage", "Shared Usage"):
            counter = wt.HANDLE()
            path = f"\\GPU Process Memory(pid_{pid}_*)\\{kind}"
            if pdh.PdhAddEnglishCounterW(query, path, 0, ctypes.byref(counter)) != 0:
                return None
            counters[kind] = counter
        if pdh.PdhCollectQueryData(query) != 0:
            return None
        return CardMemory(
            dedicated_mb=sum_instances(counters["Dedicated Usage"]) / MB,
            shared_mb=sum_instances(counters["Shared Usage"]) / MB,
        )
    finally:
        pdh.PdhCloseQuery(query)


def sum_instances(counter: wt.HANDLE) -> float:
    """A wildcard counter's values summed over its instances (one an adapter); 0 with none."""
    size, count = wt.DWORD(0), wt.DWORD(0)
    status = pdh.PdhGetFormattedCounterArrayW(
        counter, PDH_FMT_DOUBLE, ctypes.byref(size), ctypes.byref(count), None
    )
    if status != PDH_MORE_DATA:
        return 0.0
    buffer = ctypes.create_string_buffer(size.value)
    status = pdh.PdhGetFormattedCounterArrayW(
        counter, PDH_FMT_DOUBLE, ctypes.byref(size), ctypes.byref(count), buffer
    )
    if status != 0:
        return 0.0
    items = ctypes.cast(buffer, ctypes.POINTER(PDH_FMT_COUNTERVALUE_ITEM_W))
    return sum(float(items[i].FmtValue.value.doubleValue) for i in range(count.value))


def procstat(like: str) -> str:
    record = find(like)
    if record is None:
        return "gone"
    gdi = user = 0
    process = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, record.pid)
    if process:
        try:
            gdi = int(user32.GetGuiResources(process, GR_GDIOBJECTS))
            user = int(user32.GetGuiResources(process, GR_USEROBJECTS))
        finally:
            kernel32.CloseHandle(process)
    # (Unreadable prints 0, as procstat.ps1 did: the leak matrix's columns stay numbers.)
    card = card_memory(record.pid) or CardMemory(dedicated_mb=0.0, shared_mb=0.0)
    return (
        f"{fixed(record.private_bytes / MB, 1)} {fixed(record.working_set / MB, 0)} "
        f"{record.handles} {len(record.threads)} {gdi} {user} {fixed(card.dedicated_mb, 0)} "
        f"{fixed(card.shared_mb, 0)}"
    )


def procfacts_counters(like: str) -> str:
    record = find(like)
    if record is None:
        return "gone"
    return f"{record.pid} {record.page_faults} {fixed(record.cpu_100ns / 1e7, 3)}"


def thread_description(tid: int) -> str:
    thread = kernel32.OpenThread(THREAD_QUERY_LIMITED_INFORMATION, False, tid)
    if not thread:
        return ""
    try:
        return description_of(thread)
    finally:
        kernel32.CloseHandle(thread)


def description_of(thread: int) -> str:
    """An open thread's description ("" if it has none or it cannot be read)."""
    text = ctypes.c_void_p()
    if kernel32.GetThreadDescription(thread, ctypes.byref(text)) < 0 or not text.value:
        return ""
    try:
        return ctypes.wstring_at(text.value)
    finally:
        kernel32.LocalFree(text)


def start_of(thread: int) -> int | None:
    """Where an open thread started (its Win32 start address), or None if it cannot be read."""
    address = ctypes.c_void_p()
    status = ntdll.NtQueryInformationThread(
        thread,
        THREAD_QUERY_SET_WIN32_START_ADDRESS,
        ctypes.byref(address),
        ctypes.sizeof(address),
        None,
    )
    return int(address.value or 0) if status == 0 else None


@dataclass(frozen=True, kw_only=True, slots=True)
class ModuleSpan:
    """A module loaded in a process: its file's name and path, where it lies and how long."""

    name: str
    path: str
    base: int
    size: int


def module_spans(process: int, most: int) -> list[ModuleSpan]:
    """An open process's modules in the system's order (at most `most`); empty if they cannot be
    listed. A name, path or span that cannot be read is "" or 0, as the .ps1 readers had it."""
    handles = (ctypes.c_void_p * most)()
    needed = wt.DWORD(0)
    if not psapi.EnumProcessModulesEx(
        process, handles, ctypes.sizeof(handles), ctypes.byref(needed), LIST_MODULES_ALL
    ):
        return []
    spans: list[ModuleSpan] = []
    name = ctypes.create_unicode_buffer(260)
    path = ctypes.create_unicode_buffer(1024)
    for handle in handles[: min(most, needed.value // ctypes.sizeof(ctypes.c_void_p))]:
        module = ctypes.c_void_p(handle)
        name.value = path.value = ""
        psapi.GetModuleBaseNameW(process, module, name, 260)
        psapi.GetModuleFileNameExW(process, module, path, 1024)
        info = MODULEINFO()
        psapi.GetModuleInformation(process, module, ctypes.byref(info), ctypes.sizeof(info))
        spans.append(
            ModuleSpan(
                name=name.value,
                path=path.value,
                base=int(info.lpBaseOfDll or 0),
                size=int(info.SizeOfImage),
            )
        )
    return spans


def module_at(modules: Sequence[ModuleSpan], address: int) -> ModuleSpan | None:
    """The first module that holds `address` (the .ps1 readers' order: the system's)."""
    for module in modules:
        if module.base <= address < module.base + module.size:
            return module
    return None


def where(modules: Sequence[ModuleSpan], address: int) -> str:
    """An address as module+0xoffset, or 0xaddress outside every module."""
    module = module_at(modules, address)
    return f"0x{address:x}" if module is None else f"{module.name}+0x{address - module.base:x}"


def module_names(pid: int) -> list[str]:
    process = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not process:
        return []
    try:
        modules = (ctypes.c_void_p * 4096)()
        needed = wt.DWORD(0)
        if not psapi.EnumProcessModulesEx(
            process, modules, ctypes.sizeof(modules), ctypes.byref(needed), LIST_MODULES_ALL
        ):
            return []
        name = ctypes.create_unicode_buffer(260)
        names: list[str] = []
        for handle in modules[: needed.value // ctypes.sizeof(ctypes.c_void_p)]:
            if handle and psapi.GetModuleBaseNameW(process, ctypes.c_void_p(handle), name, 260):
                names.append(name.value)
        return names
    finally:
        kernel32.CloseHandle(process)


def procfacts(like: str) -> str:
    record = find(like)
    if record is None:
        return "gone"
    modules = sorted(f"module {name.lower()}" for name in module_names(record.pid))
    threads = sorted(f"thread {thread_description(tid) or '(unnamed)'}" for tid in record.threads)
    return "\n".join(modules + threads)


def handle_type_names() -> dict[int, str]:
    """Every kind of kernel object by its number (the system's list of object types)."""
    buffer = ctypes.create_string_buffer(1 << 16)
    needed = wt.ULONG(0)
    while (
        ntdll.NtQueryObject(
            None, OBJECT_TYPES_INFORMATION_CLASS, buffer, len(buffer), ctypes.byref(needed)
        )
        & 0xFFFFFFFF
    ) == STATUS_INFO_LENGTH_MISMATCH:
        buffer = ctypes.create_string_buffer(max(len(buffer) * 2, needed.value))
    names: dict[int, str] = {}
    count = ctypes.c_ulong.from_buffer(buffer).value
    pointer = ctypes.addressof(buffer) + ctypes.sizeof(ctypes.c_void_p)  # (aligned past the count)
    for _ in range(count):
        name = UNICODE_STRING.from_address(pointer)
        type_index = ctypes.c_ubyte.from_address(
            pointer + 0x58 + 2
        ).value  # OBJECT_TYPE_INFORMATION.TypeIndex
        names[type_index] = (
            ctypes.wstring_at(name.Buffer, name.Length // 2)
            if name.Buffer
            else f"kind {type_index}"
        )
        align = ctypes.sizeof(ctypes.c_void_p) - 1
        pointer += 0x68 + ((name.MaximumLength + align) & ~align)
    return names


def handles(like: str) -> str:
    record = find(like)
    if record is None:
        return "gone"
    data = query_system(SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS, 1 << 22)
    total = ctypes.c_size_t.from_buffer(data).value
    first = ctypes.addressof(data) + 2 * ctypes.sizeof(ctypes.c_size_t)
    kinds: Counter[int] = Counter()
    for index in range(total):
        entry = HANDLE_ENTRY.from_address(first + index * ctypes.sizeof(HANDLE_ENTRY))
        if entry.UniqueProcessId == record.pid:
            kinds[int(entry.ObjectTypeIndex)] += 1
    names = handle_type_names()
    lines = {
        names.get(kind, f"kind {kind}").replace(" ", "_"): count for kind, count in kinds.items()
    }
    return "\n".join(f"{name} {count}" for name, count in sorted(lines.items()))


# ---- startup (startup.ps1)

TICK_S = 1e-7  # a FILETIME tick in seconds, as .NET's TimeSpan has it
FILETIME_OF_1970 = 116444736000000000


@dataclass(frozen=True, kw_only=True, slots=True)
class Settled:
    """Where a start settled: when (FILETIME ticks) and the processor time used by then (ms)."""

    at: int
    cpu_ms: float


@dataclass(kw_only=True, slots=True)
class Settling:
    """startup's reckoning, a slice of `slice_ms` at a time: settled at the first slice of the
    first second's worth of slices in a row that each use under `quiet` ms a second (startup.ps1:
    a run of calm slices broken restarts it; the first calm slice is the time kept)."""

    quiet: float
    last_ms: float
    slice_ms: int = 250
    calm: int = 0
    settled: Settled | None = None

    @property
    def needed(self) -> int:
        return round(1000 / self.slice_ms)  # (PowerShell's [int]: rounded)

    def add(self, at: int, cpu_ms: float) -> bool:
        """A slice's end: when, and the processor time used by then. True: settled long enough."""
        used = cpu_ms - self.last_ms
        self.last_ms = cpu_ms
        if used * self.needed < self.quiet:
            self.calm += 1
        else:
            self.calm = 0
            self.settled = None
        if self.calm == 1:
            self.settled = Settled(at=at, cpu_ms=cpu_ms)
        return self.calm >= self.needed


def startup_line(settled: Settled, started: int, page_faults: int, modules: int) -> str:
    """startup.ps1's line: seconds from the process's start to where it settled, the processor
    seconds used by then, page faults and modules (as .NET Framework printed them)."""
    return (
        f"{fixed((settled.at - started) * TICK_S, 2)} {fixed(settled.cpu_ms / 1000, 2)}"
        f" {page_faults} {modules}"
    )


def now_ticks() -> int:
    """Now as a FILETIME (Get-Date's clock, UTC)."""
    return time.time_ns() // 100 + FILETIME_OF_1970


@dataclass(frozen=True, kw_only=True, slots=True)
class ProcessTimes:
    """When a process was created and the processor time it has used, in FILETIME ticks."""

    created: int
    cpu_used: int  # kernel + user


def process_times(process: int) -> ProcessTimes | None:
    """The process's times, or None if they cannot be read."""
    created, exited, kernel, user = (ctypes.c_int64() for _ in range(4))
    if not kernel32.GetProcessTimes(
        process,
        ctypes.byref(created),
        ctypes.byref(exited),
        ctypes.byref(kernel),
        ctypes.byref(user),
    ):
        return None
    return ProcessTimes(created=created.value, cpu_used=kernel.value + user.value)


def modules_counted(process: int) -> int | None:
    """How many modules .NET Framework's Process.Modules lists: those whose span, name and path all
    read (one that cannot be is passed over, as one unloaded meanwhile is); None if none can be
    listed (it throws)."""
    handles = (ctypes.c_void_p * 4096)()
    needed = wt.DWORD(0)
    if not psapi.EnumProcessModulesEx(
        process, handles, ctypes.sizeof(handles), ctypes.byref(needed), LIST_MODULES_ALL
    ):
        return None
    name = ctypes.create_unicode_buffer(260)
    path = ctypes.create_unicode_buffer(1024)
    count = 0
    for handle in handles[: min(4096, needed.value // ctypes.sizeof(ctypes.c_void_p))]:
        module = ctypes.c_void_p(handle)
        info = MODULEINFO()
        if (
            psapi.GetModuleInformation(process, module, ctypes.byref(info), ctypes.sizeof(info))
            and psapi.GetModuleBaseNameW(process, module, name, 260)
            and psapi.GetModuleFileNameExW(process, module, path, 1024)
        ):
            count += 1
    return count


def startup(like: str = "*fb2k-helper*", wait: float = 60, quiet: float = 15) -> str:
    """How long the matching foobar2000 takes to start: from its process's own start until it has
    settled - the first second in which it uses under `quiet` ms of processor time - and how much
    processor time, how many page faults and how many modules that took. One line, "seconds
    cpu_seconds page_faults modules"; "none" if it does not appear (or settle) within `wait`
    seconds, or exits; "" if it went before its modules were counted (startup.ps1 printed nothing
    then). Read-only; run right before the player is launched (it waits for it)."""
    deadline = time.monotonic() + wait
    record: ProcessRecord | None = None
    while record is None and time.monotonic() < deadline:
        record = find(like)
        if record is None:
            time.sleep(0.05)
    if record is None:
        return "none"
    process = kernel32.OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE, False, record.pid
    )
    if not process:
        return "none"
    try:
        times = process_times(process)
        if times is None:
            return "none"
        started = times.created
        settling = Settling(quiet=quiet, last_ms=times.cpu_used * 0.0001)  # (ms: x 1e-4)
        while time.monotonic() < deadline:
            time.sleep(settling.slice_ms / 1000)
            times = process_times(process)
            if kernel32.WaitForSingleObject(process, 0) == WAIT_OBJECT_0 or times is None:
                return "none"
            if settling.add(now_ticks(), times.cpu_used * 0.0001):
                break
        if settling.settled is None:
            return "none"
        found = next((r for r in processes() if r.pid == record.pid), None)
        modules = modules_counted(process)
        if found is None or modules is None:
            return ""
        return startup_line(settling.settled, started, found.page_faults, modules)
    finally:
        kernel32.CloseHandle(process)


class HiddenDesktop:
    """A desktop that is never shown or composed (as the user's is while the screen is locked).
    It exists while this object is open; programs started on it keep it alive after that."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.handle = user32.CreateDesktopW(name, None, None, 0, GENERIC_ALL, None)
        if not self.handle:
            raise OSError(ctypes.get_last_error(), f"CreateDesktopW({name}) failed")

    def start(self, exe: Path, arguments: str = "") -> int:
        """Starts `exe` on this desktop with no error dialogs; returns its pid once it is idle
        (or gone): a running foobar2000 hands it the command line and exits."""
        startup = STARTUPINFOW()
        startup.cb = ctypes.sizeof(STARTUPINFOW)
        desktop = ctypes.create_unicode_buffer(f"WinSta0\\{self.name}")
        startup.lpDesktop = ctypes.cast(desktop, wt.LPWSTR)
        command = ctypes.create_unicode_buffer(f'"{exe}" {arguments}')
        process = PROCESS_INFORMATION()
        before = kernel32.SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX)
        try:
            if not kernel32.CreateProcessW(
                None,
                command,
                None,
                None,
                False,
                0,
                None,
                str(exe.parent),
                ctypes.byref(startup),
                ctypes.byref(process),
            ):
                raise OSError(ctypes.get_last_error(), f"CreateProcessW({exe}) failed")
        finally:
            kernel32.SetErrorMode(before)
        try:
            user32.WaitForInputIdle(process.hProcess, 15000)
            return int(process.dwProcessId)
        finally:
            kernel32.CloseHandle(process.hThread)
            kernel32.CloseHandle(process.hProcess)

    def close(self) -> None:
        if self.handle:
            user32.CloseDesktop(self.handle)
            self.handle = None

    def __enter__(self) -> "HiddenDesktop":
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("what", choices=["procstat", "procfacts", "counters", "handles", "startup"])
    parser.add_argument("--like", default="*fb2k-helper*")
    arguments = parser.parse_args()
    readers = {
        "procstat": procstat,
        "procfacts": procfacts,
        "counters": procfacts_counters,
        "handles": handles,
        "startup": startup,
    }
    print(readers[arguments.what](arguments.like))


if __name__ == "__main__":
    main()
