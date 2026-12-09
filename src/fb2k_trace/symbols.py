"""Function names and stacks in another process, read with Windows' dbghelp (ctypes): for
thread_readout.py and fault_watch.py, as threads.ps1 and faults.ps1 had them.

    dbghelp(folder)                       the dbghelp.dll a .ps1 used: Windows' own (threads.ps1),
                                          or the Debugging Tools' with its symbol server client
                                          (faults.ps1), Windows' own if those are not installed
    Symbols(dll, process, options, path)  a symbol handler for an open process (a context manager)
      .load(image, module, base, size)    a module made known to it (read on first use: deferred)
      .name(address, module, longest)     the function at an address and how far into it, or None
      .stack(thread, most)                an open thread's frames (StackWalk64), or None

Microsoft's public symbol server is asked for Microsoft-made modules only. When the search path
holds a symbol server (srv*... or symsrv*...), each module's names are first looked up with the
path its maker allows: the whole path for Microsoft's, the path without its servers for anyone
else's - ours, foobar2000's, a vendor's driver - so that their names never leave this machine
(fb2k-trace's Symbols.cs: made by Microsoft by the file's version resource, or, without one, by
living in Windows outside the driver store). A path with no server is used as given, untouched.
"""

import ctypes
import ctypes.wintypes as wt
import os
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from types import TracebackType

from fb2k_trace import winreads

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
version = ctypes.WinDLL("version", use_last_error=True)

WINDOWS = Path(os.environ.get("SystemRoot", r"C:\Windows"))
SYMOPT_UNDNAME = 0x2
SYMOPT_DEFERRED_LOADS = 0x4
SYMOPT_LOAD_LINES = 0x10
SYMOPT_FAIL_CRITICAL_ERRORS = 0x200
IMAGE_FILE_MACHINE_AMD64 = 0x8664
ADDR_MODE_FLAT = 3
# An AMD64 CONTEXT: its size, the flags asked for (CONTEXT_ALL), where its fields lie.
CONTEXT_SIZE = 1232
CONTEXT_ALL = 0x10001F
CONTEXT_FLAGS_AT, RSP_AT, RBP_AT, RIP_AT = 0x30, 0x98, 0xA0, 0xF8
# SYMBOL_INFOW: its fixed part's size, where MaxNameLen and Name lie.
SYMBOL_INFO_SIZE, MAX_NAME_AT, NAME_AT = 88, 80, 84


class ADDRESS64(ctypes.Structure):
    _fields_ = [("Offset", ctypes.c_uint64), ("Segment", wt.WORD), ("Mode", wt.DWORD)]


class KDHELP64(ctypes.Structure):
    _fields_ = [
        ("Thread", ctypes.c_uint64),
        ("ThCallbackStack", ctypes.c_uint64),
        ("ThCallbackBStore", ctypes.c_uint64),
        ("NextCallback", ctypes.c_uint64),
        ("FramePointer", ctypes.c_uint64),
        ("KiCallUserMode", ctypes.c_uint64),
        ("KeUserCallbackDispatcher", ctypes.c_uint64),
        ("SystemRangeStart", ctypes.c_uint64),
        ("KiUserExceptionDispatcher", ctypes.c_uint64),
        ("StackBase", ctypes.c_uint64),
        ("StackLimit", ctypes.c_uint64),
        ("BuildVersion", wt.DWORD),
        ("RetpolineStubFunctionTableSize", wt.DWORD),
        ("RetpolineStubFunctionTable", ctypes.c_uint64),
        ("RetpolineStubOffset", wt.DWORD),
        ("RetpolineStubSize", wt.DWORD),
        ("Reserved0", ctypes.c_uint64 * 2),
    ]


class STACKFRAME64(ctypes.Structure):
    _fields_ = [
        ("AddrPC", ADDRESS64),
        ("AddrReturn", ADDRESS64),
        ("AddrFrame", ADDRESS64),
        ("AddrStack", ADDRESS64),
        ("FuncTableEntry", ctypes.c_void_p),
        ("Params", ctypes.c_uint64 * 4),
        ("Far", wt.BOOL),
        ("Virtual", wt.BOOL),
        ("Reserved", ctypes.c_uint64 * 3),
        ("KdHelp", KDHELP64),
    ]


kernel32.GetThreadContext.argtypes = [wt.HANDLE, ctypes.c_void_p]
version.GetFileVersionInfoSizeW.argtypes = [wt.LPCWSTR, ctypes.POINTER(wt.DWORD)]
version.GetFileVersionInfoSizeW.restype = wt.DWORD
version.GetFileVersionInfoW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p]
version.VerQueryValueW.argtypes = [
    ctypes.c_void_p,
    wt.LPCWSTR,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(wt.UINT),
]


@cache
def dbghelp(folder: Path | None = None) -> ctypes.WinDLL:
    """dbghelp.dll from `folder` (the Debugging Tools': it fetches from a symbol server through the
    symsrv.dll beside it), or Windows' own (System32: no symsrv.dll, so no server is ever asked)
    when `folder` is None or holds none - as each .ps1 loaded it."""
    try:
        dll = ctypes.WinDLL(str((folder or WINDOWS / "System32") / "dbghelp.dll"))
    except OSError:
        if folder is None:
            raise
        return dbghelp(None)
    dll.SymSetOptions.argtypes = [wt.DWORD]
    dll.SymSetOptions.restype = wt.DWORD
    dll.SymInitializeW.argtypes = [wt.HANDLE, wt.LPCWSTR, wt.BOOL]
    dll.SymCleanup.argtypes = [wt.HANDLE]
    dll.SymGetSearchPathW.argtypes = [wt.HANDLE, wt.LPWSTR, wt.DWORD]
    dll.SymSetSearchPathW.argtypes = [wt.HANDLE, wt.LPCWSTR]
    dll.SymLoadModuleExW.argtypes = [
        wt.HANDLE,
        wt.HANDLE,
        wt.LPCWSTR,
        wt.LPCWSTR,
        ctypes.c_uint64,
        wt.DWORD,
        ctypes.c_void_p,
        wt.DWORD,
    ]
    dll.SymLoadModuleExW.restype = ctypes.c_uint64
    dll.SymFromAddrW.argtypes = [
        wt.HANDLE,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.c_void_p,
    ]
    dll.SymFunctionTableAccess64.argtypes = [wt.HANDLE, ctypes.c_uint64]
    dll.SymFunctionTableAccess64.restype = ctypes.c_void_p
    dll.SymGetModuleBase64.argtypes = [wt.HANDLE, ctypes.c_uint64]
    dll.SymGetModuleBase64.restype = ctypes.c_uint64
    dll.StackWalk64.argtypes = [
        wt.DWORD,
        wt.HANDLE,
        wt.HANDLE,
        ctypes.POINTER(STACKFRAME64),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    return dll


def maker(path: str) -> str:
    """The company a file's version resource names ("" without one), as .NET's FileVersionInfo
    reads it: the first translation the file lists, then US English's usual code pages."""
    size = version.GetFileVersionInfoSizeW(path, None)
    if not size:
        return ""
    data = ctypes.create_string_buffer(size)
    if not version.GetFileVersionInfoW(path, 0, size, data):
        return ""
    value, length = ctypes.c_void_p(), wt.UINT(0)
    pages: list[str] = []
    if (
        version.VerQueryValueW(
            data, r"\VarFileInfo\Translation", ctypes.byref(value), ctypes.byref(length)
        )
        and length.value >= 4
        and value.value
    ):
        language, code_page = struct.unpack("<HH", ctypes.string_at(value.value, 4))
        pages.append(f"{language:04x}{code_page:04x}")
    for page in [*pages, "040904b0", "040904e4", "04090000"]:
        if (
            version.VerQueryValueW(
                data,
                rf"\StringFileInfo\{page}\CompanyName",
                ctypes.byref(value),
                ctypes.byref(length),
            )
            and length.value
            and value.value
        ):
            return ctypes.wstring_at(value.value, length.value).rstrip("\0")
    return ""


@cache
def microsoft_made(path: str) -> bool:
    """Made by Microsoft: by its version resource's company, or - without one - by living in
    Windows' folder and not in the driver store (where vendors' drivers live)."""
    company = maker(path) if path else ""
    if company:
        return company.lower().startswith("microsoft")
    lowered = path.lower()
    return lowered.startswith(str(WINDOWS).lower() + "\\") and "\\driverstore\\" not in lowered


def is_server(element: str) -> bool:
    """A search path's element that asks a symbol server (or a store through one)."""
    return element.strip().lower().startswith(("srv*", "symsrv*"))


@dataclass(frozen=True, kw_only=True, slots=True)
class Named:
    """A function's name and how far into it an address lies."""

    name: str
    displacement: int


class Symbols:
    """dbghelp's symbol handler for one open process, cleaned up on leaving."""

    def __init__(self, dll: ctypes.WinDLL, process: int, *, options: int, path: str | None):
        self.dll = dll
        self.process = process
        dll.SymSetOptions(options)
        dll.SymInitializeW(process, path, False)
        self.whole = self.search_path()
        self.local = ";".join(e for e in self.whole.split(";") if not is_server(e))
        self.guarded = self.local != self.whole  # (a server in the path: chosen per module)
        self.chosen: set[int] = set()  # modules (by base) whose names have a path chosen
        self.info = ctypes.create_string_buffer(SYMBOL_INFO_SIZE + 2 * 1024)

    def search_path(self) -> str:
        path = ctypes.create_unicode_buffer(32768)
        return path.value if self.dll.SymGetSearchPathW(self.process, path, 32768) else ""

    def use(self, path: str) -> None:
        if self.search_path() != path:
            self.dll.SymSetSearchPathW(self.process, path)

    def load(self, *, image: str, module: str | None, base: int, size: int) -> None:
        self.dll.SymLoadModuleExW(self.process, None, image, module, base, size, None, 0)

    def name(self, address: int, module: winreads.ModuleSpan | None, longest: int) -> Named | None:
        """SymFromAddrW with room for `longest` characters of name. In a module first looked into,
        with the search path its maker allows when the path holds a server."""
        if self.guarded and module is not None and module.base not in self.chosen:
            self.chosen.add(module.base)
            self.use(self.whole if microsoft_made(module.path) else self.local)
        size = SYMBOL_INFO_SIZE + 2 * longest
        ctypes.memset(self.info, 0, size)
        ctypes.c_uint32.from_buffer(self.info, 0).value = SYMBOL_INFO_SIZE
        ctypes.c_uint32.from_buffer(self.info, MAX_NAME_AT).value = longest
        displacement = ctypes.c_uint64(0)
        if not self.dll.SymFromAddrW(self.process, address, ctypes.byref(displacement), self.info):
            return None
        return Named(
            name=ctypes.wstring_at(ctypes.addressof(self.info) + NAME_AT),
            displacement=displacement.value,
        )

    def stack(self, thread: int, most: int) -> Iterator[int] | None:
        """An open thread's frames as StackWalk64 reads them - its program counters, at most
        `most`, walked as they are taken (as the .ps1 walked while naming) - or None if its context
        cannot be read. Reading it makes the thread run once (the kernel has it hand its context
        over); it is not stopped. A walk with a server in the path uses the path without it (a walk
        may read a module's symbols)."""
        context = ctypes.create_string_buffer(CONTEXT_SIZE + 16)
        aligned = (ctypes.addressof(context) + 15) & ~15
        ctypes.c_uint32.from_address(aligned + CONTEXT_FLAGS_AT).value = CONTEXT_ALL
        if not kernel32.GetThreadContext(thread, aligned):
            return None
        frame = STACKFRAME64()
        for address, at in (
            (frame.AddrPC, RIP_AT),
            (frame.AddrStack, RSP_AT),
            (frame.AddrFrame, RBP_AT),
        ):
            address.Offset = ctypes.c_uint64.from_address(aligned + at).value
            address.Mode = ADDR_MODE_FLAT
        if self.guarded:
            self.use(self.local)
        table = ctypes.cast(self.dll.SymFunctionTableAccess64, ctypes.c_void_p)
        module_base = ctypes.cast(self.dll.SymGetModuleBase64, ctypes.c_void_p)

        def walk(held: ctypes.Array[ctypes.c_char]) -> Iterator[int]:
            # (`held`: the context lives as long as the walk does)
            for _ in range(most):
                if not self.dll.StackWalk64(
                    IMAGE_FILE_MACHINE_AMD64,
                    self.process,
                    thread,
                    ctypes.byref(frame),
                    aligned,
                    None,
                    table,
                    module_base,
                    None,
                ):
                    return
                if frame.AddrPC.Offset == 0:
                    return
                yield int(frame.AddrPC.Offset)

        return walk(context)

    def close(self) -> None:
        self.dll.SymCleanup(self.process)

    def __enter__(self) -> "Symbols":
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self.close()
