"""symbols: dbghelp on this test run's own process - names, a waiting thread's stack, and the
symbol server kept to Microsoft-made modules (Windows' own dbghelp: it can ask no server at all)."""

import ctypes
import ctypes.wintypes as wt
import os
import sys
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from fb2k_trace import symbols, winreads

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows' own calls")

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.OpenProcess.restype = wt.HANDLE
kernel32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.OpenThread.restype = wt.HANDLE
kernel32.CloseHandle.argtypes = [wt.HANDLE]
NTDLL = str(symbols.WINDOWS / "System32" / "ntdll.dll")
OPTIONS = symbols.SYMOPT_UNDNAME | symbols.SYMOPT_DEFERRED_LOADS


@pytest.fixture
def own() -> Iterator[tuple[int, list[winreads.ModuleSpan]]]:
    """This process, opened as the readers open theirs, and its modules."""
    process = kernel32.OpenProcess(0x400 | 0x10, False, os.getpid())
    assert process
    try:
        yield process, winreads.module_spans(process, 4096)
    finally:
        kernel32.CloseHandle(process)


def address_of(function: "ctypes._NamedFuncPointer") -> int:  # (a name of ctypes' stubs only)
    return int(ctypes.cast(function, ctypes.c_void_p).value or 0)


@pytest.mark.parametrize(
    ("element", "server"),
    [
        ("srv*C:\\store*https://msdl.microsoft.com/download/symbols", True),
        ("SRV*C:\\store", True),
        (" symsrv*symsrv.dll*C:\\store*https://example.invalid", True),
        ("C:\\pdbs", False),
        ("cache*C:\\cache", False),
        ("", False),
    ],
)
def test_is_server(element: str, server: bool) -> None:
    assert symbols.is_server(element) is server


def test_made_by_microsoft_or_not() -> None:
    assert symbols.maker(NTDLL).startswith("Microsoft")
    assert symbols.microsoft_made(NTDLL)
    python = next(m.path for m in winreads_own_modules() if m.name.lower().startswith("python3"))
    assert not symbols.microsoft_made(python)  # (the Python Software Foundation's)
    # No version resource (no file): Windows' folder decides, but not its driver store.
    windows = symbols.WINDOWS
    assert symbols.maker(str(windows / "no-such.dll")) == ""
    assert symbols.microsoft_made(str(windows / "System32" / "no-such.dll"))
    assert not symbols.microsoft_made(
        str(windows / "System32" / "DriverStore" / "FileRepository" / "x" / "no-such.dll")
    )
    assert not symbols.microsoft_made(r"C:\no-such\no-such.dll")
    assert not symbols.microsoft_made("")


def winreads_own_modules() -> list[winreads.ModuleSpan]:
    process = kernel32.OpenProcess(0x400 | 0x10, False, os.getpid())
    try:
        return winreads.module_spans(process, 4096)
    finally:
        kernel32.CloseHandle(process)


def test_names_and_the_path_chosen_by_maker(
    own: tuple[int, list[winreads.ModuleSpan]], tmp_path: Path
) -> None:
    process, modules = own
    path = (
        f"{tmp_path / 'pdbs'};srv*{tmp_path / 'store'}*https://msdl.microsoft.com/download/symbols"
    )
    with symbols.Symbols(symbols.dbghelp(None), process, options=OPTIONS, path=path) as names:
        assert names.guarded and names.local == str(tmp_path / "pdbs")
        for module in modules:
            names.load(image=module.path, module=module.name, base=module.base, size=module.size)
        version = address_of(ctypes.pythonapi.Py_GetVersion)
        found = names.name(version, winreads.module_at(modules, version), 256)
        assert found == symbols.Named(name="Py_GetVersion", displacement=0)
        assert names.search_path() == names.local  # not Microsoft's: no server
        close = address_of(ctypes.WinDLL("ntdll").NtClose)
        found = names.name(close + 2, winreads.module_at(modules, close), 256)
        assert found == symbols.Named(name="NtClose", displacement=2)
        assert names.search_path() == names.whole  # Microsoft's: the whole path
        assert names.name(0x10, None, 256) is None


def test_a_path_without_a_server_is_left_alone(own: tuple[int, list[winreads.ModuleSpan]]) -> None:
    process, modules = own
    with symbols.Symbols(symbols.dbghelp(None), process, options=OPTIONS, path=None) as names:
        assert not names.guarded and names.local == names.whole


def test_the_stack_of_a_waiting_thread(own: tuple[int, list[winreads.ModuleSpan]]) -> None:
    process, modules = own
    ready, release = threading.Event(), threading.Event()
    native: list[int] = []

    def wait() -> None:
        native.append(threading.get_native_id())
        ready.set()
        release.wait()

    waiting = threading.Thread(target=wait)
    waiting.start()
    ready.wait()
    thread = kernel32.OpenThread(0x40 | 0x8, False, native[0])  # query, get context
    try:
        path = "C:\\no-such;srv*C:\\no-such-store"
        with symbols.Symbols(symbols.dbghelp(None), process, options=OPTIONS, path=path) as names:
            for module in modules:
                names.load(image=module.name, module=None, base=module.base, size=module.size)
            frames = names.stack(thread, 96)
            assert frames is not None
            where = [winreads.where(modules, pc) for pc in frames]
            assert names.search_path() == names.local  # (a walk asks no server)
            assert names.stack(0, 5) is None  # (no thread: no context)
    finally:
        kernel32.CloseHandle(thread)
        release.set()
        waiting.join()
    assert where[0].lower().startswith("ntdll.dll+0x")
    assert any(frame.lower().startswith("python3") for frame in where)
