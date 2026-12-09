"""winreads on this test run's own process (it reads, never touches) - and terminate's refusal of a
pattern that could reach a player other than the sandbox. Windows only, like the readers."""

import ctypes
import dataclasses
import os
import sys
import threading
import uuid

import pytest

from fb2k_trace import winreads

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows' own calls")


@pytest.mark.parametrize(
    ("value", "digits", "printed"),
    [
        (2.5, 0, "3"),
        (3.5, 0, "4"),
        (-2.5, 0, "-3"),
        (1.25, 1, "1.3"),
        (0.0, 0, "0"),
        (12.3456, 3, "12.346"),
        (0.125, 2, "0.13"),
        (467.5349999999999, 2, "467.54"),  # 15 digits first: 467.535000000000
        (-0.0, 1, "0.0"),
        (-0.4, 0, "0"),  # (a zero has no sign)
    ],
)
def test_numbers_print_as_dotnet_did(value: float, digits: int, printed: str) -> None:
    # .NET Framework's "F<n>": 15 significant digits, then a midpoint away from zero; Python's
    # format would print 2.5 as "2" and 467.5349999999999 as "467.53".
    assert winreads.fixed(value, digits) == printed


@pytest.mark.parametrize(
    ("value", "digits", "printed"),
    [
        (0.5, 0, "0"),
        (1.5, 0, "2"),
        (2.5, 0, "2"),
        (-0.5, 0, "-0"),
        (-0.0, 1, "-0.0"),
        (0.125, 2, "0.12"),
        (2.675, 2, "2.67"),  # (its exact value is below the midpoint)
        (467.5349999999999, 2, "467.53"),
        (12.3456, 3, "12.346"),
        (5055.4, 0, "5055"),
    ],
)
def test_numbers_print_as_dotnet_core_does(value: float, digits: int, printed: str) -> None:
    # PowerShell 7's .NET: the exact value, a midpoint to even, "-0" kept.
    assert winreads.fixed_core(value, digits) == printed


def test_settling_on_recorded_slices() -> None:
    """A start's slices (a quarter second each, processor ms used by each slice's end): busy,
    two calm, busy again (the run starts over), then four calm - settled at the first of those."""
    settling = winreads.Settling(quiet=15, last_ms=1000.0)
    slice_ticks = 2_500_000
    used = 1000.0
    ends = []
    for number, more in enumerate([500, 3, 2, 20, 1, 1, 1, 1], start=1):
        used += more
        ends.append(settling.add(number * slice_ticks, used))
        if number == 3:
            assert settling.settled == winreads.Settled(at=2 * slice_ticks, cpu_ms=1503.0)
    assert ends == [False, False, False, False, False, False, False, True]
    assert settling.settled == winreads.Settled(at=5 * slice_ticks, cpu_ms=1526.0)
    assert winreads.startup_line(settling.settled, 0, 5000, 87) == "1.25 1.53 5000 87"
    # .NET Framework's rounding: 1.125 s prints as 1.13 (Python's format: 1.12).
    late = winreads.Settled(at=11_250_000 + 7, cpu_ms=2005.0)
    assert winreads.startup_line(late, 7, 1, 2) == "1.13 2.01 1 2"


def test_startup_without_the_player(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(winreads, "find", lambda like: None)
    assert winreads.startup("*no-such-folder*", wait=0.2) == "none"


def test_this_process_modules_by_span() -> None:
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    process = kernel32.OpenProcess(0x400 | 0x10, False, os.getpid())
    try:
        modules = winreads.module_spans(process, 4096)
        assert winreads.modules_counted(process) == len(modules)
        times = winreads.process_times(process)
        assert times is not None
        assert 0 < times.created < winreads.now_ticks() and times.cpu_used > 0
    finally:
        kernel32.CloseHandle(process)
    ntdll = next(m for m in modules if m.name.lower() == "ntdll.dll")
    assert ntdll.path.lower().endswith("\\system32\\ntdll.dll") and ntdll.size > 0
    assert winreads.where(modules, ntdll.base + 0x1F) == f"{ntdll.name}+0x1f"
    assert winreads.module_at(modules, ntdll.base + ntdll.size) is not ntdll
    assert winreads.where([], 0xABC) == "0xabc"


def test_this_thread_description_and_start() -> None:
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.GetCurrentThread.restype = ctypes.c_void_p
    kernel32.SetThreadDescription.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    kernel32.OpenThread.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.SetThreadDescription(kernel32.GetCurrentThread(), "winreads start test")
    thread = kernel32.OpenThread(0x40 | 0x800, False, threading.get_native_id())
    try:
        assert winreads.description_of(thread) == "winreads start test"
        assert winreads.start_of(thread)
    finally:
        kernel32.CloseHandle(thread)
    assert winreads.start_of(0) is None


def test_this_process_is_in_the_systems_list() -> None:
    mine = next(r for r in winreads.processes() if r.pid == os.getpid())
    assert mine.image.lower().startswith("python")
    assert threading.get_native_id() in mine.threads
    assert mine.handles > 0 and mine.working_set > 0 and mine.private_bytes > 0


def test_a_pattern_that_matches_nothing_reads_gone() -> None:
    nowhere = f"*no-such-folder-{uuid.uuid4().hex}*"
    assert winreads.find(nowhere) is None
    for reader in (
        winreads.procstat,
        winreads.procfacts,
        winreads.procfacts_counters,
        winreads.handles,
    ):
        assert reader(nowhere) == "gone"
    assert winreads.terminate(nowhere) == 0


@pytest.mark.parametrize("like", ["*", "", "**", "?*?", " * "])
def test_terminate_refuses_a_pattern_that_names_no_folder(like: str) -> None:
    with pytest.raises(ValueError, match="names no folder"):
        winreads.terminate(like)


def test_this_process_modules_and_threads() -> None:
    names = [name.lower() for name in winreads.module_names(os.getpid())]
    assert "ntdll.dll" in names and any(name.startswith("python") for name in names)
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.GetCurrentThread.restype = ctypes.c_void_p
    kernel32.SetThreadDescription.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    kernel32.SetThreadDescription(kernel32.GetCurrentThread(), "winreads test thread")
    assert winreads.thread_description(threading.get_native_id()) == "winreads test thread"


def test_handle_kinds_are_named() -> None:
    names = set(winreads.handle_type_names().values())
    assert {"Event", "File", "Process", "Thread"} <= names


def test_card_memory_is_named_fields_or_none() -> None:
    card = winreads.card_memory(os.getpid())
    if card is not None:
        assert card.dedicated_mb >= 0 and card.shared_mb >= 0
    # Not a tuple: neither made nor unpacked by position.
    with pytest.raises(TypeError):
        winreads.CardMemory(1.0, 2.0)  # type: ignore[call-arg]
    assert not hasattr(winreads.CardMemory(dedicated_mb=1.0, shared_mb=2.0), "__iter__")
    assert dataclasses.is_dataclass(winreads.CardMemory)


def test_a_hidden_desktop_opens_and_closes() -> None:
    desktop = winreads.HiddenDesktop(f"winreads-test-{uuid.uuid4().hex[:8]}")
    assert desktop.handle
    desktop.close()
    assert desktop.handle is None
    desktop.close()  # (twice is fine)
