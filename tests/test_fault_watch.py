"""fault_watch: faults.ps1's working-set watch in Python - its report reckoned and printed as .NET
printed it, the sandbox search (stood in for), and a watch of a child process this test starts
(never any other process: the watch stays on in the process it is aimed at)."""

import subprocess  # nosec B404  # a child Python of this test's own, no shell
import sys
import time
from pathlib import Path

import pytest

from fb2k_trace import fault_watch as fw
from fb2k_trace import winreads

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows' own calls")

# A child that keeps a file mapped and touches its pages over and over (each pass first given
# back: VirtualUnlock on unlocked pages takes them out of the working set).
CHILD = """
import ctypes, mmap, os, sys, threading, time
k = ctypes.WinDLL("kernel32")
k.GetCurrentThread.restype = ctypes.c_void_p
k.SetThreadDescription.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
k.VirtualUnlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
with open(sys.argv[1], "wb") as f:
    f.truncate(1 << 20)
f = open(sys.argv[1], "r+b")
view = mmap.mmap(f.fileno(), 1 << 20)
address = ctypes.addressof(ctypes.c_char.from_buffer(view))
def touch():
    k.SetThreadDescription(k.GetCurrentThread(), "watch test toucher")
    while True:
        for page in range(0, 1 << 20, 4096):
            view[page] = 1
        k.VirtualUnlock(address, 1 << 20)
        time.sleep(0.05)
threading.Thread(target=touch, daemon=True).start()
print(os.getpid(), flush=True)
sys.stdin.read()
"""

FAULTS = [
    fw.Fault(pc=0x1000, va=0x10000, tid=7, at=0.1, memory="heap (its first segment)"),
    fw.Fault(pc=0x1000, va=0x10008, tid=7, at=0.2, memory="heap (its first segment)"),
    fw.Fault(pc=0x2000, va=0x20000, tid=9, at=1.5, memory="mapped x.bin"),
    fw.Fault(pc=0x2000, va=0x21000, tid=9, at=2.5, memory="mapped x.bin"),
]
NAMES = {7: "[a] start foo.dll", 9: "start ntdll.dll"}
CODE = {0x1000: "foo.dll!Touch", 0x2000: "ntdll.dll!RtlCopy"}


def test_report_reads_as_faults_ps1_printed_it() -> None:
    text = fw.report(
        faults=FAULTS,
        names=NAMES,
        code=CODE.__getitem__,
        elapsed=4.0,
        own=10,
        lost=0,
        top=25,
        every=2,
    )
    # (2.5/s, 0.25/s, 1.5 and 0.5 a second: midpoints, to even - as PowerShell 7's .NET prints)
    assert text.splitlines() == [
        "watched 4.0 s: 4 faults recorded (1/s), the process's own count 2/s, lost 0",
        "by thread:",
        "      0.5/s  7 [a] start foo.dll",
        "      0.5/s  9 start ntdll.dll",
        "by code:",
        "      0.5/s  foo.dll!Touch",
        "      0.5/s  ntdll.dll!RtlCopy",
        "by memory:",
        "      0.5/s  heap (its first segment)",
        "      0.5/s  mapped x.bin",
        "by thread | code | memory:",
        "      0.5/s  [a] start foo.dll | foo.dll!Touch | heap (its first segment)",
        "      0.5/s  start ntdll.dll | ntdll.dll!RtlCopy | mapped x.bin",
        "pages: 3 distinct; 1 faults (0.2/s) on a page already faulted in the window",
        "faulted again, by memory:",
        "      0.2/s  heap (its first segment)",
        "faults a second, every 2 s, by thread:",
        "  [0] 7 [a] start foo.dll",
        "  [1] 9 start ntdll.dll",
        "      0 s       1       0   all       2",
        "      2 s       0       0   all       0",
    ]


def test_report_ranks_most_first_and_keeps_the_top() -> None:
    faults = [*FAULTS, fw.Fault(pc=0x2000, va=0x22000, tid=9, at=3.0, memory="mapped x.bin")]
    text = fw.report(
        faults=faults,
        names=NAMES,
        code=CODE.__getitem__,
        elapsed=1.0,
        own=0,
        lost=3,
        top=1,
        every=0,
    )
    assert text.splitlines()[:3] == [
        "watched 1.0 s: 5 faults recorded (5/s), the process's own count 0/s, lost 3",
        "by thread:",
        "      3.0/s  9 start ntdll.dll",
    ]
    assert "faults a second" not in text


@pytest.mark.parametrize(
    ("size", "shown"),
    [
        (0, "0 KB"),
        (4095, "3 KB"),
        ((1 << 20) - 1, "1023 KB"),
        (1 << 20, "1.0 MB"),
        (1572864, "1.5 MB"),
    ],
)
def test_kb(size: int, shown: str) -> None:
    assert fw.kb(size) == shown


def test_the_sandbox_is_found_by_its_folder(monkeypatch: pytest.MonkeyPatch) -> None:
    def record(pid: int, image: str) -> winreads.ProcessRecord:
        return winreads.ProcessRecord(
            pid=pid,
            image=image,
            handles=0,
            page_faults=0,
            cpu_100ns=0,
            working_set=0,
            private_bytes=0,
        )

    paths = {
        10: r"C:\Users\someone\foobar2000\foobar2000.exe",  # a player of the user's: never
        11: r"C:\dev\fb2k-helper\foobar2000.exe",
        13: r"C:\dev\FB2K-PROBE-2\foobar2000.exe",
    }
    listed = [record(10, "foobar2000.exe"), record(11, "foobar2000.exe")]
    listed += [record(12, "python.exe"), record(13, "FOOBAR2000.EXE")]
    monkeypatch.setattr(winreads, "processes", lambda: listed)
    monkeypatch.setattr(winreads, "image_path", lambda pid: paths.get(pid, ""))
    assert fw.sandbox_pid("fb2k-helper", 1) == 11
    assert fw.sandbox_pid("probe-2", 1) == 13
    assert fw.sandbox_pid("", 1) == 13  # (the last one listed)
    assert fw.sandbox_pid("foobar2000", 1) == 13
    assert fw.sandbox_pid("someone", 0.3) is None
    monkeypatch.setattr(fw, "sandbox_pid", lambda like: None)
    assert fw.run("fb2k-helper", delay=0) == "no sandbox foobar2000 seen"


def test_a_process_that_cannot_be_opened() -> None:
    assert fw.watch(0, seconds=0, top=1, symbols=".") == "cannot open 0"


def test_watch_of_a_child(tmp_path: Path) -> None:
    child = subprocess.Popen(  # nosec B603  # this Python, an argument list, no shell
        [sys.executable, "-I", "-c", CHILD, str(tmp_path / "watch-test.bin")],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert child.stdin is not None and child.stdout is not None
    try:
        pid = int(child.stdout.readline())
        time.sleep(0.5)
        # (A search path with no server: nothing is asked of Microsoft's.)
        text = fw.watch(pid, seconds=2, top=10, symbols=str(tmp_path), every=1)
    finally:
        child.stdin.close()
        child.wait(timeout=30)
    lines = text.splitlines()
    assert lines[0].startswith("watched 2.0 s: ")
    titles = [line for line in lines if not line.startswith(" ")]
    assert titles[1:] == [
        "by thread:",
        "by code:",
        "by memory:",
        "by thread | code | memory:",
        f"pages: {titles[5].split()[1]} distinct; " + titles[5].split("distinct; ")[1],
        "faulted again, by memory:",
        "faults a second, every 1 s, by thread:",
    ]
    toucher = lines[lines.index("by thread:") + 1]
    assert toucher.endswith("[watch test toucher] start ucrtbase.dll")
    memory = lines[lines.index("by memory:") + 1 : lines.index("by thread | code | memory:")]
    assert any(line.endswith("  mapped watch-test.bin") for line in memory)
    code = lines[lines.index("by code:") + 1]
    assert "!" in code  # a function's name (exports at least)
