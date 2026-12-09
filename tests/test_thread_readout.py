"""thread_readout: threads.ps1's readout in Python - its lines and their order reckoned as .NET
Framework did, and a readout of a child process this test starts (never any other process)."""

import subprocess  # nosec B404  # a child Python of this test's own, no shell
import sys
from collections.abc import Iterator

import pytest

from fb2k_trace import by_component
from fb2k_trace import thread_readout as tr

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows' own calls")

# A child that names one idle thread, says its pid and waits for its stdin to close.
CHILD = """
import ctypes, os, sys, threading
k = ctypes.WinDLL("kernel32")
k.GetCurrentThread.restype = ctypes.c_void_p
k.SetThreadDescription.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
named = threading.Event()
def idle():
    k.SetThreadDescription(k.GetCurrentThread(), "readout test idle")
    named.set()
    threading.Event().wait()
threading.Thread(target=idle, daemon=True).start()
named.wait()
print(os.getpid(), flush=True)
sys.stdin.read()
"""


@pytest.fixture(scope="module")
def child() -> Iterator[int]:
    started = subprocess.Popen(  # nosec B603  # this Python, an argument list, no shell
        [sys.executable, "-I", "-c", CHILD],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert started.stdin is not None and started.stdout is not None
    try:
        yield int(started.stdout.readline())
    finally:
        started.stdin.close()
        started.wait(timeout=30)


def counted(switches: int, cycles: int, kernel: int = 0, user: int = 0) -> tr.Counted:
    return tr.Counted(switches=switches, cycles=cycles, kernel=kernel, user=user)


@pytest.fixture(autouse=True)
def scrutinized() -> Iterator[None]:
    """foo_out_chromecast under scrutiny, as its foc_perf.py names it; none afterwards."""
    by_component.scrutinize(
        "foo_out_chromecast",
        [(r"^foc-vis-copy-.*\.dll$", "foo_out_chromecast (a visualizer's copy)")],
    )
    yield
    by_component.scrutinize("")


def test_a_row_reads_as_threads_ps1_printed_it() -> None:
    row = tr.row(
        tid=1234,
        before=counted(100, 1_000_000),
        after=counted(200, 33_000_000, kernel=50_000, user=150_000),
        priority=8,
        elapsed=8.0,
        description="foo_out_chromecast: picture",
        start="foo_out_chromecast.dll+0x1234",
        stack="ntdll.dll+0x10",
        root="",
    )
    assert row.text == (
        "  1234    12.5/s    4.00 Mcyc/s user     2 kernel     1 ms/s pri  8"
        " [foo_out_chromecast: picture] start foo_out_chromecast.dll+0x1234"
        " | waits in ntdll.dll+0x10 | root "
    )  # (1.875 and 0.625 ms/s: midpoints, away from zero)
    assert row.key == pytest.approx(12.504) and row.tid == 1234
    # by_component reads it back.
    assert by_component.read([row.text])[0]["owner"] == "foo_out_chromecast"


def test_a_reused_thread_id_wraps_around_as_it_did() -> None:
    # Fewer switches and cycles after than before: 32- and 64-bit differences, as in C#.
    row = tr.row(
        tid=8,
        before=counted(4294967290, 2),
        after=counted(4, 1),
        priority=-2,
        elapsed=1.0,
        description="",
        start="?",
        stack="",
        root="",
    )
    assert row.text.startswith("     8    10.0/s 18446744073709.60 Mcyc/s user     0 kernel     0")
    assert " pri -2 [] start ? | waits in  | root " in row.text


def rows_of(keys: list[float]) -> list[tr.Row]:
    return [tr.Row(key=key, text=str(tid), tid=tid) for tid, key in enumerate(keys)]


@pytest.mark.parametrize(
    ("keys", "times", "printed"),
    [
        # As powershell.exe sorted them (2026-12-07): ties end in its order, not as listed.
        ([0, 1, 0, 2, 0], 1, [3, 1, 4, 0, 2]),
        ([3, 1, 2], 1, [0, 2, 1]),
        ([0.0] * 20, 1, [13, 14, 12, 10, 11, 18, 19, 17, 15, 16, 3, 4, 2, 0, 1, 8, 9, 7, 5, 6]),
        (
            [0, 2.5, 0, 0, 1, 0, 7.25, 0, 0, 2.5, 0, 0, 0, 1, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0],
            1,
            [6, 18, 9, 1, 4, 13, 15, 17, 16, 22, 23, 24, 19, 20, 21, 5, 7, 3, 0, 2, 12, 14, 11]
            + [8, 10],
        ),
        (  # sorted twice (-Detail 1 sorts before the last sort): the ties move again
            [0, 2.5, 0, 0, 1, 0, 7.25, 0, 0, 2.5, 0, 0, 0, 1, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0],
            2,
            [6, 18, 1, 9, 13, 4, 0, 2, 7, 3, 12, 8, 10, 14, 11, 5, 16, 22, 15, 17, 23, 20, 21]
            + [24, 19],
        ),
    ],
)
def test_order_is_dotnet_frameworks(keys: list[float], times: int, printed: list[int]) -> None:
    rows = rows_of(keys)
    for _ in range(times):
        tr.order(rows)
    assert [row.tid for row in rows] == printed


def test_heapsort_way_out_sorts_most_first() -> None:
    rows = rows_of([5, 1, 4, 1, 5, 9, 2, 6, 5, 3])
    tr.heapsort(rows, lambda a, b: tr.compare_doubles(b.key, a.key), 0, len(rows) - 1)
    assert [row.key for row in rows] == [9, 6, 5, 5, 5, 4, 3, 2, 1, 1]
    nan = float("nan")
    assert [tr.compare_doubles(*pair) for pair in ((nan, nan), (nan, 1.0), (1.0, nan))] == [
        0,
        -1,
        1,
    ]


@pytest.mark.parametrize(
    ("frames", "stack", "root"),
    [
        (
            ["ntdll.dll+0x1", "KERNELBASE.dll+0x2", "foo_x.dll+0x3", "ucrtbase.dll+0x4"],
            "ntdll.dll+0x1 < foo_x.dll+0x3 < ucrtbase.dll+0x4",
            "foo_x.dll+0x3",
        ),
        (  # four frames at most; the root is the one nearest the start
            ["a.dll+0x1", "b.dll+0x2", "c.dll+0x3", "d.dll+0x4", "e.dll+0x5", "ntdll.dll+0x6"],
            "a.dll+0x1 < b.dll+0x2 < c.dll+0x3 < d.dll+0x4",
            "e.dll+0x5",
        ),
        (["0x7ff0001", "combase.dll+0x2"], "0x7ff0001 < combase.dll+0x2", ""),
        ([], "", ""),
    ],
)
def test_placed(frames: list[str], stack: str, root: str) -> None:
    assert tr.placed(frames) == (stack, root)


def test_text_is_the_top_rows_and_the_details() -> None:
    rows = rows_of([3.0, 2.0, 1.0])
    assert tr.text(rows, 8.04, 2, ["stacks of thread 7:", "  sample 0: a < b"]) == (
        "3 threads, sampled 8.0 s\n0\n1\nstacks of thread 7:\n  sample 0: a < b"
    )
    assert tr.text([], 0.25, 25, []) == "0 threads, sampled 0.3 s"  # (a midpoint: away from zero)


def test_a_process_that_cannot_be_opened() -> None:
    assert tr.readout(0, seconds=0) == "cannot open process 0"


def test_readout_of_a_child(child: int) -> None:
    readout = tr.readout(child, seconds=1, top=2000, place_seconds=0)
    lines = readout.splitlines()
    assert lines[0].startswith(f"{len(lines) - 1} threads, sampled 1.")
    threads = {thread["name"]: thread for thread in by_component.read(lines)}
    idle = threads["readout test idle"]
    assert (idle["switches"], idle["cycles"]) == (0.0, 0.0)  # it waits, untouched
    assert idle["start"].lower().startswith("ucrtbase.dll+0x")
    assert idle["stack"].startswith("ntdll.dll+0x")
    assert "python3" in idle["stack"].lower()


def test_details_name_the_frames(child: int) -> None:
    idle = next(
        thread["tid"]
        for thread in by_component.read(
            tr.readout(child, seconds=0, top=2000, place_seconds=0).splitlines()
        )
        if thread["name"] == "readout test idle"
    )
    readout = tr.readout(child, seconds=0, top=0, detail=idle, place_seconds=0)
    lines = readout.splitlines()
    assert lines[1] == f"stacks of thread {idle}:"
    assert [line.split(":")[0] for line in lines[2:]] == [f"  sample {n}" for n in range(10)]
    assert lines[2].startswith("  sample 0: ntdll.dll!NtWaitForSingleObject+0x")
