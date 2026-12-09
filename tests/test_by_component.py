"""by_component: a thread readout (threads.ps1's text), each thread placed with its component and
summed."""

from collections.abc import Iterator

import pytest

from fb2k_trace import by_component

READOUT = [
    "  1234   12.5/s   3.20 Mcyc/s user  1.5 kernel  0.5 ms/s pri 8 [foo_out_chromecast: picture]"
    " start foo_out_chromecast.dll+0x1234 | waits in ntdll.dll!NtWait < kernelbase.dll!Wait\r\n",
    "  1300   2.0/s   0.10 Mcyc/s user  0.1 kernel  0.0 ms/s pri 0 [] start ntdll.dll+0x10"
    " | waits in ntdll.dll!NtWait < foo_input_std.dll+0x20",
    "  1301   0.0/s   0.00 Mcyc/s user  0.0 kernel  0.0 ms/s pri 0 [] start ntdll.dll+0x10"
    " | waits in ntdll.dll!NtWait",
    "  1302   5.0/s   1.00 Mcyc/s user  0.0 kernel  0.0 ms/s pri -2 [] start ucrtbase.dll+0x10"
    " | waits in ntdll.dll!NtWait | root nvwgf2umx.dll+0x99",
    "  1303   7.0/s   2.50 Mcyc/s user  0.0 kernel  0.0 ms/s pri 1 [] start ucrtbase.dll+0x10"
    " | waits in ntdll.dll!NtWait",
    "  1304   1.0/s   0.50 Mcyc/s user  0.0 kernel  0.0 ms/s pri 1 [] start foc-vis-copy-3.dll+0x10"
    " | waits in ntdll.dll!NtWait",
    "  1305   1.0/s   0.50 Mcyc/s user  0.0 kernel  0.0 ms/s pri 1 [] start 0x7ff00+0x10"
    " | waits in ",
    "a line that is not a thread",
]


@pytest.fixture(autouse=True)
def scrutinized() -> Iterator[None]:
    """foo_out_chromecast under scrutiny, as its foc_perf.py names it; none afterwards."""
    by_component.scrutinize(
        "foo_out_chromecast",
        [(r"^foc-vis-copy-.*\.dll$", "foo_out_chromecast (a visualizer's copy)")],
    )
    yield
    by_component.scrutinize("")


def test_read_one_thread() -> None:
    threads = by_component.read(READOUT)
    assert len(threads) == 7
    assert threads[0] == {
        "switches": 12.5,
        "cycles": 3.2,
        "user": 1.5,
        "kernel": 0.5,
        "tid": 1234,
        "name": "foo_out_chromecast: picture",
        "start": "foo_out_chromecast.dll+0x1234",
        "stack": "ntdll.dll!NtWait < kernelbase.dll!Wait",
        "owner": "foo_out_chromecast",
    }
    assert [thread["owner"] for thread in threads[1:]] == [
        "foo_input_std.dll",  # the first frame of its stack that is not the system's
        "(thread pool, idle)",
        "(graphics driver)",  # its root
        "(a component's own thread, waiting in the system)",
        "foo_out_chromecast (a visualizer's copy)",  # the module it started in
        "(system)",
    ]


@pytest.mark.parametrize(
    ("name", "start", "stack", "root", "owner"),
    [
        ("foo_out_chromecast: feed", "ntdll.dll+0x1", "", "", "foo_out_chromecast"),
        ("", "foo_input_std.dll+0x1", "mfplat.dll+0x2", "", "foo_input_std.dll"),
        ("", "KERNEL32.DLL+0x1", "d3d11.dll!Present < ntdll.dll", "", "(Direct3D / graphics)"),
        ("", "ntdll.dll+0x1", "ntdll.dll < 0x1234 < mfplat.dll+0x9", "", "(Media Foundation)"),
        ("", "ntdll.dll+0x1", "mfplat.dll+0x9", "audioses.dll+0x5", "(Windows audio)"),
        (
            "",
            "msvcrt.dll+0x1",
            "ntdll.dll",
            "",
            "(a component's own thread, waiting in the system)",
        ),
        ("", "?", "", "", "(system)"),
    ],
)
def test_owner_of(name: str, start: str, stack: str, root: str, owner: str) -> None:
    assert by_component.owner_of(name, start, stack, root) == owner


def test_sums() -> None:
    owners = by_component.sums(by_component.read(READOUT))
    assert owners["foo_out_chromecast"] == {
        "threads": 1,
        "switches": 12.5,
        "cycles": 3.2,
        "user": 1.5,
        "kernel": 0.5,
    }
    assert sum(figures["threads"] for figures in owners.values()) == 7
    assert [owner for owner in owners if by_component.is_ours(owner)] == [
        "foo_out_chromecast",
        "foo_out_chromecast (a visualizer's copy)",
    ]


def test_table() -> None:
    threads = by_component.read(READOUT)
    lines = by_component.table(threads).splitlines()
    assert lines[0] == (
        "component                                            threads  switches/s  Mcycles/s"
        "  user ms/s  kernel ms/s"
    )
    # By cycles, most first; then all of them.
    assert lines[1] == (
        "foo_out_chromecast                                         1        12.5       3.20"
        "        1.5          0.5"
    )
    assert lines[-1] == (
        "all                                                        7        28.5       7.80"
        "        1.6          0.5"
    )
    assert len(lines) == 9


def test_table_with_every_thread() -> None:
    lines = by_component.table(by_component.read(READOUT), every_thread=True).splitlines()
    assert lines[2] == (
        "      1234 foo_out_chromecast: picture                       12.5       3.20"
        "   waits in ntdll.dll!NtWait < kernelbase.dll!Wait"
    )
    # An idle thread (no switches, no cycles) is left out: its owner's line is the last but one.
    assert lines[-2].startswith("(thread pool, idle)")
    assert len(lines) == 15
