"""trace_stacks: addresses to module+offset, the PE header's preferred base, and the whole
path - xperf's text in, the memory by stack out."""

import io
import struct
import sys
from pathlib import Path

import pytest

from fb2k_trace import trace_stacks
from fb2k_trace.trace_stacks import Images, preferred_base, symbolize


def test_an_address_maps_to_the_image_that_holds_it() -> None:
    images = Images()
    images.add(0x2000, 0x3000, "b.dll")
    images.add(0x1000, 0x1800, "a.dll")
    assert images.find(0x1004) == ("a.dll", 0x4)
    assert images.find(0x2FFF) == ("b.dll", 0xFFF)


def test_an_address_outside_every_image_has_none() -> None:
    images = Images()
    images.add(0x1000, 0x1800, "a.dll")
    assert images.find(0x0800) == (None, 0x0800)  # before the first
    assert images.find(0x1900) == (None, 0x1900)  # past its end


def test_an_image_named_twice_at_one_base_is_kept_once() -> None:
    images = Images()
    images.add(0x1000, 0x1800, "a.dll")
    images.add(0x1000, 0x9000, "again.dll")
    assert images.find(0x1004) == ("a.dll", 0x4)


def pe_header(wide: bool, base: int) -> bytes:
    """Just enough of a PE file for its preferred base: e_lfanew, the optional header's magic."""
    pe = 0x80
    data = bytearray(4096)
    struct.pack_into("<I", data, 0x3C, pe)
    if wide:
        struct.pack_into("<H", data, pe + 24, 0x20B)
        struct.pack_into("<Q", data, pe + 24 + 24, base)
    else:
        struct.pack_into("<H", data, pe + 24, 0x10B)
        struct.pack_into("<I", data, pe + 24 + 28, base)
    return bytes(data)


@pytest.mark.parametrize(("wide", "base"), [(True, 0x180000000), (False, 0x10000000)])
def test_the_preferred_base_is_read_from_32_and_64_bit_headers(
    tmp_path: Path, wide: bool, base: int
) -> None:
    dll = tmp_path / "ours.dll"
    dll.write_bytes(pe_header(wide, base))
    assert preferred_base(dll) == base


def test_without_offsets_or_a_symbolizer_nothing_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dll = tmp_path / "ours.dll"
    dll.write_bytes(pe_header(True, 0x180000000))
    assert symbolize(dll, []) == {}
    monkeypatch.setattr(trace_stacks, "SYMBOLIZER", tmp_path / "missing" / "llvm-symbolizer.exe")
    assert symbolize(dll, [0x10]) == {}


DUMP = """\
I-DCStart, 100, fb2k.exe (1234), 0x180000000, 0x180100000, 0, 0, 0, "C:\\x\\ours.dll"
I-DCStart, 100, other.exe (999), 0x180000000, 0x180100000, 0, 0, 0, "C:\\x\\theirs.dll"
VirtualAlloc, 200, fb2k.exe (1234), 0x1000000, 0x1100000, MEM_COMMIT
Stack, 200, 5, 1, 0x180000500
Stack, 200, 5, 2, 0x180000600
VirtualAlloc, 300, fb2k.exe (1234), 0x2000000, 0x2100000, MEM_COMMIT
Stack, 300, 5, 1, 0x180000500
Stack, 300, 5, 2, 0x180000600
VirtualAlloc, 400, other.exe (999), 0x3000000, 0x3100000, MEM_COMMIT
Stack, 400, 7, 1, 0x180000500
VirtualFree, 500, fb2k.exe (1234), 0x1000000, 0x1100000, MEM_RELEASE
Stack, 500, 5, 1, 0x180000700
"""


def test_memory_is_summed_by_stack_for_the_process_asked(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    monkeypatch.setattr(trace_stacks, "SYMBOLIZER", tmp_path / "missing" / "llvm-symbolizer.exe")
    monkeypatch.setattr(sys, "stdin", io.StringIO(DUMP))
    monkeypatch.setattr(sys, "argv", ["fb2k-trace-stacks", "--pid", "1234", "--dll", "ours.dll"])
    trace_stacks.main()
    out = capsys.readouterr().out
    # Two commits of 1 MB with the same stack (the other process's left out), one release.
    assert "== committed: 2.0 MB in 2 events" in out
    assert "ours.dll+0x500 <- ours.dll+0x600" in out
    assert "== given back: 1.0 MB in 1 events" in out
    assert "ours.dll+0x700" in out
