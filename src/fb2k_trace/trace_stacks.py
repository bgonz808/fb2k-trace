"""Who commits memory and who touches it first, by call stack, in one process - read from a
kernel trace (trace-task.ps1, profile faults) as a stream: xperf's event text piped in, never
written anywhere. Only the summary is printed.

    xperf -i trace.etl -quiet -a dumper | uv run fb2k-trace-stacks --pid 11408 --dll ours.dll

Each stack is the event's return addresses mapped to module+offset (from the trace's image
loads for that process and the kernel's); frames in our DLL are named from its PDB with
llvm-symbolizer (beside the DLL). Three tables, largest first: memory committed (VirtualAlloc
COMMIT), decommitted or released (VirtualFree), and pages first touched (DemandZero faults,
4 KB each). Stacks are told apart by their frames outside the allocators (ntdll, KernelBase,
ucrtbase, the kernel), so one place in the code is one line however it reached the heap.
"""

import argparse
import bisect
import os
import re
import shutil
import struct
import subprocess  # nosec B404 - runs llvm-symbolizer only (symbolize)
import sys
from collections import defaultdict
from collections.abc import Collection
from pathlib import Path

GENERIC = re.compile(
    r"(?i)^(ntoskrnl|ntdll|kernelbase|kernel32|ucrtbase|vcruntime140(_1)?|msvcp140|hal|win32k\w*)\."
)
# A stack told apart by its frames: ((module, offset), ...).
Key = tuple[tuple[str, int], ...]
PID = re.compile(r"\(\s*(\d+)\)\s*$")
# llvm-symbolizer: on the PATH, else where LLVM installs itself (%ProgramFiles%\LLVM\bin).
SYMBOLIZER = Path(
    shutil.which("llvm-symbolizer")
    or Path(os.environ.get("ProgramFiles", "")) / "LLVM" / "bin" / "llvm-symbolizer.exe"
)


class Images:
    """Address -> (module, offset), from image load lines."""

    def __init__(self) -> None:
        self.bases: list[int] = []
        self.entries: list[tuple[int, int, str]] = []

    def add(self, base: int, end: int, name: str) -> None:
        index = bisect.bisect_left(self.bases, base)
        if index < len(self.bases) and self.bases[index] == base:
            return
        self.bases.insert(index, base)
        self.entries.insert(index, (base, end, name))

    def find(self, address: int) -> tuple[str | None, int]:
        index = bisect.bisect_right(self.bases, address) - 1
        if index >= 0:
            base, end, name = self.entries[index]
            if address < end:
                return name, address - base
        return None, address


def preferred_base(dll: Path) -> int:
    data = dll.read_bytes()[:4096]
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    magic = struct.unpack_from("<H", data, pe + 24)[0]
    return int(
        struct.unpack_from("<Q", data, pe + 24 + 24)[0]
        if magic == 0x20B
        else struct.unpack_from("<I", data, pe + 24 + 28)[0]
    )


def symbolize(dll: Path, offsets: Collection[int]) -> dict[int, str]:
    """Our DLL's offsets -> function names (llvm-symbolizer, the PDB beside the DLL)."""
    if not offsets or not SYMBOLIZER.is_file():
        return {}
    base = preferred_base(dll)
    ordered = sorted(offsets)
    # nosec B603: a fixed tool, an argument list (no shell); the DLL is the user's own argument.
    done = subprocess.run(  # nosec B603
        [
            str(SYMBOLIZER),
            f"--obj={dll}",
            "--functions=short",
            "--demangle",
            "--no-inlines",
            "--output-style=GNU",
            *[hex(base + offset) for offset in ordered],
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    names: dict[int, str] = {}
    lines = done.stdout.splitlines()
    # (strict=False: a symbolizer that answers fewer lines leaves the rest unnamed)
    for offset, index in zip(ordered, range(0, len(lines), 2), strict=False):
        names[offset] = lines[index].strip()
    return names


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--dll", required=True, help="our DLL as loaded (its PDB beside it)")
    parser.add_argument("--top", type=int, default=15)
    parser.add_argument(
        "--frames", type=int, default=6, help="frames outside the allocators that tell stacks apart"
    )
    arguments = parser.parse_args()
    dll = Path(arguments.dll)
    ours = dll.name.lower()
    user, kernel = Images(), Images()
    tables: dict[str, defaultdict[Key, list[int]]] = {
        "committed": defaultdict(lambda: [0, 0]),
        "given back": defaultdict(lambda: [0, 0]),
        "first touched": defaultdict(lambda: [0, 0]),
    }
    current: tuple[str, int, str, list[int]] | None = None  # (table, bytes, timestamp, frames)

    def finish() -> None:
        if current is None:
            return
        table, size, _, frames = current
        named = []
        for address in frames:
            module, offset = (kernel if address >= 0xFFFF800000000000 else user).find(address)
            named.append((module or "?", offset))
        key = tuple(frame for frame in named if not GENERIC.match(frame[0]))[
            : arguments.frames
        ] or tuple(named[:3])
        entry = tables[table][key]
        entry[0] += size
        entry[1] += 1

    for line in sys.stdin:
        kind, _, rest = line.partition(",")
        kind = kind.strip()
        if kind == "Stack":
            if current is not None:
                fields = [field.strip() for field in rest.split(",")]
                if len(fields) >= 4 and fields[0] == current[2]:
                    current[3].append(int(fields[3], 16))
            continue
        finish()
        current = None
        if kind in ("I-DCStart", "I-Start"):
            fields = [field.strip() for field in rest.split(",")]
            match = PID.search(fields[1]) if len(fields) > 1 else None
            if match and len(fields) > 7:
                pid = int(match.group(1))
                name = fields[7].strip('"').rsplit("\\", 1)[-1]
                if pid == arguments.pid:
                    user.add(int(fields[2], 16), int(fields[3], 16), name)
                elif pid in (0, 4) and int(fields[2], 16) >= 0xFFFF800000000000:
                    kernel.add(int(fields[2], 16), int(fields[3], 16), name)
        elif kind in ("VirtualAlloc", "VirtualFree", "PageFault"):
            fields = [field.strip() for field in rest.split(",")]
            match = PID.search(fields[1]) if len(fields) > 1 else None
            if not match or int(match.group(1)) != arguments.pid:
                continue
            if kind == "PageFault":
                if len(fields) > 5 and fields[5] == "DemandZero":
                    current = ("first touched", 4096, fields[0], [])
            else:
                size = int(fields[3], 16) - int(fields[2], 16)
                flags = fields[4] if len(fields) > 4 else ""
                if kind == "VirtualAlloc" and "COMMIT" in flags:
                    current = ("committed", size, fields[0], [])
                elif kind == "VirtualFree":
                    current = ("given back", size, fields[0], [])
    finish()

    tops = {
        name: sorted(table.items(), key=lambda item: -item[1][0])[: arguments.top]
        for name, table in tables.items()
    }
    offsets = {
        offset
        for top in tops.values()
        for key, _ in top
        for module, offset in key
        if module.lower() == ours
    }
    names = symbolize(dll, offsets)
    for name, top in tops.items():
        total = sum(value[0] for value in tables[name].values())
        count = sum(value[1] for value in tables[name].values())
        print(f"== {name}: {total / 1048576:.1f} MB in {count} events")
        for key, (size, events) in top:
            frames = [
                names.get(offset, f"{module}+0x{offset:x}")
                if module.lower() == ours
                else f"{module}+0x{offset:x}"
                for module, offset in key
            ]
            print(f"{size / 1048576:8.1f} MB {events:7d}  " + " <- ".join(frames))
    return 0


if __name__ == "__main__":
    sys.exit(main())
