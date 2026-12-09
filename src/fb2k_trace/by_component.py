"""A process's threads by the component they belong to: what each component's threads
cost over the sampling window - context switches, cycles, user and kernel time a second.

Which component is under scrutiny - "ours" - is told by scrutinize(name, also): its threads
named after it, its DLL, and any other modules that are its (foo_out_chromecast: its
visualizers' copies). Told nothing, no thread is ours (foobar2000 alone). Used by a
component's own tools (foo_out_chromecast's foc_perf.py: its "threads", and every state's line
of its "audit"). Reads
thread_readout.py's readout (threads.ps1's text). A thread belongs to, in this order: the
component its name says (the component under scrutiny names its threads after itself:
"foo_out_chromecast: ..."); the module it started
in, unless that is only the C runtime's or the system's thread start; its root - the frame
nearest its start that is a component's (the readout walks the whole stack); the first module that
is not the system's on the stack it waits in. What is left is "(thread pool, idle)" - a pool thread
between two pieces of work, whose owner cannot be told from outside - or "(system)".
A stack is one look at the end of the window: a pool thread counts for whoever it last
worked for, so small figures there are rough.
"""

import re
from collections.abc import Iterable, Sequence
from typing import TypedDict

LINE = re.compile(
    r"^\s*(?P<tid>\d+)\s+(?P<switches>[\d.]+)/s\s+(?P<cycles>[\d.]+) Mcyc/s"
    r" user\s+(?P<user>[\d.]+) kernel\s+(?P<kernel>[\d.]+) ms/s"
    r" pri\s+(?P<priority>-?\d+) \[(?P<name>[^\]]*)\] start (?P<start>\S+)"
    r" \| waits in ?(?P<stack>.*?)(?: \| root ?(?P<root>\S*))?$"
)


class Thread(TypedDict):
    """A thread of a readout (read)."""

    switches: float
    cycles: float
    user: float
    kernel: float
    tid: int
    name: str
    start: str
    stack: str
    owner: str


class Figures(TypedDict):
    """A component's threads, summed (sums)."""

    threads: int
    switches: float
    cycles: float
    user: float
    kernel: float


# Where a thread only begins or waits: says nothing of whose it is.
SYSTEM = {
    "ntdll.dll",
    "kernel32.dll",
    "kernelbase.dll",
    "ucrtbase.dll",
    "msvcrt.dll",
    "win32u.dll",
    "user32.dll",
    "combase.dll",
    "rpcrt4.dll",
    "msvcp140.dll",
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "sechost.dll",
    "gdi32.dll",
    "gdi32full.dll",
    "ole32.dll",
    "shcore.dll",
    "mswsock.dll",
    "ws2_32.dll",
    "advapi32.dll",
    "crypt32.dll",
    "wow64.dll",
    "wow64cpu.dll",
    "wow64win.dll",
}
# Modules that are one thing under several names.
SAME = [
    (
        re.compile(r"^(igd|igc|nvwgf|nvoglv|nvldumd|nvcuda|atidx|aticf|amdxx|amdxc).*\.dll$"),
        "(graphics driver)",
    ),
    (
        re.compile(r"^(d3d\d+|dxgi|d2d1|dwrite|dcomp|dwmapi|d3d10warp|opengl32|dxcore).*\.dll$"),
        "(Direct3D / graphics)",
    ),
    (
        re.compile(
            r"^(mf|mfplat|mfreadwrite|mfcore|rtworkq|mfx_|libmfx|msmpeg|mfh264|windows\.media).*"
        ),
        "(Media Foundation)",
    ),
    (re.compile(r"^(audioses|mmdevapi|avrt|audioeng|wdmaud).*\.dll$"), "(Windows audio)"),
    (
        re.compile(r"^(dnsapi|mdnsnsp|winhttp|wininet|urlmon|iphlpapi|schannel|ncrypt).*\.dll$"),
        "(Windows network)",
    ),
]


# The component under scrutiny (scrutinize): its name, and its modules' patterns with what they are.
OURS = ""
OUR_MODULES: list[tuple[re.Pattern[str], str]] = []


def scrutinize(name: str, also: Sequence[tuple[str, str]] = ()) -> None:
    """The component under scrutiny: `name` (its threads named after it, its DLL `name`.dll), and
    `also` - other modules that are its, as (pattern, what) - e.g. foo_out_chromecast's
    (r"^foc-vis-copy-.*\\.dll$", "foo_out_chromecast (a visualizer's copy)").
    An empty name: none."""
    global OURS
    OURS = name
    OUR_MODULES.clear()
    if name:
        OUR_MODULES.extend((re.compile(pattern), what) for pattern, what in also)
        OUR_MODULES.append((re.compile(rf"^{re.escape(name.lower())}\.dll$"), name))


def module_of(where: str) -> str:
    return where.split("+")[0].split("!")[0].lower()


def named(module: str) -> str:
    for pattern, name in [*OUR_MODULES, *SAME]:
        if pattern.match(module):
            return name
    return module


def owner_of(name: str, start: str, stack: str, root: str = "") -> str:
    if OURS and name.startswith(OURS):
        return OURS
    # A thread a component started itself is that component's, whatever it calls into
    # (and however far its stack could be walked); only a thread started by the system
    # or a runtime is placed by its root.
    start_module = module_of(start)
    if start_module not in SYSTEM and not start_module.startswith("0x") and start_module != "?":
        return named(start_module)
    if root:
        return named(module_of(root))
    frames = [module_of(frame) for frame in stack.split(" < ") if frame.strip()]
    for module in frames:
        if module not in SYSTEM and not module.startswith("0x"):
            return named(module)
    if start_module == "ntdll.dll":
        return "(thread pool, idle)"
    if start_module == "ucrtbase.dll" or start_module == "msvcrt.dll":
        return "(a component's own thread, waiting in the system)"
    return "(system)"


def read(lines: Iterable[str]) -> list[Thread]:
    """[{owner, tid, switches, cycles, user, kernel, name, start, stack}] of a readout."""
    threads: list[Thread] = []
    for line in lines:
        found = LINE.match(line.rstrip("\r\n"))
        if not found:
            continue
        stack = found["stack"].strip()
        thread: Thread = {
            "switches": float(found["switches"]),
            "cycles": float(found["cycles"]),
            "user": float(found["user"]),
            "kernel": float(found["kernel"]),
            "tid": int(found["tid"]),
            "name": found["name"],
            "start": found["start"],
            "stack": stack,
            "owner": owner_of(found["name"], found["start"], stack, found["root"] or ""),
        }
        threads.append(thread)
    return threads


def sums(threads: Iterable[Thread]) -> dict[str, Figures]:
    """{owner: {threads, switches, cycles, user, kernel}}."""
    owners: dict[str, Figures] = {}
    for thread in threads:
        owner = owners.setdefault(
            thread["owner"],
            {"threads": 0, "switches": 0.0, "cycles": 0.0, "user": 0.0, "kernel": 0.0},
        )
        owner["threads"] += 1
        for key in ("switches", "cycles", "user", "kernel"):
            owner[key] += thread[key]
    return owners


def is_ours(owner: str) -> bool:
    return bool(OURS) and owner.startswith(OURS)


def table(threads: Sequence[Thread], every_thread: bool = False) -> str:
    owners = sums(threads)
    out = [
        f"{'component':<52} {'threads':>7} {'switches/s':>11} {'Mcycles/s':>10} "
        f"{'user ms/s':>10} {'kernel ms/s':>12}"
    ]
    for owner, figures in sorted(
        owners.items(), key=lambda item: (-item[1]["cycles"], -item[1]["switches"])
    ):
        out.append(
            f"{owner:<52} {figures['threads']:>7} {figures['switches']:>11.1f} "
            f"{figures['cycles']:>10.2f} {figures['user']:>10.1f} {figures['kernel']:>12.1f}"
        )
        if every_thread:
            for thread in sorted(
                (t for t in threads if t["owner"] == owner), key=lambda t: -t["cycles"]
            ):
                if thread["switches"] < 0.05 and thread["cycles"] < 0.005:
                    continue
                label = thread["name"] or thread["start"]
                out.append(
                    f"    {thread['tid']:>6} {label[:44]:<44} {thread['switches']:>9.1f} "
                    f"{thread['cycles']:>10.2f}   waits in {thread['stack'][:90]}"
                )
    total = {
        key: sum(figures[key] for figures in owners.values())
        for key in ("threads", "switches", "cycles", "user", "kernel")
    }
    out.append(
        f"{'all':<52} {total['threads']:>7} {total['switches']:>11.1f} {total['cycles']:>10.2f} "
        f"{total['user']:>10.1f} {total['kernel']:>12.1f}"
    )
    return "\n".join(out)
