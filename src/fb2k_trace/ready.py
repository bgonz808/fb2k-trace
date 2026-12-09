r"""Ready to audit on this PC? What the skill needs, checked; what is missing, done or named.

Idempotent: run it before every audit. When everything is in place it changes nothing. With --fix it
does the missing steps that need no administrator (FbTrace built, or built again when its sources
are newer). The recorder needs an administrator once: when its task is missing, or the installed
copy is not this repository's (after a pull, say), the command is printed for the user to run in an
elevated PowerShell - this never asks for elevation itself.

    uv run fb2k-ready [--fix] [--sandbox <the sandbox's foobar2000.exe>]

Exit: 0 ready; 1 the user is needed (the command printed, or a sandbox); 2 --fix would finish it.
"""

import argparse
import os
import re
import shutil
import subprocess  # nosec B404  # fixed programs (schtasks, PowerShell on this checkout's script)
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

TASK = r"\foobar2000\fb2k-trace"
SANDBOX_FOLDERS = ("fb2k-helper", "fb2k-probe")  # (the folder names winreads.terminate accepts)
State = Literal["ok", "fixed", "missing", "stale", "user"]


@dataclass(frozen=True, kw_only=True)
class Step:
    """One thing the audit needs: its state, and what to do about it."""

    name: str
    state: State
    detail: str = ""

    @property
    def line(self) -> str:
        return f"{self.state:<8}{self.name}" + (f": {self.detail}" if self.detail else "")


def checkout() -> Path | None:
    """This repository's folder, when the package runs from it (an editable install); else none."""
    root = Path(__file__).resolve().parents[2]
    return root if (root / "record" / "dev-setup.ps1").is_file() else None


def powershell() -> str:
    """PowerShell 7 where there is one, else Windows PowerShell."""
    return shutil.which("pwsh") or shutil.which("powershell") or "powershell"


def fbtrace(root: Path, fix: bool) -> Step:
    """FbTrace built from these sources (its newest source no newer than the DLL)."""
    dll = root / "analyze" / "FbTrace" / "bin" / "Release" / "net10.0" / "FbTrace.dll"
    folder = root / "analyze" / "FbTrace"
    sources = [*folder.glob("*.cs"), *folder.glob("*.csproj")]
    built = dll.stat().st_mtime if dll.is_file() else 0.0
    if dll.is_file() and all(source.stat().st_mtime <= built for source in sources):
        return Step(name="FbTrace built", state="ok")
    state: State = "missing" if not dll.is_file() else "stale"
    if not fix:
        return Step(name="FbTrace built", state=state, detail="bootstrap.ps1 (or --fix)")
    script = root / "bootstrap.ps1"
    done = subprocess.run(  # nosec B603  # PowerShell on this checkout's own script
        [powershell(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)],
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode == 0 and dll.is_file():
        # (An unchanged build leaves the DLL's time: the newest source's would stay ahead of it.)
        os.utime(dll)
        return Step(name="FbTrace built", state="fixed", detail="built and tested (bootstrap.ps1)")
    tail = "\n".join((done.stdout + done.stderr).strip().splitlines()[-5:])
    return Step(
        name="FbTrace built",
        state=state,
        detail=f"bootstrap.ps1 failed ({done.returncode}):\n{tail}",
    )


def same_text(one: Path, other: Path) -> bool:
    """The same text whatever line endings git wrote."""
    return one.read_bytes().replace(b"\r\n", b"\n") == other.read_bytes().replace(b"\r\n", b"\n")


def literal(path: Path) -> str:
    """A path as a PowerShell literal: nothing in it is read as code, in the user's elevated window.

    (Single quotes end one, doubled they do not; PowerShell takes the typographic ones as quotes
    too.)"""
    return "'" + re.sub("(['\u2018\u2019\u201a\u201b])", r"\1\1", str(path)) + "'"


def requests(fix: bool) -> Step:
    """The user's own folder for trace requests (and FbTrace's symbols): never made elevated."""
    name = "the folder for trace requests"
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        return Step(name=name, state="user", detail="LOCALAPPDATA is not set")
    folder = Path(local) / "fb2k-trace"
    if folder.is_dir():
        return Step(name=name, state="ok")
    if not fix:
        return Step(name=name, state="missing", detail=f"{folder} (--fix)")
    folder.mkdir()
    return Step(name=name, state="fixed", detail=str(folder))


def recorder(root: Path, sandbox: Path | None) -> Step:
    """The trace task installed, and its script and profile this repository's."""
    if sandbox is not None and sandbox_step(sandbox).state == "ok":
        shell = "pwsh" if shutil.which("pwsh") else "powershell"
        ask = (
            "the user runs this once, in an elevated PowerShell:\n"
            f"    {shell} -NoProfile -ExecutionPolicy Bypass"
            f" -File {literal(root / 'record' / 'dev-setup.ps1')} -Sandbox {literal(sandbox)}"
        )
    else:
        ask = "first the component's sandbox (--sandbox, below); this then gives the command"
    query = subprocess.run(  # nosec B603 B607  # Windows' own schtasks, a fixed task name
        ["schtasks", "/query", "/tn", TASK], capture_output=True, check=False
    )
    installed = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "fb2k-trace" / "trace"
    files = ("trace-task.ps1", "fb2k-trace.wprp", "dev-setup.ps1")
    if query.returncode != 0 or not (installed / "trace-task.ps1").is_file():
        return Step(name=f"the recorder ({TASK})", state="user", detail=f"not installed: {ask}")
    older = [
        name
        for name in files
        if not (installed / name).is_file()
        or not same_text(installed / name, root / "record" / name)
    ]
    if older:
        return Step(
            name=f"the recorder ({TASK})",
            state="user",
            detail=f"set up by another version ({', '.join(older)}): {ask}",
        )
    return Step(name=f"the recorder ({TASK})", state="ok")


def sandbox_step(sandbox: Path | None) -> Step:
    """The component's sandbox: a foobar2000.exe in a folder the safety checks accept."""
    name = "the component's sandbox"
    if sandbox is None:
        return Step(
            name=name, state="user", detail="its path with --sandbox (the skill, 0b: item 1)"
        )
    if not sandbox.is_file() or sandbox.name.lower() != "foobar2000.exe":
        return Step(name=name, state="user", detail=f"no foobar2000.exe at {sandbox}")
    if sandbox.parent.name.lower() not in SANDBOX_FOLDERS:
        folders = " or ".join(SANDBOX_FOLDERS)
        return Step(
            name=name,
            state="user",
            detail=f"{sandbox.parent} must be named {folders}: terminate and the fault watch "
            "refuse any other (so the user's own player is never reached)",
        )
    return Step(name=name, state="ok")


def steps(root: Path | None, fix: bool, sandbox: Path | None) -> list[Step]:
    if root is None:
        return [
            Step(
                name="fb2k-trace's checkout",
                state="user",
                detail="run from a clone of the repository (uv sync there): FbTrace and the "
                "recorder are built and set up from it",
            ),
            sandbox_step(sandbox),
        ]
    return [fbtrace(root, fix), requests(fix), recorder(root, sandbox), sandbox_step(sandbox)]


def exit_code(done: Sequence[Step]) -> int:
    if any(step.state == "user" for step in done):
        return 1
    if any(step.state in ("missing", "stale") for step in done):
        return 2
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--fix", action="store_true", help="do the steps that need no administrator"
    )
    parser.add_argument("--sandbox", type=Path, help="the sandbox's foobar2000.exe")
    arguments = parser.parse_args()
    sandbox = None if arguments.sandbox is None else arguments.sandbox.absolute()
    done = steps(checkout(), arguments.fix, sandbox)
    for step in done:
        print(step.line)
    code = exit_code(done)
    print({0: "Ready.", 1: "The user is needed.", 2: "Run again with --fix."}[code])
    sys.exit(code)


if __name__ == "__main__":
    main()
