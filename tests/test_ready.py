"""fb2k-ready: what the audit needs, checked; idempotent; never a prompt for an administrator."""

import os
import shutil
import subprocess  # nosec B404  # a stand-in's result; PowerShell reading back paths
import sys
from pathlib import Path

import pytest

from fb2k_trace import ready


def repository(folder: Path) -> Path:
    """A checkout's parts ready looks at: FbTrace's sources and DLL, the recorder's files."""
    trace = folder / "analyze" / "FbTrace"
    built = trace / "bin" / "Release" / "net10.0"
    built.mkdir(parents=True)
    (trace / "Program.cs").write_text("// source")
    (trace / "FbTrace.csproj").write_text("<Project/>")
    (built / "FbTrace.dll").write_text("dll")
    record = folder / "record"
    record.mkdir()
    (record / "dev-setup.ps1").write_text("# setup")
    (record / "trace-task.ps1").write_bytes(b"line\r\n")
    (record / "fb2k-trace.wprp").write_text("<profile/>")
    return folder


def installed(program_data: Path, root: Path) -> None:
    """The recorder as dev-setup installs it (git's other line endings: still the same)."""
    folder = program_data / "fb2k-trace" / "trace"
    folder.mkdir(parents=True)
    (folder / "trace-task.ps1").write_bytes(b"line\n")
    for name in ("fb2k-trace.wprp", "dev-setup.ps1"):
        (folder / name).write_bytes((root / "record" / name).read_bytes())


@pytest.fixture
def task(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """schtasks answering with the code in the list (0: the task exists)."""
    answers = [0]

    def run(arguments: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        assert arguments[0] == "schtasks", f"nothing else may run without --fix: {arguments}"
        return subprocess.CompletedProcess(arguments, answers[0], "", "")

    monkeypatch.setattr(subprocess, "run", run)
    return answers


def test_ready_changes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, task: list[int]
) -> None:
    root = repository(tmp_path / "repo")
    monkeypatch.setenv("ProgramData", str(tmp_path / "data"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    (tmp_path / "local" / "fb2k-trace").mkdir(parents=True)
    installed(tmp_path / "data", root)
    sandbox = tmp_path / "x-dev" / "fb2k-helper" / "foobar2000.exe"
    sandbox.parent.mkdir(parents=True)
    sandbox.write_text("exe")
    before = {p: p.stat().st_mtime_ns for p in tmp_path.rglob("*") if p.is_file()}
    for _ in range(2):  # twice the same: idempotent
        done = ready.steps(root, False, sandbox)
        assert [step.state for step in done] == ["ok", "ok", "ok", "ok"]
        assert ready.exit_code(done) == 0
    assert {p: p.stat().st_mtime_ns for p in tmp_path.rglob("*") if p.is_file()} == before


def test_the_recorder_is_the_users_to_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, task: list[int]
) -> None:
    root = repository(tmp_path / "repo")
    monkeypatch.setenv("ProgramData", str(tmp_path / "data"))
    sandbox = tmp_path / "fb2k-helper" / "foobar2000.exe"
    sandbox.parent.mkdir()
    sandbox.write_text("exe")
    task[0] = 1  # no such task
    step = ready.recorder(root, sandbox)
    assert step.state == "user"
    assert (
        "dev-setup.ps1" in step.detail and "elevated" in step.detail and "-Sandbox" in step.detail
    )
    # No command at all for a sandbox the checks refuse, or none told.
    for refused in (None, tmp_path / "elsewhere" / "foobar2000.exe"):
        step = ready.recorder(root, refused)
        assert step.state == "user" and "dev-setup" not in step.detail
    # Installed, but another version: the user again (a pull changed the recorder).
    task[0] = 0
    installed(tmp_path / "data", root)
    assert ready.recorder(root, None).state == "ok"
    # Set up before setup left its copy (or by an older one): the user again.
    mark = tmp_path / "data" / "fb2k-trace" / "trace" / "dev-setup.ps1"
    mark.unlink()
    step = ready.recorder(root, sandbox)
    assert step.state == "user" and "dev-setup.ps1)" in step.detail
    (tmp_path / "data" / "fb2k-trace" / "trace" / "trace-task.ps1").write_text("other")
    step = ready.recorder(root, sandbox)
    assert step.state == "user"
    assert "trace-task.ps1" in step.detail and "-Sandbox" in step.detail


def test_fbtrace_stale_after_its_sources(tmp_path: Path) -> None:
    root = repository(tmp_path / "repo")
    assert ready.fbtrace(root, False).state == "ok"
    source = root / "analyze" / "FbTrace" / "Wakes.cs"
    source.write_text("// newer")
    dll = root / "analyze" / "FbTrace" / "bin" / "Release" / "net10.0" / "FbTrace.dll"
    os.utime(dll, (1, 1))
    step = ready.fbtrace(root, False)
    assert step.state == "stale"
    assert ready.exit_code([step]) == 2
    dll.unlink()
    assert ready.fbtrace(root, False).state == "missing"


def test_a_sandbox_only_where_the_safety_checks_reach(tmp_path: Path) -> None:
    assert ready.sandbox_step(None).state == "user"
    player = tmp_path / "foobar2000" / "foobar2000.exe"
    player.parent.mkdir()
    player.write_text("exe")
    step = ready.sandbox_step(player)
    assert step.state == "user" and "fb2k-helper" in step.detail
    assert ready.sandbox_step(tmp_path / "nothing" / "foobar2000.exe").state == "user"
    sandbox = tmp_path / "fb2k-probe" / "foobar2000.exe"
    sandbox.parent.mkdir()
    sandbox.write_text("exe")
    assert ready.sandbox_step(sandbox).state == "ok"


def test_outside_a_checkout_says_so() -> None:
    done = ready.steps(None, True, None)
    assert done[0].state == "user" and "clone" in done[0].detail


def test_the_requests_folder_is_made_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    assert ready.requests(False).state == "missing"
    assert not (tmp_path / "fb2k-trace").exists()  # a check changes nothing
    assert ready.requests(True).state == "fixed"
    assert ready.requests(True).state == "ok"


@pytest.mark.skipif(sys.platform != "win32", reason="PowerShell's own reading")
@pytest.mark.parametrize("shell", [s for s in ("powershell", "pwsh") if shutil.which(s)])
def test_no_path_is_code_in_the_printed_command(shell: str, tmp_path: Path) -> None:
    """Names Windows allows in a path, each read back by PowerShell as it was: text, never run."""
    made = tmp_path / "ran.txt"
    run = f"New-Item -Path '{made}'"
    names = [
        f"a$({run})b",
        "it's",
        f"x'; {run}; '",
        f"y\u2019; {run}; \u2018",
        "`$env:TEMP",
        "a b & c",
    ]
    literals = "\n".join(ready.literal(Path(name)) for name in names)
    script = tmp_path / "read.ps1"
    script.write_text(
        "[Console]::OutputEncoding = [Text.Encoding]::UTF8\n" + literals, encoding="utf-8-sig"
    )
    done = subprocess.run(  # nosec B603  # PowerShell on the script just written
        [shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)],
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert done.stdout.decode("utf-8").splitlines() == [str(Path(name)) for name in names]
    assert not made.exists()
