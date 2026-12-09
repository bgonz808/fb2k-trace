"""dev-setup.ps1's folder for the script the task runs as SYSTEM: made with its rights at once, and
never one that something else made. The function itself, run in both PowerShells, unelevated."""

import re
import shutil
import subprocess  # nosec B404  # PowerShell on this repository's own scripts
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows' own calls")

RECORD = Path(__file__).resolve().parents[1] / "record"
SHELLS = [shell for shell in ("powershell", "pwsh") if shutil.which(shell)]
# The script's own start (its module path) and the function out of it - the rest needs an
# administrator - then the case.
LOAD = r"""
param([string]$setup, [string]$folder)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -eq 'Desktop') {
  # Started from PowerShell 7, Windows PowerShell inherits 7's module path and cannot load its own
  # modules: use the machine's own path.
  $env:PSModulePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
}
$errors = $null
$tree = [System.Management.Automation.Language.Parser]::ParseFile($setup, [ref]$null, [ref]$errors)
if ($errors) { throw "dev-setup.ps1 does not parse: $errors" }
$wanted = [System.Management.Automation.Language.FunctionDefinitionAst]
$function = $tree.Find({ $args[0] -is $wanted -and $args[0].Name -eq 'Set-SecuredFolder' }, $true)
. ([scriptblock]::Create($function.Extent.Text))
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$sddl = "O:$($me.User.Value)D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;$($me.User.Value))"
"""


def run(shell: str, folder: Path, case: str, tmp_path: Path) -> subprocess.CompletedProcess[str]:
    script = tmp_path / "case.ps1"
    script.write_text(LOAD + case, encoding="utf-8")
    return subprocess.run(  # nosec B603  # PowerShell on the script just written
        [shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)]
        + [str(RECORD / "dev-setup.ps1"), str(folder)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


@pytest.mark.parametrize("shell", SHELLS)
def test_a_new_folder_has_only_its_own_rights(shell: str, tmp_path: Path) -> None:
    folder = tmp_path / "secured"
    done = run(
        shell,
        folder,
        "Set-SecuredFolder $folder $sddl @($me.Owner.Value, $me.User.Value)\n"
        "$acl = Get-Acl -LiteralPath $folder\n"
        '"$($acl.AreAccessRulesProtected) $(@($acl.Access).Count) '
        '$(@($acl.Access | Where-Object IsInherited).Count)"\n',
        tmp_path,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.split() == ["True", "2", "0"]  # its two rules; none of its parent's


@pytest.mark.parametrize("shell", SHELLS)
def test_a_folder_something_else_made_is_refused(shell: str, tmp_path: Path) -> None:
    folder = tmp_path / "planted"
    folder.mkdir()
    # (Trusted owners only: nobody's - so whoever runs this test is "something else".)
    case = "Set-SecuredFolder $folder $sddl @('S-1-5-80-0')\n'secured'\n"
    done = run(shell, folder, case, tmp_path)
    assert done.returncode != 0
    assert "secured" not in done.stdout.split()
    assert "something else made it" in " ".join(done.stderr.split())


@pytest.mark.parametrize("shell", SHELLS)
def test_a_junction_is_refused(shell: str, tmp_path: Path) -> None:
    target = tmp_path / "elsewhere"
    target.mkdir()
    folder = tmp_path / "link"
    case = (
        f"New-Item -ItemType Junction -Path $folder -Target '{target}' | Out-Null\n"
        "Set-SecuredFolder $folder $sddl @($me.Owner.Value, $me.User.Value)\n'secured'\n"
    )
    done = run(shell, folder, case, tmp_path)
    assert done.returncode != 0
    assert "secured" not in done.stdout.split()


def test_the_elevated_script_names_no_component_and_leaves_the_profile_alone() -> None:
    text = (RECORD / "dev-setup.ps1").read_text(encoding="utf-8")
    assert "foo_out_chromecast" not in text
    uses = [line for line in text.splitlines() if "$env:LOCALAPPDATA" in line]
    assert len(uses) == 1 and uses[0].startswith("$request = ")  # (only told to the task)


def test_nobody_else_may_write_or_redirect_the_folders() -> None:
    """Every right given to other than administrators and SYSTEM, against all that change anything.

    WriteAttributes among them: alone it can make an empty folder a link, and the task, as SYSTEM,
    would write wherever that leads (given by a wrong digit for an hour, 2026-12-09)."""
    changing = {
        "write or add files": 0x2,
        "append or add folders": 0x4,
        "write extended attributes": 0x10,
        "delete children": 0x40,
        "write attributes": 0x100,
        "change rights": 0x40000,
        "take ownership": 0x80000,
        "generic": 0xF0000000,
    }
    text = (RECORD / "dev-setup.ps1").read_text(encoding="utf-8")
    uses = [line for line in text.splitlines() if line.startswith("Set-SecuredFolder $")]
    assert [line.split()[1] for line in uses] == ["$base", "$root", "$out"]
    for line in uses:
        granted = re.findall(r"\(A;[A-Z]*;(\w+);;;([^)]+)\)", line)
        assert granted and all(right.startswith("0x") for right, _ in granted), line
        for right, who in granted:
            found = [name for name, bit in changing.items() if int(right, 16) & bit]
            assert not found, f"{line.split()[1]}: {who} may {', '.join(found)}"
