"""The commands start and explain themselves (census and ms_modules read a live process through
Windows' own calls - their measuring is checked by running them, not here)."""

import subprocess  # nosec B404 - runs this package's own modules
import sys

import pytest


@pytest.mark.parametrize(
    "module", ["fb2k_trace.census", "fb2k_trace.ms_modules", "fb2k_trace.trace_stacks"]
)
def test_each_command_answers_help(module: str) -> None:
    done = subprocess.run(  # nosec B603 - this interpreter, our own module, fixed arguments
        [sys.executable, "-m", module, "--help"], capture_output=True, text=True, check=False
    )
    assert done.returncode == 0
    assert "usage:" in done.stdout
