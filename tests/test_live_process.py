"""census on a real process - this test run itself: it reads a live process
through Windows' own calls, so the honest test is one (read-only: they never touch it)."""

import json
import os
import sys
from pathlib import Path

import pytest

from fb2k_trace import census

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows' own calls")


def test_census_of_this_process(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    figures = tmp_path / "census.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "fb2k-census",
            "--pid",
            str(os.getpid()),
            "--seconds",
            "0.3",
            "--handles",
            "--json",
            str(figures),
        ],
    )
    census.main()
    out = capsys.readouterr().out
    assert f"== pid {os.getpid()}" in out
    assert "threads" in out and "handles" in out
    written = json.loads(figures.read_text(encoding="utf-8"))
    assert written  # the figures as JSON too
