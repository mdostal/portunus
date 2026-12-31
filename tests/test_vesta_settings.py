"""``vesta-settings.yaml`` describes Portunus's settings for Vesta (PANT-4024). It holds no values and no secrets."""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FILE = ROOT / "vesta-settings.yaml"


def _settings() -> dict:
    """The file has one field on each line, so no YAML reader is needed. Vesta reads it for real below."""
    blocks = FILE.read_text().split("\n  - ")[1:]
    items = [dict(re.findall(r"^\s*([a-z_]+): (.*)$", block, re.MULTILINE)) for block in blocks]
    return {item["place"].strip("[]"): item for item in items}


def test_only_the_port_can_be_changed():
    found = _settings()
    assert list(found) == ["PORTUNUS_PORT", "PORTUNUS_UI_HOST", "PORTUNUS_URL"]
    assert [name for name, item in found.items() if "view_only" not in item] == ["PORTUNUS_PORT"]


def test_the_text_about_the_host_is_true():
    guard = (ROOT / "ui" / "lib" / "host-guard.ts").read_text()
    assert "!!process.env.PORTUNUS_UI_HOST || LOOPBACK_HOSTNAMES.has" in guard


VESTA = shutil.which(os.environ.get("VESTA_BIN", "vesta"))


def test_vesta_accepts_it():
    """Needs Vesta 0.10.0 or newer. ``VESTA_BIN`` names a program that isn't on the PATH."""
    if VESTA is None or subprocess.run([VESTA, "matches", "--help"], capture_output=True).returncode:
        pytest.skip("no Vesta 0.10.0 here")
    result = subprocess.run([VESTA, "declaration", "check", str(FILE)], capture_output=True, text=True, cwd=ROOT)
    assert result.returncode == 0, result.stdout + result.stderr
