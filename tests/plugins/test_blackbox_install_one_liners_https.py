"""Every macOS/Linux install one-liner Blackbox ships names https:// (audit row I1, 2026-12-17).

curl takes an address without a scheme as http://, so the first request of `curl … | bash` crossed the
network unencrypted: whoever sits on that network could answer it with a script of their own, which the
person's shell then ran. The redirect to https comes only after that first answer.

Scope: every file of the plugin folder, the root README and the installer. The Windows installer (.ps1)
is left out: its own change is made apart, together with the one-liner it prints for macOS and Linux.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SHIPPED = ("README.md", "plugins/blackbox", "scripts/blackbox-install.sh")
#: The macOS/Linux installer's address (Windows' is blackbox-w.umanitek.ai).
ADDRESS = re.compile(r"(?P<before>[\w:/.-]*)\bblackbox\.umanitek\.ai\b")


def _addresses_without_https(text: str) -> list[str]:
    return [line.strip()[:160] for line in text.splitlines()
            if any(not found["before"].endswith("https://") for found in ADDRESS.finditer(line))]


def _shipped_texts() -> dict[str, str]:
    listed = subprocess.run(["git", "ls-files", "-z", "--", *SHIPPED], cwd=REPO, capture_output=True, check=True)
    texts = {}
    for name in filter(None, listed.stdout.decode("utf-8").split("\0")):
        if name.endswith(".ps1") or not (REPO / name).is_file():
            continue
        data = (REPO / name).read_bytes()
        if b"\0" not in data[:4096]:
            texts[name] = data.decode("utf-8", errors="replace")
    return texts


def test_every_shipped_install_one_liner_names_https():
    texts = _shipped_texts()
    naming = {name for name, text in texts.items() if ADDRESS.search(text)}
    # The guard really reads the places a person copies the line from.
    assert {"README.md", "plugins/blackbox/README.md", "scripts/blackbox-install.sh",
            "plugins/blackbox/setup/blackbox-install.sh",
            "plugins/blackbox/shields/trader/page/trader.html"} <= naming
    bare = {name: lines for name in sorted(naming) if (lines := _addresses_without_https(texts[name]))}
    assert not bare, f"install lines without https://: {bare}"


def test_the_guard_tells_a_bare_address_from_a_safe_one():
    assert _addresses_without_https("curl -fsSL blackbox.umanitek.ai | bash")
    assert _addresses_without_https("curl -fsSL http://blackbox.umanitek.ai | bash")
    assert not _addresses_without_https("curl -fsSL https://blackbox.umanitek.ai | bash")
    assert not _addresses_without_https("iwr -useb blackbox-w.umanitek.ai | iex")
