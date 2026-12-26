"""The person is told which outside services Blackbox's DKG node contacts (BB-303: a network capture found npm's registry
and three Base blockchain services that no page named).

Contract: every blockchain service (``rpcUrl``, ``rpcUrls``) an installer writes into the node's settings, and npm's
registry, which the node asks for its versions by itself, is named by host on each page that says what leaves the
machine. So a service added to or changed in an installer fails here until those pages say so.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PLUGIN = ROOT / "plugins" / "blackbox"
INSTALLERS = [PLUGIN / "setup" / "blackbox-install.sh", PLUGIN / "setup" / "blackbox-install.ps1"]
PAGES = [ROOT / "README.md", PLUGIN / "README.md", PLUGIN / "docs" / "THREAT_MODEL.md", PLUGIN / "docs" / "sdk" / "security.md"]
#: The node's own: no installer sets it, and the node asks it with auto-update off too.
NPM_REGISTRY = "registry.npmjs.org"
RPC_SETTING = re.compile(r'"rpcUrls?":\s*(\[[^\]]*\]|"[^"]*")')


def _chain_hosts(installer: Path) -> set[str]:
    settings = RPC_SETTING.findall(installer.read_text(encoding="utf-8"))
    return {host for value in settings for host in re.findall(r"https?://([^/\"]+)", value)}


@pytest.mark.parametrize("page", PAGES, ids=lambda page: page.relative_to(ROOT).as_posix())
def test_every_outside_service_the_node_is_set_to_use_is_named(page: Path):
    hosts = {installer.name: _chain_hosts(installer) for installer in INSTALLERS}
    assert all(hosts.values()), f"no blockchain service found in an installer: {hosts}"
    text = page.read_text(encoding="utf-8")
    missing = sorted(host for host in set().union(*hosts.values()) | {NPM_REGISTRY} if f"`{host}`" not in text)
    assert missing == [], f"{page.name} does not name {missing}"
