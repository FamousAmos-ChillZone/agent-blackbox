"""Linux's system protection helper (``helper/src/platform/linux/install.rs`` writes these): its
root-only folder, its program, its systemd unit, its public receipt, and the person's key folder
(``~/.config/blackbox/helper``, fixed: :func:`user_key_folder`)."""

from __future__ import annotations

import os
from pathlib import Path

HOME = Path("/var/lib/blackbox/netd")
BINARY = Path("/usr/local/libexec/blackbox/blackbox-netd")
#: The systemd unit's name (what ``systemctl`` takes).
LABEL = "blackbox-netd.service"
#: The service definition the helper's own install writes (a systemd unit).
SERVICE = Path("/etc/systemd/system") / LABEL
SERVICE_KIND = "systemd service"
#: How a person installs it here (KI-661: the macOS advice named a companion app Linux does not have).
INSTALL_HOW = ("Install it by running Blackbox's installer again with --system-protection "
               "(sudo asks for your password once).")
#: ``sha256 <hex>`` of the installed program, 0644, readable without root.
RECEIPT = Path("/var/lib/blackbox/netd-installed")


#: The key's file name (``system_helper.KEY_FILE_NAME``; spelled here too: the package entry imports
#: this module first).
_KEY_FILE = "plan.key"


def user_key_folder() -> Path:
    """The person's folder holding the key that signs the helper's plans and checks its reports:
    ``~/.config/blackbox/helper``, ONE fixed place the installer and the dashboard agree on, whatever
    ``XDG_CONFIG_HOME`` says (BB-LINUX-094). WHY fixed: the installer wrote the key under the value of
    the moment, and a dashboard started after the person moved ``XDG_CONFIG_HOME`` looked in the new
    folder, found no key and served the helper unsigned plans, which it rightly ignored: every agent
    started with no network. A machine installed while ``XDG_CONFIG_HOME`` was set keeps its key in
    that folder: it is read there while the fixed folder holds none (the installer moves it at its next
    run)."""
    fixed = Path.home() / ".config" / "blackbox" / "helper"
    if (fixed / _KEY_FILE).exists():
        return fixed
    config = os.environ.get("XDG_CONFIG_HOME", "").strip()
    legacy = Path(config) / "blackbox" / "helper" if config.startswith("/") else fixed
    return legacy if (legacy / _KEY_FILE).exists() else fixed


def user_key_folders() -> tuple[Path, ...]:
    """Every folder a plan key may be read from (:func:`user_key_folder` picks among them): the fixed
    one, and the one ``XDG_CONFIG_HOME`` names in THIS process's environment. WHY both (review residual
    on 055fcebb0a): the hooks work this out in the hook's environment, whose ``XDG_CONFIG_HOME`` can
    differ from the dashboard's; every one is a protected place, so no agent plants or removes a key."""
    fixed = Path.home() / ".config" / "blackbox" / "helper"
    config = os.environ.get("XDG_CONFIG_HOME", "").strip()
    moved = Path(config) / "blackbox" / "helper" if config.startswith("/") else fixed
    return tuple(dict.fromkeys((fixed, moved)))
