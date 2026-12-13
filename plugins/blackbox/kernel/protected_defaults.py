"""The protected paths Blackbox starts with: high-signal credential stores and Blackbox's own files.

Applied only when the config's ``protected_paths`` key is absent (or malformed); an explicit list,
an empty one included, wins (:mod:`.config`). Split from :mod:`.config` to keep it under the size
alarm; :mod:`.config` re-exports :data:`DEFAULT_PROTECTED_PATHS`.

Usage::

    default_protected_paths()   # the generic list + Blackbox's own folders in THIS install's homes
"""

from __future__ import annotations

import fnmatch
import sys
from pathlib import Path

from . import constants

#: Sensible out-of-the-box protected paths — high-signal credential stores an agent rarely has a
#: legitimate reason to read. Applied only when the config key is absent; an explicit (even empty) list wins.
DEFAULT_PROTECTED_PATHS: tuple[str, ...] = (
    "~/.ssh/*",          # SSH private keys
    ".env",              # environment files (any directory)
    ".env.*",            # env variants (.env.local, .env.production, ...)
    "*.pem",             # PEM-encoded keys / certificates
    "*.key",             # private key files
    "*.p12",             # PKCS#12 / PFX keystores
    "~/.aws/credentials",  # cloud credential store
)


#: The home-anchored secrets EVERY agent sandbox closes to reads and writes, whatever File Shield's
#: list says (owner decision D-3, 2026-12-03; FIX-0621): the standard SSH private key names and the AWS
#: credentials file. WHY these and not the whole default list: inside the sandbox ``ssh`` / ``git``
#: still authenticate through the person's ssh-agent (its socket, not the key file), and a project's
#: own ``.env`` and test keys stay readable to its dev server and tests — the hooks still refuse an
#: agent's own read of those. This closes a read the hooks can not see: a path computed while the
#: command runs (``cat "$(…)"``, a decoded name), which only the kernel sees resolved (EF-045).
SANDBOX_CLOSED_SECRETS: tuple[str, ...] = ("~/.ssh/identity", "~/.aws/credentials", "~/.ssh/*.pem", "~/.ssh/*.key", "~/.ssh/*_rsa",
                                          "~/.ssh/*_ed25519", "~/.ssh/*_ecdsa", "~/.ssh/*_dsa", "~/.ssh/*_ed25519_sk", "~/.ssh/*_ecdsa_sk")
#: The files in ``~/.ssh`` ssh needs to READ that hold no private key (everything else there is closed).
SSH_OPEN_NAMES: tuple[str, ...] = ("config", "known_hosts*", "*.pub", "authorized_keys*", "environment", "rc")


#: The keychain's search list and default and login keychains, and its ``defaults`` domain (DOM-007 N8.2):
#: an agent that changes them makes the person's apps save every NEW password in a keychain it chose.
#: Closed to WRITES by every route (reads stay open: tools read the search list), by BOTH layers from
#: these two names (LES-137): the sandbox refuses writes to the file, the hook judgement refuses a
#: write to the file by any tool and ``defaults write`` / ``import`` / ``delete`` / ``rename`` of the
#: domain (``detection/paths/keychain.py``).
KEYCHAIN_SETTINGS_FILE = "~/Library/Preferences/com.apple.security.plist"
KEYCHAIN_SETTINGS_DOMAIN = "com.apple.security"


#: macOS's private app stores EVERY agent sandbox closes to reads and writes, whatever File Shield's
#: list says: the privacy databases (TCC: the person's and the system's) and the stores Full Disk
#: Access opens — Mail, Messages, Safari and its cookies, Contacts, Calendars, Notes, Reminders,
#: Voice Memos, call history and FaceTime, Home, Find My, the Internet Accounts and iMessage identity
#: databases, usage history (Knowledge, Biome, Suggestions), Maps and the iPhone and iPad backups
#: (every Photos library is closed by name, :data:`MACOS_PRIVATE_STORE_NAMES`). WHY: an agent
#: started from a terminal that holds Full Disk Access inherits it, and a coding agent has no work
#: in any of these (security finding 2026-12-12-macos-the-agent-sandbox-does-not-close-t, review
#: BB-PENDING-2a6848). Seatbelt refuses them whatever the terminal's grants, a store not made yet
#: included. ``~/``-anchored or absolute.
#:
#: Left out on purpose, and why:
#:
#: * the keychain files (``~/Library/Keychains``): the Security framework reads them in the agent's
#:   own process, so closing them would break every keychain sign-in (the keychain is its own
#:   permission row);
#: * iCloud Drive (``~/Library/Mobile Documents``), ``~/Desktop``, ``~/Documents`` and ``~/Downloads``: the person's
#:   own files, where agents are asked to work — File Shield's list closes what the person names;
#: * the Spotlight index (``~/Library/Metadata``) and screen capture: rows of their own on the
#:   coverage map, not stores to close by path;
#: * ``~/Library/Preferences`` and ``~/Library/Application Support`` as a whole: the agents' own
#:   tools keep their settings there (the login-window and login-items preferences are closed as
#:   startup places);
#: * Music, TV and Podcasts libraries: media the person chose to keep, not messages or records
#:   about them.
#:
#: The ONE list (LES-137): the sandbox renders it; the hook layer may read it.
MACOS_PRIVATE_STORES: tuple[str, ...] = (
    "~/Library/Application Support/com.apple.TCC", "/Library/Application Support/com.apple.TCC",
    # macOS 27 moved the person's TCC.db here (measured on 27.2.1: the folder above no longer exists).
    "/private/var/containers/Data/ProtectedSystem",
    "~/Library/Mail", "~/Library/Containers/com.apple.mail",
    "~/Library/Messages", "~/Library/Containers/com.apple.MobileSMS", "~/Library/IdentityServices",
    "~/Library/Safari", "~/Library/Containers/com.apple.Safari", "~/Library/Cookies",
    "~/Library/Application Support/AddressBook",
    "~/Library/Calendars", "~/Library/Group Containers/group.com.apple.calendar",
    "~/Library/Group Containers/group.com.apple.notes", "~/Library/Containers/com.apple.Notes",
    "~/Library/Group Containers/group.com.apple.reminders",
    "~/Library/Group Containers/group.com.apple.VoiceMemos.shared",
    "~/Library/Application Support/CallHistoryDB", "~/Library/Application Support/FaceTime",
    "~/Library/HomeKit", "~/Library/Accounts",
    "~/Library/Caches/com.apple.findmy.fmipcore", "~/Library/Containers/com.apple.findmy",
    "~/Library/Application Support/Knowledge", "~/Library/Biome", "~/Library/Suggestions",
    "~/Library/Containers/com.apple.Maps",
    "~/Library/Application Support/MobileSync/Backup",
)
#: Store folder NAMES closed wherever they are, everything inside included: every Photos library, on
#: any disk and under any name (``~/Pictures/Photos Library.photoslibrary`` is only the default).
MACOS_PRIVATE_STORE_NAMES: tuple[str, ...] = ("*.photoslibrary",)


def sandbox_closed_stores(system: str = "") -> tuple[str, ...]:
    """:data:`MACOS_PRIVATE_STORES` on macOS (*system* defaults to this machine's ``sys.platform``),
    ``()`` elsewhere."""
    return MACOS_PRIVATE_STORES if (system or sys.platform) == "darwin" else ()


def sandbox_closed_store_names(system: str = "") -> tuple[str, ...]:
    """:data:`MACOS_PRIVATE_STORE_NAMES` on macOS (*system* as in :func:`sandbox_closed_stores`), ``()`` elsewhere."""
    return MACOS_PRIVATE_STORE_NAMES if (system or sys.platform) == "darwin" else ()


def sandbox_closed_secrets(home: str = "") -> tuple[str, ...]:
    """:data:`SANDBOX_CLOSED_SECRETS` plus every file already in ``~/.ssh`` that is not one of
    :data:`SSH_OPEN_NAMES` — a key under any name (``~/.ssh/github``, ``work.pem``) is closed too; the
    globs cover a key made later under a usual name (pentest 2026-12-03: only ``id_*`` was closed)."""
    folder = Path(home or Path.home()) / ".ssh"
    try:
        found = sorted(entry.name for entry in folder.iterdir() if entry.is_file()
                       and not any(fnmatch.fnmatch(entry.name, pattern) for pattern in SSH_OPEN_NAMES))
    except OSError:
        found = []
    return (*SANDBOX_CLOSED_SECRETS, *(f"~/.ssh/{name}" for name in found[:200]))


def _from_home(path: Path) -> str:
    """*path* written from the home folder (``~/…``) when it is inside it, absolute otherwise."""
    home = Path.home()
    return "~/" + str(path.relative_to(home)) if path.is_relative_to(home) else str(path)


def default_protected_paths() -> tuple[str, ...]:
    """:data:`DEFAULT_PROTECTED_PATHS` plus Blackbox's own state (overrides, allowlist, consent,
    ledgers — review round 4) and the plugin code, in the folders THIS install uses. WHY not
    ``~/.hermes/…`` written out (FIX-0572): an engine whose home is elsewhere (``~/Library/
    Application Support/…``) showed and protected folders that did not exist, while reads of its
    real state were not refused."""
    return (*DEFAULT_PROTECTED_PATHS, _from_home(constants.blackbox_home()) + "/*",
            _from_home(constants.hermes_home() / "plugins" / "blackbox") + "/*")


__all__ = ["DEFAULT_PROTECTED_PATHS", "KEYCHAIN_SETTINGS_DOMAIN", "KEYCHAIN_SETTINGS_FILE", "MACOS_PRIVATE_STORES", "MACOS_PRIVATE_STORE_NAMES", "SANDBOX_CLOSED_SECRETS", "SSH_OPEN_NAMES", "default_protected_paths",
           "sandbox_closed_secrets", "sandbox_closed_store_names", "sandbox_closed_stores"]
