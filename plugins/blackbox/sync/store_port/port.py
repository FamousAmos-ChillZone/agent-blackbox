"""Keep the node's writable store on a port web browsers refuse to open.

WHY: the node runs its store (Oxigraph ``serve``) on a loopback port that takes SPARQL updates with
no login and checks no ``Origin`` or ``Host``. A web page in any browser could send one. Browsers
refuse a fixed list of ports for pages, forms, ``fetch``, WebSockets and redirects. The refusal is
by port, so a renamed host (DNS rebinding) does not pass it, and neither does trying every port.

THIS IS A BROWSER-SIDE LIMIT. The store itself still accepts anything that reaches it. It does not
stop a program on this machine (the sandbox and firewall lists do that, from the same configured
port), nor a person who unblocks the port in their browser's own settings. The lasting fix is a store
that refuses requests with an ``Origin``, or has a login.

How: Node.js's own ``fetch``, which the node uses to reach its store, refuses the same ports. So the
node gets a preload (``node_preload.cjs``, through ``NODE_OPTIONS``). In the process that starts the
store, and only there, it

1. moves the port in the node's config when it is not one of ``BROWSER_BLOCKED_PORTS``, and does not
   let the node start when it cannot;
2. lets ``fetch`` reach that one port.

Without the preload the node cannot reach a store on such a port and stops it: no verified lookups,
never an open store. WHY the preload moves the port, and not an installer: the config and the node's
environment are two writes. An update cut between them would leave a node that cannot start; this
way it runs as before until its first start with the preload, and that start does both.

Only a store the node runs itself (``oxigraph-server``) is moved; a Blazegraph store's port belongs
to its container. Nothing but the port changes: the data folder stays, so nothing is synced again.

The installer runs this file by path, before the plugin can be imported, so it uses the standard
library only::

    python port.py prepare <dkg_home> "<NODE_OPTIONS>"   # prints the NODE_OPTIONS to start the node with
    python port.py check <dkg_home>                      # exit 0: closed to browsers; 1: open
"""

from __future__ import annotations

import json
import os
import runpy
import sys
import tempfile
from pathlib import Path
from typing import Any

if __package__:
    from ...kernel.store import BROWSER_BLOCKED_PORTS
else:   # run by path, by the installer
    BROWSER_BLOCKED_PORTS = runpy.run_path(
        str(Path(__file__).resolve().parents[2] / "kernel" / "store" / "blocked_ports.py"))["BROWSER_BLOCKED_PORTS"]

MANAGED_BACKEND = "oxigraph-server"
#: The preload's name in the node's home, where every start of the node finds it.
PRELOAD_NAME = "blackbox-store-port.cjs"
_PRELOAD_SOURCE = Path(__file__).with_name("node_preload.cjs")
_PORTS_PLACEHOLDER = "/*BLOCKED_PORTS*/[]"


class StorePortError(RuntimeError):
    """The preload could not be put in place; the node must not be started without it."""


def prepare(dkg_home: str | Path, node_options: str = "") -> str:
    """Put the preload in *dkg_home* and return the ``NODE_OPTIONS`` to start its node with:
    *node_options* plus the preload. Run it before every start; it writes nothing when nothing
    changed. The port itself moves when the node starts. Raises :class:`StorePortError`."""
    home = Path(dkg_home).expanduser().absolute()
    try:
        source = _PRELOAD_SOURCE.read_text(encoding="utf-8-sig")
        if source.count(_PORTS_PLACEHOLDER) != 1:
            raise StorePortError("the node preload has no place for its port list")
        home.mkdir(parents=True, exist_ok=True)
        _write(home / PRELOAD_NAME, source.replace(_PORTS_PLACEHOLDER, json.dumps(list(BROWSER_BLOCKED_PORTS))))
    except OSError as exc:
        raise StorePortError(f"the node preload could not be written: {exc}") from exc
    option, options = _require_option(home), str(node_options or "").strip()
    return options if option in options else f"{options} {option}".strip()


def preloaded(node_options: str, dkg_home: str | Path) -> bool:
    """True when *node_options* loads the preload of the node in *dkg_home*."""
    return _require_option(Path(dkg_home).expanduser().absolute()) in str(node_options or "")


def is_closed(dkg_home: str | Path) -> bool:
    """True when no browser opens the port the node's config gives its own store, or the node runs
    no store of its own. False for an ordinary port and for a config that cannot be read."""
    try:
        config: Any = json.loads((Path(dkg_home).expanduser() / "config.json").read_text(encoding="utf-8-sig"))
        store = config.get("store") or {}
        if store.get("backend") != MANAGED_BACKEND:
            return True
        port = (store.get("options") or {}).get("port")
    except (OSError, ValueError, AttributeError):
        return False
    return type(port) is int and port in BROWSER_BLOCKED_PORTS   # the node reads an integer only


def _write(path: Path, text: str) -> None:
    """Write *text* to *path* by rename, when it differs; as root, for the node home's owner."""
    if not path.is_symlink() and path.is_file() and path.read_bytes() == text.encode("utf-8"):
        return
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(temporary, 0o644)
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            owner = path.parent.stat()
            os.chown(temporary, owner.st_uid, owner.st_gid)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _require_option(home: Path) -> str:
    """The ``NODE_OPTIONS`` entry for the preload in *home*, quoted only when the path has a space
    (Node splits on spaces and reads double quotes; a systemd unit cannot carry the quotes)."""
    path = str(home / PRELOAD_NAME)
    if any(char.isspace() for char in path):
        path = '"' + path.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return "--require=" + path


def main(argv: list[str]) -> int:
    if argv[:1] == ["check"] and len(argv) == 2:
        return 0 if is_closed(argv[1]) else 1
    if argv[:1] != ["prepare"] or len(argv) not in (2, 3):
        print("usage: port.py prepare <dkg_home> [NODE_OPTIONS] | check <dkg_home>", file=sys.stderr)
        return 2
    try:
        print(prepare(*argv[1:]))
    except StorePortError as exc:
        print(f"blackbox: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
