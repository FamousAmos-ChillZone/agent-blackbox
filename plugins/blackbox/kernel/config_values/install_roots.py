"""The install roots: the checkouts whose files a running install loads or copies from.

ONE definition for every list that keeps an install root's files Blackbox's own: the hooks'
guarded places and the git-in-the-checkout judgement (``detection/paths/guard_places``), and the
node homes (``config_values/node_home``). Two copies of this rule drifted once (review of
FIX-0826, LES-137).
"""

from __future__ import annotations

from pathlib import Path

#: The plugin folder this code runs from: an installed copy, or a source checkout.
PLUGIN_DIR = Path(__file__).resolve().parents[2]
#: The file an installed copy keeps to say which checkout it was copied from (``attach``'s plugin copy).
SOURCE_ROOT_MARKER = ".blackbox-source-root"


def source_roots() -> list[Path]:
    """The checkouts whose files an install loads or copies from: the one this plugin folder sits
    in, and the one an installed copy says it came from."""
    roots = []
    if (PLUGIN_DIR.parents[1] / "integrations" / "openclaw").is_dir():
        roots.append(PLUGIN_DIR.parents[1])
    try:
        marked = (PLUGIN_DIR / SOURCE_ROOT_MARKER).read_text(encoding="utf-8-sig").strip()
        if marked:
            roots.append(Path(marked))
    except OSError:
        pass
    return roots
