"""Smart local ports (founder decision, safer defaults; LOOP-001 cycle 43): an agent reaches the
local ports it opens itself and the ports the person allowed, but none of the services that were
already listening when it started (Blackbox's node, databases, other apps).

The agent attack: a sandboxed agent talks to anything on this Mac that listens, such as a database
with no password, another app's local API, or Blackbox's own node. Refusing every local port
(``local-ports`` blocked) also breaks the dev server the agent starts itself.

How:
- While ``local-ports`` is not refused, the profile carries :data:`SMART_MARK` with the ports kept
  open (the person's list and Blackbox's dashboard, which the agent's own hooks talk to).
- When the agent starts, the launcher reads the root helper's snapshot of every port listening on
  this Mac (``helper/src/platform/macos/egress_ports.rs`` LISTENING). It is trusted only when root
  owns it: macOS 27 lists no other program's sockets to a non-root user.
- The launcher adds a refusal of each snapshot port but the kept ones, for that start only. A port
  the agent's own programs open later is not in the snapshot, so it is reached.

What can not be told apart:
- A service another program starts AFTER the agent did is reachable (it was not listening at the
  snapshot).
- A port the agent's own earlier run still holds is refused.
- The dashboard port stays reachable, because the agent's hooks run inside the same sandbox.
- Without the helper (no trusted snapshot) local services stay reachable as before, and the
  terminal says so.

Usage::

    smart_lines(allowances)                        # ['; smart-local-ports 3000 9700']
    smart_ports_script(LISTENING, owner=0)          # the launcher's shell, run before the sandbox starts
"""

from __future__ import annotations

from ...permissions import Allowances
from .profile import PORTS_MARK
from .sbpl import REFUSAL_TAG

#: The marker line: the ports kept reachable follow it.
SMART_MARK = "; smart-local-ports"
#: The root helper's snapshot of every listening port (helper/src/platform/macos/egress_ports.rs LISTENING).
LISTENING = "/Library/Application Support/Blackbox/listening-ports"
#: What the terminal is told without a trusted snapshot.
UNAVAILABLE = "smart local ports need system protection: local services stay reachable for this agent"
KIND = "local-ports"


def smart_lines(allowances: Allowances) -> list[str]:
    """The marker, while ``local-ports`` is not refused (refused: every local port is closed already)."""
    if "local-ports" in allowances.refused:
        return []
    keep = sorted({*allowances.ports, *([allowances.dashboard_port] if allowances.dashboard_port else [])})
    return [" ".join([SMART_MARK, *map(str, keep)])]


def smart_ports_script(listening: str = LISTENING, owner: int = 0) -> str:
    """POSIX shell, run by the launcher after the profile text ``$t`` is made: refuses each port of the
    snapshot *listening* (trusted only when *owner* owns it) but the kept ones and ``$port`` (the
    agent's own proxy), above the reachable ports (LES-138). A test passes a stand-in owner."""
    tag = f'(with message \\"{REFUSAL_TAG}{KIND}:$n\\")'
    return f"""bb_keep=$(printf '%s\\n' "$t" | /usr/bin/sed -n 's/^{SMART_MARK} *//p' | /usr/bin/head -n 1)
if printf '%s\\n' "$t" | /usr/bin/grep -q '^{SMART_MARK}'; then
  bb_s='{listening}'
  if [ -f "$bb_s" ] && [ "$(/usr/bin/stat -f %u "$bb_s")" = {owner} ]; then
    bb_x=""
    for bb_p in $(/usr/bin/grep -E '^[0-9]+$' "$bb_s"); do
      case $bb_p in 0*) continue;; esac   # 0 or a leading zero is no port (sandbox-exec refuses it: the agent would not start)
      [ "${{#bb_p}}" -le 5 ] && [ "$bb_p" -le 65535 ] || continue
      case " $bb_keep $port " in *" $bb_p "*) continue;; esac
      bb_x="$bb_x(deny network-outbound (remote ip \\"localhost:$bb_p\\") {tag})
"
    done
    if [ -n "$bb_x" ]; then
      t=$(printf '%s\\n' "$t" | BB_X="$bb_x" /usr/bin/awk 'index($0, "{PORTS_MARK}") == 1 && !done {{ printf "%s", ENVIRON["BB_X"]; done = 1 }} {{ print }} END {{ if (!done) printf "%s", ENVIRON["BB_X"] }}')
    fi
  else
    echo "blackbox: {UNAVAILABLE}" >&2
  fi
fi
"""


__all__ = ["LISTENING", "SMART_MARK", "UNAVAILABLE", "smart_lines", "smart_ports_script"]
