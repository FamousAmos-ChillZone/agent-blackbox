"""The forms around Network Shield's firewall rule (Ivan, LOOP-002 cycle 21), refused like the plain ones.

Usage::

    goes_round("echo -d | xargs sudo pfctl")         # True: the options come from stdin
    goes_round("cp /sbin/pfctl /tmp/x")              # True: a copy runs under a name no rule knows
    goes_round("resolvectl dns eth0 192.0.2.53")     # True: the system's DNS changed at run time
    goes_round("resolvectl dns eth0")                # False: a read
"""

from __future__ import annotations

import os
import re

from ..shell_words import _segment_end, _words
from .pf import PFCTL

#: ``nft`` as the program a word runs (by name, path, substitution or quotes), as :data:`.pf.PFCTL`.
_NFT = re.compile(r"(?:^|[\s/(`'\"])nft(?=$|[\s)`'\"])")
#: Programs that copy or link a file: a copy of a firewall program runs with any options under any name.
_COPIERS = frozenset({"cp", "ln", "install", "ditto", "rsync", "mv"})
#: ``resolvectl`` verbs that set a link's DNS (with a value) or give it back to the network (``revert``).
_RESOLVECTL_SETS = frozenset({"dns", "domain", "default-route"})
_NMCLI_DNS = re.compile(r"^[+-]?ipv[46]\.(?:dns(?:-search|-options|-priority)?|ignore-auto-dns)$")
_LEGACY_RESOLVE = re.compile(r"\bsystemd-resolve\b[^|;&\n]*--(?:set-dns|set-domain|revert)\b")


def _names_firewall_program(word: str) -> bool:
    return bool(PFCTL.search(word) or _NFT.search(word))


def goes_round(command: str) -> bool:
    """The forms around the firewall rules (Ivan, LOOP-002 cycle 21): ``xargs`` feeding ``pfctl`` or
    ``nft`` options the command line does not hold (any options: fail closed); copying or linking a
    firewall program (its copy runs under a name no rule knows); and changing the system's DNS at run
    time (``resolvectl dns|domain|default-route <link> <value>``, ``resolvectl revert <link>``,
    ``systemd-resolve --set-dns|--set-domain|--revert``, ``nmcli … ipv4.dns …``), which takes DNS
    Shield's resolver away whatever drop-in is in place. Refused whatever the shield's state, as the
    drop-ins are: detection cannot read the shield's settings (ARCHITECTURE: kernel and attach only)."""
    words = _words(command)
    start = 0
    while start < len(words):
        end = _segment_end(words, start)
        segment, start = words[start:end], end + 1
        names = [os.path.basename(word) for word in segment]
        if "xargs" in names and any(_names_firewall_program(word) for word in segment[names.index("xargs") + 1:]):
            return True
        if _COPIERS & set(names) and any(name in ("pfctl", "nft") or _names_firewall_program(word)
                                         for name, word in zip(names, segment) if name not in _COPIERS):
            return True
        if "resolvectl" in names:
            operands = [word for word in segment[names.index("resolvectl") + 1:] if not word.startswith("-")]
            verb = operands[0].lower() if operands else ""
            if (verb in _RESOLVECTL_SETS and len(operands) >= 3) or (verb == "revert" and len(operands) >= 2):
                return True
        if "nmcli" in names and any(_NMCLI_DNS.match(word.lower()) for word in segment):
            return True
    return bool(_LEGACY_RESOLVE.search(command))
