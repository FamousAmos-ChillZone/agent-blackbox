"""The opt-in per-agent switch "may not mount disk images or network shares" (DOM-007 N27, M-S-83; LOOP-007
cycle 11).

The agent attack: from inside the sandbox an agent can mount a disk image it made (``hdiutil attach``) or a
network share (``mount_smbfs``, ``mount_nfs``): a crafted filesystem image puts the kernel's filesystem code
in its reach, a share can carry the person's stored sign-in to a server the agent names, and a mounted
volume outlives the agent. Measured on macOS 27.2.1 (2026-12-14): ``hdiutil attach`` mounts from inside the
default profile; Seatbelt's own ``file-mount`` operation refuses it ("attach failed - Permission denied"),
because the mount call is made by the sandboxed process itself.

What it breaks: mounting at all, so tools that lay out a disk image by attaching it (``create-dmg``) fail.
Making disk images does not mount (``hdiutil create -srcfolder``, UDZO and UDRW, and blank images all work
under the refusal), so it is OPT-IN (the founder's rule: a protection that blocks normal work is opt-in),
switched on per agent with the ``mounts`` permission set to block.

Usage::

    mount_lines()   # rendered while the agent's "mounts" permission is blocked
"""

from __future__ import annotations

from ..sbpl import tagged

KIND = "mounts"


def mount_lines() -> list[str]:
    """Every mount refused, tagged ``blackbox:mounts``."""
    return tagged(["(deny file-mount)"], KIND)


__all__ = ["KIND", "mount_lines"]
