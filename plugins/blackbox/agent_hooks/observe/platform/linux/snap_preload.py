"""A library the browser's own snap package preloads, told apart from one an agent adds (BB-LINUX-131, live
round 2026-12-24, Ubuntu 24.04's default Firefox).

WHY: Ubuntu's Firefox is a snap, and the snap's launcher sets, on every start,
``LD_PRELOAD=:/snap/firefox/<revision>/gnome-platform/usr/$LIB/bindtextdomain.so`` (the GNOME platform the
snap is built on). Pairing refuses a browser that carries LD_PRELOAD (``asker.automation_of``: a preload
can drive it), so on Ubuntu the person's default browser could never pair.

A preload is taken for the package's own only when every entry in it can only load a file of that package,
and each condition is held by root or the kernel:

* the process runs in this program's own user namespace, so no mount it sees was made by the person
  (an agent's ``unshare -rm`` could bind its own library over a snap path; it would run in another one);
* the program it runs is ``/snap/<name>/<revision>/…``, and every entry is a path under exactly that
  folder: no ``..``, no other variable than ``$LIB`` (which ld.so fills in with its own library folder);
* every file an entry can name, looked up in the process's own root, is a regular file owned by root,
  reached with no symbolic link, on a mount the process sees as a read-only squashfs (snapd's packages,
  and the content snaps snapd mounts under a snap's folder);
* at least one entry names a file that exists.

A bare name (``libmozsandbox.so``, which Firefox's content processes add) is looked up along library paths
the caller can set, so it is never accepted; nor is ``LD_AUDIT``.
"""

from __future__ import annotations

import os
import platform as host
import re
import stat

PROC_ROOT = "/proc"
#: The variable a snap's launcher sets; LD_AUDIT is never accepted.
PRELOAD = "LD_PRELOAD"
#: A snap's program: ``/snap/<name>/<revision>/…`` (a store revision, or ``x<n>`` for one installed by hand).
_SNAP_PROGRAM = re.compile(r"^(/snap/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:_[a-z0-9]{1,10})?/x?\d+)/")
#: The only variable ld.so fills in that an accepted entry may hold.
_LIB_TOKENS = ("${LIB}", "$LIB")
#: ld.so's ``$LIB`` on Debian and Ubuntu (``lib/<multiarch>``), and the plain forms other builds use.
_MULTIARCH = {"x86_64": "x86_64-linux-gnu", "aarch64": "aarch64-linux-gnu", "armv7l": "arm-linux-gnueabihf",
              "ppc64le": "powerpc64le-linux-gnu", "s390x": "s390x-linux-gnu", "riscv64": "riscv64-linux-gnu"}
_LIB_FOLDERS = tuple(folder for folder in (f"lib/{_MULTIARCH.get(host.machine(), '')}", "lib64", "lib") if not folder.endswith("/"))
#: Who owns a package's files (root: snapd). A test that builds a fake package names its own uid.
PACKAGE_OWNER = 0
#: The filesystem snapd's packages are mounted from.
SNAP_FILESYSTEM = "squashfs"
#: The most bytes of one process's mount table read (a desktop's is tens of KiB).
_MAX_MOUNTINFO = 1024 * 1024


def _link(path: str) -> str:
    try:
        return os.readlink(path)
    except OSError:
        return ""


def _mounts(pid: int, proc_root: str) -> list[tuple[str, str, set[str]]]:
    """(mount point, filesystem, mount options) of each mount *pid* sees, in the kernel's order."""
    try:
        with open(os.path.join(proc_root, str(pid), "mountinfo"), encoding="utf-8-sig", errors="replace") as table:
            lines = table.read(_MAX_MOUNTINFO).splitlines()
    except OSError:
        return []
    found = []
    for line in lines:
        mine, separator, theirs = line.partition(" - ")
        fields, rest = mine.split(), theirs.split()
        if separator and len(fields) >= 6 and rest:
            found.append((fields[4].replace("\\040", " "), rest[0], set(fields[5].split(","))))
    return found


def _read_only_package(path: str, mounts: list[tuple[str, str, set[str]]]) -> bool:
    """Whether the mount *path* is on (the last, so topmost, of the longest mount points above it) is a
    read-only squashfs."""
    above = [mount for mount in mounts if path == mount[0] or path.startswith(mount[0].rstrip("/") + "/")]
    if not above:
        return False
    longest = max(len(mount[0]) for mount in above)
    _, filesystem, options = [mount for mount in above if len(mount[0]) == longest][-1]
    return filesystem == SNAP_FILESYSTEM and "ro" in options


def _root_file(root: str, path: str) -> bool | None:
    """Whether *path*, looked up under the process's *root* component by component, is a regular file owned by
    root reached with no symbolic link; None when it is not there."""
    current = root
    parts = [part for part in path.split("/") if part]
    for index, part in enumerate(parts):
        current = os.path.join(current, part)
        try:
            found = os.lstat(current)
        except FileNotFoundError:
            return None
        except OSError:
            return False
        if stat.S_ISLNK(found.st_mode):
            return False
        if index == len(parts) - 1:
            return stat.S_ISREG(found.st_mode) and found.st_uid == PACKAGE_OWNER
    return False


def _expansions(entry: str) -> list[str]:
    """The paths *entry* can name: itself, or each form of ``$LIB``; [] when it holds another variable."""
    if "$" not in entry:
        return [entry]
    token = next((token for token in _LIB_TOKENS if token in entry), "")
    if not token or "$" in entry.replace(token, ""):
        return []
    return [entry.replace(token, folder) for folder in _LIB_FOLDERS]


def package_preload(pid: int, name: str, value: str, proc_root: str = PROC_ROOT) -> bool:
    """Whether *value* of *name* in process *pid* is a preload its own snap package set (module doc)."""
    if name != PRELOAD or not value:
        return False
    own_users = _link(os.path.join(proc_root, "self", "ns", "user"))
    if not own_users or _link(os.path.join(proc_root, str(pid), "ns", "user")) != own_users:
        return False
    package = _SNAP_PROGRAM.match(_link(os.path.join(proc_root, str(pid), "exe")))
    entries = [entry for entry in re.split(r"[:\s]+", value) if entry]
    if not package or not entries:
        return False
    folder, mounts, root = package.group(1) + "/", _mounts(pid, proc_root), os.path.join(proc_root, str(pid), "root")
    present = False
    for entry in entries:
        paths = _expansions(entry)
        if not paths or not entry.startswith(folder) or ".." in entry.split("/"):
            return False
        for path in paths:
            found = _root_file(root, path)
            if found is False or (found and not _read_only_package(path, mounts)):
                return False
            present = present or bool(found)
    return present


__all__ = ["PACKAGE_OWNER", "PRELOAD", "SNAP_FILESYSTEM", "package_preload"]
