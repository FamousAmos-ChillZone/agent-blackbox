"""The words of a command that name a file it only READS, for the tools people hand their ssh files to.

WHY: a command naming a startup place counts as changing it unless it is a known reader, and ssh's settings and public keys
are startup places (``kernel.persistence_places.ssh_files``) that everyday commands name: ``ssh -F <settings> host``,
``ssh-keygen -lf <key>.pub``, ``git config user.signingkey <key>.pub``. Only the word read is left out: every other word,
and where the output goes, is judged as before.

Usage::

    without_read("ssh", ["-F", "~/.colima/ssh_config", "vm", "ls"])     # ["-F", "vm", "ls"]
    without_read("ssh-keygen", ["-lf", "~/.ssh/id_ed25519.pub"])        # []
    without_read("ssh-keygen", ["-t", "rsa", "-f", "~/.ssh/x.pub"])     # unchanged: it writes the file
"""

from __future__ import annotations

#: Options whose value is a file the program reads (settings, an identity), by program.
_READ_OPTIONS = {"ssh": ("-F", "-i"), "ssh-copy-id": ("-F", "-i"), "sftp": ("-F", "-i")}
#: ssh-keygen: a run with one of the first letters only prints, when it has no letter but the second ones beside it.
_PRINTS, _WITH_PRINTS = frozenset("lByLF"), frozenset("fvEm")
#: git's settings whose value names a public key: git reads the file when it signs.
_KEY_SETTING = "user.signingkey"
_KEY_UPLOADS = (["ssh-key", "add"], ["repo", "deploy-key", "add"])


def _only_prints(rest: list[str]) -> bool:
    letters = {letter for word in rest if word.startswith("-") for letter in word[1:]}
    return bool(letters & _PRINTS) and letters <= _PRINTS | _WITH_PRINTS


def without_read(name: str, rest: list[str]) -> list[str]:
    """*rest*, the words of command *name*, without those that name a file it only reads."""
    if name == "ssh-keygen":
        return [] if _only_prints(rest) else rest
    if name in ("gh", "glab"):
        return [] if any(rest[:len(verb)] == verb for verb in _KEY_UPLOADS) else rest
    options = _READ_OPTIONS.get(name, ())
    if name != "git" and not options:
        return rest
    kept: list[str] = []
    for at, word in enumerate(rest):
        before = rest[at - 1] if at else ""
        if name == "git":
            read = before.lower() == _KEY_SETTING or word.lower().startswith(_KEY_SETTING + "=")
        else:
            read = before in options or (word[:2] in options and len(word) > 2)
        if not read:
            kept.append(word)
    return kept


__all__ = ["without_read"]
