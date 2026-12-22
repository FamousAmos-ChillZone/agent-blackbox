#!/usr/bin/env python3
"""Refuse a push whose new commit messages name one of the team's internal labels.

The people and agents who build Blackbox go by short internal labels (one capitalised word
each). Those labels are how the team talks among itself. They never belong in a commit
message on a public branch. This is a pre-push guard. It sits beside the private-name guard
(``tests/plugins/test_blackbox_no_private_products.py``), which keeps private product names
out of the files.

Usage::

    python3 plugins/blackbox/devtools/message_labels.py --install-hook   # once per clone
    python3 plugins/blackbox/devtools/message_labels.py --check <rev-range> [--labels-file F]

As a pre-push hook, git runs it with the remote's name and URL as arguments, and one line per
ref on stdin (``<local ref> <local sha> <remote ref> <remote sha>``). It checks every commit
being pushed that the remote does not already have. A deleted ref is skipped. For a new
branch, that is every commit not yet on any branch of that remote. Commits already pushed are
never judged again: what is on a remote stays as it is.

Where the labels come from (WHY: the list is never committed, because this repository is
public and the team changes):

1. ``--labels-file`` or ``BLACKBOX_TEAM_LABELS_FILE``: one label per line, ``#`` comments.
2. Otherwise the live team directory, from the local Foreman at ``FOREMAN_DAEMON_URL``
   (default ``http://127.0.0.1:4100``), ``GET /api/team/directory``, asked for the main
   checkout. WHY the main checkout: Foreman knows a project by it and answers at once, while a
   worktree's path can take seconds, or get no answer for a folder Foreman does not know. The
   answer is text meant for people: one line per person, ``<Label> — <role>``. The parser
   keeps the one-word, capitalised names at the start of such a line.

A label matches as a whole, capitalised word. The match is case-sensitive, so a lower-case
word that happens to spell a label (a branch suffix, a setting called ``max``) is not a
label. A guard that cannot get the list has NOT checked the push. It refuses and says why
(the project's standard for a check that cannot read its input). ``git push --no-verify``
skips it once, as with every git hook.

Exit status: 0 when nothing names a label. 1 when a message names one (each commit and word
is listed). 2 when the label list could not be read. Stdlib only, and nothing in the plugin
imports it.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Iterable, Optional, Sequence

#: The all-zero object id git sends for a ref that does not exist on one side.
ZERO_SHA = "0" * 40
#: Foreman's address when ``FOREMAN_DAEMON_URL`` is not set.
DEFAULT_FOREMAN = "http://127.0.0.1:4100"
#: How long one git command may take (a hook must never hang a push).
GIT_TIMEOUT_SECONDS = 60
#: How long the directory read may take before the push is refused as unchecked.
DIRECTORY_TIMEOUT_SECONDS = 30
#: A label: one capitalised word of letters.
LABEL_SHAPE = re.compile(r"^[A-Z][a-z]{1,30}$")
#: One person's line in the directory text: an indented label (optionally after ``YOU ARE``
#: or before `` (you)``), then an em dash.
DIRECTORY_LINE = re.compile(r"^\s+(?:YOU ARE )?([A-Z][a-z]{1,30})(?: \(you\))? \u2014 ", re.MULTILINE)
#: The mark that tells this guard's own hook file from another program's.
HOOK_MARK = "# blackbox message-labels guard"
#: The guard's own copy beside the hook. WHY a copy: a push from a branch cut before this tool
#: existed has no script in its tree, and a hook that called the tree's copy would then fail
#: every such push. ``--install-hook`` again refreshes the copy.
HOOK_COPY = "blackbox-message-labels.py"
HOOK_BODY = f"""#!/bin/sh
{HOOK_MARK} (plugins/blackbox/devtools/message_labels.py --install-hook; skip once with --no-verify)
exec python3 "$(dirname "$0")/{HOOK_COPY}" "$@"
"""


class LabelsUnavailable(Exception):
    """The label list could not be read, so nothing was checked."""


def labels_from_directory_text(text: str) -> frozenset[str]:
    """The labels in Foreman's directory text: the capitalised one-word names that open a line."""
    return frozenset(DIRECTORY_LINE.findall(text))


def labels_from_file(path: Path) -> frozenset[str]:
    """The labels in a file of one label per line. Blank lines and ``#`` comments are ignored."""
    words = (line.split("#", 1)[0].strip() for line in path.read_text(encoding="utf-8-sig").splitlines())
    return frozenset(word for word in words if word)


def labels_from_foreman(base_url: str, repo: Path) -> frozenset[str]:
    """Read the live team directory from the local Foreman. Raises :class:`LabelsUnavailable`."""
    query = urllib.parse.urlencode({"path": str(repo)})
    try:
        with urllib.request.urlopen(f"{base_url.rstrip('/')}/api/team/directory?{query}",
                                    timeout=DIRECTORY_TIMEOUT_SECONDS) as answer:
            text = answer.read().decode("utf-8", errors="replace")
    except OSError as failure:
        raise LabelsUnavailable(f"the team directory at {base_url} did not answer ({failure})") from None
    labels = labels_from_directory_text(text)
    if not labels:
        raise LabelsUnavailable(f"the team directory at {base_url} listed no labels")
    return labels


def load_labels(labels_file: Optional[str], repo: Path) -> frozenset[str]:
    """The labels to refuse: from the named file when given, else from the live directory."""
    named = labels_file or os.environ.get("BLACKBOX_TEAM_LABELS_FILE", "")
    if named:
        try:
            labels = labels_from_file(Path(named))
        except OSError as failure:
            raise LabelsUnavailable(f"the labels file {named} could not be read ({failure})") from None
    else:
        labels = labels_from_foreman(os.environ.get("FOREMAN_DAEMON_URL", DEFAULT_FOREMAN), repo)
    malformed = sorted(label for label in labels if not LABEL_SHAPE.match(label))
    if malformed:
        raise LabelsUnavailable(f"these entries are not one capitalised word: {', '.join(malformed)}")
    return labels


def labels_in(message: str, labels: frozenset[str]) -> list[str]:
    """The labels a message names, each once, in the order they first appear."""
    found: list[str] = []
    for word in re.findall(r"[A-Za-z]+", message):
        if word in labels and word not in found:
            found.append(word)
    return found


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, timeout=GIT_TIMEOUT_SECONDS,
                          text=True, encoding="utf-8", errors="replace").stdout


def main_checkout(repo: Path) -> Path:
    """The main checkout of *repo* (itself when it is not a linked worktree): the folder Foreman knows."""
    common = Path(_git(repo, "rev-parse", "--git-common-dir").strip())
    common = common if common.is_absolute() else repo / common
    return common.resolve().parent


def commits_to_push(repo: Path, remote: str, stdin_lines: Iterable[str]) -> list[str]:
    """The commits a pre-push would send that the remote does not have, oldest first."""
    shas: list[str] = []
    for line in stdin_lines:
        parts = line.split()
        if len(parts) != 4 or parts[1] == ZERO_SHA:          # a malformed line, or a deleted ref
            continue
        local_sha, remote_sha = parts[1], parts[3]
        excluded = [f"^{remote_sha}"] if remote_sha != ZERO_SHA else ["--not", f"--remotes={remote}"]
        for sha in _git(repo, "rev-list", "--reverse", local_sha, *excluded).split():
            if sha not in shas:
                shas.append(sha)
    return shas


def findings(repo: Path, shas: Sequence[str], labels: frozenset[str]) -> list[tuple[str, str, list[str]]]:
    """(short sha, subject, labels named) for each commit whose full message names a label."""
    found = []
    for sha in shas:
        message = _git(repo, "log", "-1", "--format=%B", sha)
        named = labels_in(message, labels)
        if named:
            found.append((sha[:10], message.splitlines()[0] if message else "", named))
    return found


def install_hook(repo: Path) -> int:
    """Write the pre-push hook and its own copy of this script. Never replaces another program's
    hook: it says how to chain this guard into it instead."""
    hooks = Path(_git(repo, "rev-parse", "--git-path", "hooks").strip())
    if not hooks.is_absolute():
        hooks = repo / hooks
    hook = hooks / "pre-push"
    if hook.exists() and HOOK_MARK not in hook.read_text(encoding="utf-8-sig", errors="replace"):
        print(f"{hook} already exists and is not this guard's. Add this line to it, before its own checks:\n"
              f'  python3 "$(git rev-parse --show-toplevel)/plugins/blackbox/devtools/message_labels.py" "$@" || exit 1')
        return 1
    hooks.mkdir(parents=True, exist_ok=True)
    (hooks / HOOK_COPY).write_bytes(Path(__file__).read_bytes())
    hook.write_text(HOOK_BODY, encoding="utf-8")
    hook.chmod(0o755)
    print(f"installed {hook}")
    return 0


def _report(found: list[tuple[str, str, list[str]]]) -> int:
    if not found:
        return 0
    print("Push refused: these commit messages name the team's internal labels.", file=sys.stderr)
    for short, subject, named in found:
        print(f"  {short} {subject}\n           names: {', '.join(named)}", file=sys.stderr)
    print("Reword them (git commit --amend, or a new branch), then push again.", file=sys.stderr)
    return 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("remote", nargs="?", help="the remote's name (given by git as a pre-push hook)")
    parser.add_argument("url", nargs="?", help="the remote's URL (given by git; unused)")
    parser.add_argument("--labels-file", help="one label per line, instead of the live team directory")
    parser.add_argument("--check", metavar="REV_RANGE", help="judge the commits of a range, e.g. origin/main..HEAD")
    parser.add_argument("--install-hook", action="store_true", help="install this guard as the clone's pre-push hook")
    options = parser.parse_args(argv)
    repo = Path(_git(Path.cwd(), "rev-parse", "--show-toplevel").strip())
    if options.install_hook:
        return install_hook(repo)
    try:
        labels = load_labels(options.labels_file, main_checkout(repo))
    except LabelsUnavailable as why:
        print(f"Push refused: the commit messages were not checked for team labels: {why}.\n"
              "Start Foreman, or pass --labels-file / set BLACKBOX_TEAM_LABELS_FILE; "
              "git push --no-verify skips this check once.", file=sys.stderr)
        return 2
    if options.check:
        shas = _git(repo, "rev-list", "--reverse", options.check).split()
    else:
        shas = commits_to_push(repo, options.remote or "origin", sys.stdin)
    return _report(findings(repo, shas, labels))


if __name__ == "__main__":
    sys.exit(main())
