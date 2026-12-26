"""How a package manager may be spelled in a command: its program, what stands before its verb, and the verb. The ONE
definition the check of named installs and the check of lockfile installs read (LES-137, BB-330).

* **The program**: a path and a version suffix taken off (``~/.cargo/bin/cargo``, ``pip3.12``, ``gem3.1``).
* **Before the verb**: rustup's ``+toolchain`` and the manager's own options, some with a value
  (``pip --proxy URL install``).
* **The verb**: npm and RubyGems accept any beginning of a command that names one command only (``npm upd``,
  ``gem ins``), and npm a table of short names and misspellings too.

Pure words, no reading of files. Source of each table: npm ``lib/utils/cmd-list.js`` (11.6, 11.20 and 12.0 agree),
``Gem::CommandManager#find_command``, and ``--help`` of pip, cargo and uv.

Usage::

    words = ["cargo", "+nightly", "-q", "install", "ripgrep"]
    manager = manager_spellings.program(words[0])                              # "cargo"
    at = manager_spellings.verb_at(manager, words, 1)      # 3
    manager_spellings.verb(manager, words[at])                                 # "install"
"""

from __future__ import annotations

import re

_VERSIONED = re.compile(r"^(pip|gem)\d+(?:\.\d+)*$")
#: npm's verb → every other word npm takes for it.
_NPM_WORDS = {
    "install": "ad add i in ins inst insta instal isnt isnta isntal isntall",
    "install-test": "install-t install-te install-tes it",
    "install-ci-test": ("cit sit si install-ci install-ci- install-ci-t install-ci-te install-ci-tes clean-install- "
                        "clean-install-t clean-install-te clean-install-tes clean-install-test"),
    "ci": "clean-install install-clean isntall-clean ic",
    "update": "u ud udp udpa udpat udpate up upd upda updat upg upgr upgra upgrad upgrade",
    "exec": "exe x",
    "init": "cr cre crea creat create ini inn inni innit",
    "link": "lin ln",
}
_NPM_VERBS = {word: name for name, words in _NPM_WORDS.items() for word in words.split()}
#: gem's verb → its shortest beginning that names no other command (``in`` is also ``info``, ``e`` ``environment``).
_GEM_VERBS = {"install": "ins", "update": "up", "exec": "ex"}
#: Options a manager takes before its verb whose next word is their value.
_VALUE_OPTIONS = frozenset({
    # npm, pnpm, yarn, bun
    "--prefix", "-C", "--dir", "--cwd", "--loglevel", "--registry", "--userconfig", "--globalconfig", "--cache", "--workspace",
    "-w", "--filter", "-F", "--tag", "--omit", "--include", "--location", "--install-strategy", "--otp", "--scope", "--before",
    "--node-options", "--config", "--color", "--reporter", "--cache-folder", "--modules-folder", "--global-folder", "--mutex",
    # pip
    "--log", "--proxy", "--retries", "--timeout", "--exists-action", "--trusted-host", "--cert", "--client-cert", "--cache-dir",
    "--use-feature", "--use-deprecated", "--python", "--keyring-provider",
    # cargo, uv, poetry, pdm, gem
    "-Z", "--directory", "--project", "--config-file", "--allow-insecure-host", "-P", "-p",
})
#: Those of them that stand alone for one manager (npm's ``-p`` is ``--parseable``, pnpm's ``-w`` the workspace root).
_FLAGS = {"npm": {"-p", "-P", "--color"}, "pnpm": {"-p", "-P", "-w", "--color"}, "yarn": {"-p", "-P"}, "bun": {"-p"}}
#: The words npm and pnpm take as a flag's value when they follow it (``--global true``, ``--color always``).
_FLAG_VALUES = frozenset({"true", "false", "always"})


def program(word: str) -> str:
    """The manager *word* runs, in small letters, without its folder or version suffix (``pip3.12`` is ``pip``)."""
    name = word.rsplit("/", 1)[-1].lower()
    versioned = _VERSIONED.match(name)
    return versioned.group(1) if versioned else name


def verb(manager: str, word: str) -> str:
    """The command *word* is to *manager*, by its full name; a word it takes for no other command as it is."""
    word = word.lower()
    if manager == "npm":
        return _NPM_VERBS.get(word, word)
    if manager == "gem":
        return "install" if word == "i" else next(
            (name for name, shortest in _GEM_VERBS.items() if word.startswith(shortest) and name.startswith(word)), word)
    return word


def verb_at(manager: str, words: list[str], start: int) -> int:
    """Where the verb of *manager* stands in *words* from *start*: past a toolchain, its options and their values (a
    folder named like a verb is still a folder: ``npm --prefix exec install x``). ``len(words)`` when only options
    follow."""
    at = start
    if manager == "cargo" and at < len(words) and words[at].startswith("+") and len(words[at]) > 1:
        at += 1
    while at < len(words) and words[at].startswith("-"):
        valued = words[at] in _VALUE_OPTIONS and words[at] not in _FLAGS.get(manager, ())
        at += 2 if valued or (manager in ("npm", "pnpm") and words[at + 1:at + 2] and words[at + 1] in _FLAG_VALUES) else 1
    return min(at, len(words))


__all__ = ["program", "verb", "verb_at"]
