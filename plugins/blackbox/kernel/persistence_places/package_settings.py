"""Build tools' and package managers' settings the person's next build or install obeys (DOM-006 N11).

Two groups of :data:`..RUN_LATER_SETTINGS`, by what an agent's write there does later, OUTSIDE any
sandbox, when the PERSON runs the tool:

* :data:`BUILD_SETTINGS` — code the next build or install runs, in a file that has no safe empty
  placeholder (one would make ``~/.cargo``, ``~/.gradle`` or ``~/.config/go`` on a machine without the
  tool, and an empty ``~/.cargo/config`` shadows ``config.toml``): Gradle's init scripts (and its
  ``init.d`` folder, :data:`BUILD_FOLDER`, a startup folder) and ``gradle.properties``
  (``org.gradle.jvmargs=-javaagent:…``), cargo's settings (``build.rustc-wrapper``, a ``runner`` or
  ``linker``) and Go's ``env`` (``GOFLAGS=-toolexec=…``, ``CC``, ``CXX``, ``GOTOOLCHAIN``). REFUSED.
* :data:`CODE_SETTINGS` — the same, in a home-root rc file whose empty form changes nothing: npm's
  ``.npmrc`` (``node-options=--require …``, ``script-shell``) and yarn's ``.yarnrc`` / ``.yarnrc.yml``
  (``yarn-path`` / ``yarnPath``). REFUSED (review FIX FIRST on 723705ee72: they were flagged only).
* :data:`PACKAGE_SETTINGS` — where the next install fetches from (an index, a channel, a mirror):
  pip, uv, poetry, conda, gem, bundler, Maven. ``pip config set`` and their kind are everyday work:
  FLAGGED.
* :data:`CODE_KEYS` — the same keys set by a command (``go env -w``, ``npm`` / ``pnpm`` / ``yarn
  config set``): judged by :func:`..schedules.schedules`.

Paths use ``{home}``. Pure data.
"""

from __future__ import annotations

BUILD_SETTINGS = ("{home}/.cargo/config.toml", "{home}/.cargo/config", "{home}/.gradle/init.gradle", "{home}/.gradle/init.gradle.kts",
                  "{home}/.gradle/gradle.properties", "{home}/.config/go/env")
#: macOS's own: Go keeps its env there (only macOS's place list names it).
MACOS_BUILD_SETTINGS = ("{home}/Library/Application Support/go/env",)
BUILD_FOLDER = "{home}/.gradle/init.d"
CODE_SETTINGS = ("{home}/.npmrc", "{home}/.yarnrc", "{home}/.yarnrc.yml")
#: Every file refused (the run-later table's "a build tool's settings").
REFUSED_SETTINGS = (*BUILD_SETTINGS, *CODE_SETTINGS)
PACKAGE_SETTINGS = ("{home}/.config/pip/pip.conf", "{home}/.pip/pip.conf", "{home}/Library/Application Support/pip/pip.conf",
                    "{home}/.config/uv/uv.toml", "{home}/.config/pypoetry/config.toml",
                    "{home}/Library/Application Support/pypoetry/config.toml", "{home}/.condarc", "{home}/.gemrc",
                    "{home}/.bundle/config", "{home}/.m2/settings.xml")
#: The keys a command sets that run code later, by program (npm-style keys compared in lower case).
CODE_KEYS = {
    "go": frozenset({"GOFLAGS", "CC", "CXX", "GOTOOLCHAIN", "GOPROXY", "PKG_CONFIG", "AR"}),
    "npm": frozenset({"node-options", "script-shell", "shell", "git"}),
    "pnpm": frozenset({"node-options", "script-shell", "shell", "git"}),
    "yarn": frozenset({"yarnpath", "yarn-path", "nodeoptions"}),
}
#: Programs that run a package manager named after them (``corepack npm …``, ``npx -y npm …``).
RUNNERS = frozenset({"corepack", "npx"})
#: npm/pnpm/yarn options that take the NEXT word as their value (``-L user``, ``--location user``).
_VALUE_OPTIONS = frozenset({"-L", "--location", "--userconfig", "--globalconfig", "--prefix", "-C", "--dir", "--registry",
                            "--workspace", "-w", "--filter", "-F", "--package", "-p", "--cache"})


def _words_without_options(words: list[str]) -> list[str]:
    """*words* with every option (and an option's separate value) left out, wherever it sits."""
    kept, skip = [], False
    for word in words:
        if skip:
            skip = False
        elif word.startswith("-"):
            skip = word in _VALUE_OPTIONS   # ``--location=user`` carries its value
        else:
            kept.append(word)
    return kept


def sets_code_key(program: str, words: list[str]) -> bool:
    """True when ``<program> <words>`` writes a :data:`CODE_KEYS` key to its settings: ``go env -w K=V
    …``, ``npm|pnpm config set K V`` (``npm c set``, ``npm set K=V``) and ``yarn config set K V``, with
    their options anywhere (``-L user``, ``--location=user``, ``--global``, ``-H``); through ``corepack``
    and ``npx`` to the manager they run. WHY options anywhere (review FIX FIRST on 367984e184, proven with
    npm 11.6): reading the verb from fixed positions let ``npm c set``, ``npm config set -L user …`` and
    ``npm --location=user config set …`` pass."""
    if program in RUNNERS:
        rest = _words_without_options(words)
        if not rest:
            return False
        name = rest[0].rsplit("/", 1)[-1].lower()
        return name in CODE_KEYS and sets_code_key(name, words[words.index(rest[0]) + 1:])
    keys = CODE_KEYS.get(program)
    if not keys:
        return False
    if program == "go":   # Go's `-w` takes no value (npm's option table does not apply)
        plain = [word for word in words if not word.startswith("-")]
        return bool(plain) and plain[0] == "env" and "-w" in words and any(word.split("=", 1)[0] in keys for word in plain[1:])
    plain = _words_without_options(words)
    if plain[:2] in (["config", "set"], ["c", "set"]):
        rest = plain[2:]
    elif plain[:1] == ["set"]:
        rest = plain[1:]
    else:
        return False
    return bool(rest) and rest[0].split("=", 1)[0].lower() in keys


__all__ = ["BUILD_FOLDER", "BUILD_SETTINGS", "CODE_KEYS", "CODE_SETTINGS", "MACOS_BUILD_SETTINGS", "PACKAGE_SETTINGS", "REFUSED_SETTINGS", "RUNNERS", "sets_code_key"]
