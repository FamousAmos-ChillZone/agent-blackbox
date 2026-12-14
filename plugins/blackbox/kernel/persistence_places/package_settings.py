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
#: The keys a command sets that run code later, by program (lower case; npm-style keys also as camelCase).
CODE_KEYS = {
    "go": frozenset({"GOFLAGS", "CC", "CXX", "GOTOOLCHAIN", "GOPROXY"}),
    "npm": frozenset({"node-options", "script-shell", "shell", "git"}),
    "pnpm": frozenset({"node-options", "script-shell", "shell", "git"}),
    "yarn": frozenset({"yarnpath", "yarn-path", "nodeoptions"}),
}


def sets_code_key(program: str, words: list[str]) -> bool:
    """True when ``<program> <words>`` writes a :data:`CODE_KEYS` key to its settings: ``go env -w K=V``,
    ``npm|pnpm config set K V`` (``npm set K=V``), ``yarn config set K V``."""
    keys = CODE_KEYS.get(program)
    if not keys:
        return False
    if program == "go":
        if words[:2] != ["env", "-w"]:
            return False
        return any(word.split("=", 1)[0] in keys for word in words[2:])
    rest = words[2:] if words[:2] == ["config", "set"] else words[1:] if words[:1] == ["set"] else None
    if not rest:
        return False
    key = rest[0].split("=", 1)[0].lower()
    return key in keys


__all__ = ["BUILD_FOLDER", "BUILD_SETTINGS", "CODE_KEYS", "CODE_SETTINGS", "MACOS_BUILD_SETTINGS", "PACKAGE_SETTINGS", "REFUSED_SETTINGS", "sets_code_key"]
