"""Build tools' and package managers' settings the person's next build or install obeys (DOM-006 N11).

Two groups of :data:`..RUN_LATER_SETTINGS`, by what an agent's write there does later, OUTSIDE any
sandbox, when the PERSON runs the tool:

* :data:`BUILD_SETTINGS` — code the next build runs: Gradle's init scripts (and its ``init.d`` folder,
  :data:`BUILD_FOLDER`, a startup folder) run at every build; cargo's settings name programs a build
  runs (``build.rustc-wrapper``, a target's ``runner`` or ``linker``). An agent rarely writes these in
  everyday work: REFUSED, as git's settings are (DEC-080). Plain files only: Linux closes a refused
  group's files, never its globs.
* :data:`PACKAGE_SETTINGS` — where the next install fetches from (an index, a registry, a proxy, a
  mirror; Go's ``GOFLAGS``): pip, uv, poetry, conda, npm, yarn, gem, bundler, Maven, Gradle's
  properties, Go. ``npm login``, ``pip config set`` and ``go env -w`` write them as everyday work:
  FLAGGED.

Paths use ``{home}``. Pure data.
"""

from __future__ import annotations

BUILD_SETTINGS = ("{home}/.cargo/config.toml", "{home}/.cargo/config", "{home}/.gradle/init.gradle", "{home}/.gradle/init.gradle.kts")
BUILD_FOLDER = "{home}/.gradle/init.d"
PACKAGE_SETTINGS = ("{home}/.npmrc", "{home}/.yarnrc", "{home}/.yarnrc.yml", "{home}/.config/pip/pip.conf", "{home}/.pip/pip.conf",
                    "{home}/Library/Application Support/pip/pip.conf", "{home}/.config/uv/uv.toml",
                    "{home}/.config/pypoetry/config.toml", "{home}/Library/Application Support/pypoetry/config.toml",
                    "{home}/.condarc", "{home}/.gemrc", "{home}/.bundle/config", "{home}/.m2/settings.xml",
                    "{home}/.gradle/gradle.properties", "{home}/.config/go/env", "{home}/Library/Application Support/go/env")

__all__ = ["BUILD_FOLDER", "BUILD_SETTINGS", "PACKAGE_SETTINGS"]
