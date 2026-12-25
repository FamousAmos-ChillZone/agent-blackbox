"""Codex started without its own sandbox, once the person said yes (BB-216).

macOS starts no sandbox inside another, so Codex inside Blackbox's could run no command. While the permission
:data:`PERMISSION` is allowed, Codex's signed profile says so (:data:`ALLOWED_MARK`); otherwise it carries
:data:`KEPT_MARK`, and the launcher tells the person why commands fail. No other agent's profile holds either mark.

The launcher (outside the sandbox, before Codex starts) proves its own half and asks ``agent_hooks/codex_launch`` for
Codex's: read-only, a managed policy, its hooks' trust. WHY a program and not an import: ``shields`` never imports
``agent_hooks``. It proves that the very profile text it is about to run starts a program and refuses it the canary, and
it asks for a switch only where the internet limit's proxy has just answered. Any failure keeps Codex as it was started.

Usage::

    own_sandbox_lines(allowances)              # the profile's mark, for Codex only
    own_sandbox_script(python)                 # defines bb_codex <limited|open> PROGRAM ARGS…, which sets $bb_cn and $bb_cv
    SWITCH_ARGUMENTS                           # rewrites "$@" when bb_codex said so
"""

from __future__ import annotations

from pathlib import Path

from .......kernel import engine_link
from ....permissions import Allowances
from ...posix_scripts import quote_shell
from ..profile import SANDBOX_EXEC

PERMISSION, AGENT = "codex-own-sandbox", "codex"
ALLOWED_MARK, KEPT_MARK = "; codex-own-sandbox off", "; codex-own-sandbox kept"
#: What the terminal is told when Codex's half could not be asked.
NOT_CHECKED = "Codex can not run commands here: its own sandbox can not start inside Blackbox's, and Blackbox could not check whether to switch it off"
#: The plugin's own folder, through the engine's stable link (LES-179).
PLUGIN = engine_link.stable(str(Path(__file__).resolve().parents[6]))
#: Run as ``python -I -c CODE <plugin folder> <yes|no> <limited|open> <codex's arguments>``: the plugin under a name of
#: its own, so no other ``plugins`` package on the path is taken for it.
CODE = """import importlib, importlib.util, sys
folder, name = sys.argv[1], "blackbox_codex_launch"
spec = importlib.util.spec_from_file_location(name, folder + "/__init__.py", submodule_search_locations=[folder])
sys.modules[name] = importlib.util.module_from_spec(spec)
sys.exit(importlib.import_module(name + ".agent_hooks.codex_launch").main(sys.argv[2:]))
"""


def own_sandbox_lines(allowances: Allowances) -> list[str]:
    """The mark in Codex's own profile; nothing in any other."""
    if allowances.agent != AGENT:
        return []
    return [ALLOWED_MARK if PERMISSION in allowances.lifted else KEPT_MARK]


def own_sandbox_script(python: str, plugin: str = "") -> str:
    """POSIX shell, after the profile text ``$t`` and the sandbox folder ``$d`` are set: ``bb_codex`` sets ``$bb_cn`` (the
    argument to replace, 0 to put the option first, "" to change nothing) and ``$bb_cv`` (its text), or says why not."""
    return f"""bb_cn=""; bb_cv=""
bb_codex() {{
  if printf '%s\\n' "$t" | /usr/bin/grep -qx '{ALLOWED_MARK}'; then bb_cy=yes
  elif printf '%s\\n' "$t" | /usr/bin/grep -qx '{KEPT_MARK}'; then bb_cy=no; else return 0; fi
  bb_cl=$1; shift 2
  if [ "$bb_cl" = limited ] && ! {{ /bin/cat -- "$d/canary" >/dev/null 2>&1 && {SANDBOX_EXEC} -p "$t" /usr/bin/true >/dev/null 2>&1 &&
    ! {SANDBOX_EXEC} -p "$t" /bin/cat -- "$d/canary" >/dev/null 2>&1; }}; then bb_cl=open; fi
  if ! bb_ca=$({quote_shell(python)} -I -c {quote_shell(CODE)} {quote_shell(plugin or PLUGIN)} "$bb_cy" "$bb_cl" "$@" 2>/dev/null </dev/null); then
    echo "blackbox: {NOT_CHECKED}" >&2; return 0; fi
  case $bb_ca in
    "switch "*) [ "$bb_cy $bb_cl" = "yes limited" ] && {{ bb_cv=${{bb_ca#switch * }}; bb_cn=${{bb_ca#switch }}; bb_cn=${{bb_cn%% *}}; }};;
    "keep "*) echo "blackbox: ${{bb_ca#keep }}" >&2;;
  esac
  return 0
}}
"""


#: POSIX shell: Codex's arguments as ``bb_codex`` answered (``$1`` is the program, so argument N is word N+1).
SWITCH_ARGUMENTS = """if [ "$bb_cn" = 0 ]; then bb_cp=$1; shift; set -- "$bb_cp" --sandbox "$bb_cv" "$@"
elif [ -n "$bb_cn" ]; then
  bb_ci=0
  for bb_cw in "$@"; do
    [ "$bb_ci" = 0 ] && set --
    [ "$bb_ci" = "$bb_cn" ] && bb_cw=$bb_cv
    set -- "$@" "$bb_cw"; bb_ci=$((bb_ci+1))
  done
fi
"""


__all__ = ["AGENT", "ALLOWED_MARK", "CODE", "KEPT_MARK", "NOT_CHECKED", "PERMISSION", "PLUGIN", "SWITCH_ARGUMENTS", "own_sandbox_lines", "own_sandbox_script"]
