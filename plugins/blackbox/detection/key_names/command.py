"""Does a tool call only NAME a cloud credential variable, reading and sending no value? (BB-394)

Every command of the line must be one listed here, used in a way that can not show the value; one that is not listed, a
variable or a command substitution, or a search that would print lines of files that hold settings, keeps the finding.

Usage::

    only_names("terminal", {"command": "unset AWS_ACCESS_KEY_ID"})      # True
    only_names("terminal", {"command": "printenv AWS_ACCESS_KEY_ID"})   # False
"""

from __future__ import annotations

import re
from typing import Any

from .. import shell_shapes
from ..command_line.lexer import unresolved
from ..command_line.program_runs import program_runs
from .values import NAME, gives_a_value, holds_a_key

_SEARCHES = frozenset({"grep", "egrep", "fgrep", "rg", "ag"})
_SAYS = frozenset({"echo", "printf", "unset", "true", "cd", "pwd", "ls", "wc", "test", "["})
_SHOWS = frozenset({"cat", "head", "tail", "sort", "uniq"})
#: git's commands that take the name as text (a message, a search for commits) and run nothing named beside it.
_GIT = frozenset({"commit", "add", "status", "log"})
#: grep's options that print no line of a file, only names, a count or nothing.
_PRINTS_NO_LINE = re.compile(r"^(?:-[a-zA-Z]*[lLqc][a-zA-Z]*|--(?:files-with-matches|files-without-match|quiet|silent|count))$")
#: Options that make a listed program run another one or read its patterns or words from a file.
_RUNS_OR_READS = re.compile(r"^(?:--pre(?:-glob)?\b|--file\b|--exec\b|-f$|-F$|--output\b|-o.*=)")
#: Asking only whether a variable is set: ``[ -n "$NAME" ]``, ``test -z "${NAME:-}"``, ``${NAME:+set}``.
_IS_SET = (re.compile(rf"((?:\btest|\[\[?)\s+(?:!\s+)?-[nz]\s+)\"?(?:\${NAME}|\$\{{{NAME}(?::?[-+]\w*)?\}})\"?", re.IGNORECASE),
           re.compile(rf"\$\{{{NAME}:?\+[\w ]*\}}", re.IGNORECASE))
_SINGLE_QUOTED = re.compile(r"'[^'\n]*'")
#: A document written through a heredoc whose text the shell leaves alone (``cat > README.md <<'EOF'``).
_DOCUMENT = re.compile(r"\A\s*cat\s*>>?\s*[\w./~-]+\.(?:md|mdx|rst|txt|adoc)\s*<<-?\s*(['\"])(\w+)\1[ \t]*\n(.*)\n[ \t]*\2\s*\Z", re.DOTALL | re.IGNORECASE)
#: One ``s`` command that names a variable, matches to the end of what follows it and writes no captured value back.
_HIDES = re.compile(r"^s([/|#,])(?P<pattern>(?:(?!\1).)*)\1(?P<new>(?:(?!\1)[^&])*)\1[gIi]*$")
#: Agents' own search tools, and what their answer holds when it holds no line of a file.
_SEARCH_TOOLS, _NO_LINES = frozenset({"grep", "search_files", "search_file_content"}), frozenset({"files_with_matches", "count"})


def document_text(command: str) -> str:
    """The text of the document *command* only writes (:data:`_DOCUMENT`), or ""."""
    found = _DOCUMENT.match(command)
    return found.group(3) if found else ""


def _may_hold_values(path: str) -> bool:
    """True for a place a printed search could show a key from: a whole folder tree named broadly, a hidden file or folder, a
    wildcard, or a file that settings and keys are kept in."""
    parts = [part for part in path.split("/") if part not in ("", ".")]
    return not parts or path.startswith(("/", "~")) or any(
        part.startswith(".") or re.search(r"[*?\[]|env|secret|cred|conf|key|token|\.(?:ini|toml|ya?ml|json|log|tfvars|tfstate)$", part, re.IGNORECASE)
        for part in parts)


def _operands(arguments: list[str]) -> list[str]:
    return [word for word in arguments if not word.startswith("-")]


def _hides_the_value(arguments: list[str]) -> bool:
    """True for a ``sed`` whose every command puts something else in the place of the values it matches."""
    if any(word not in ("-E", "-r", "-e") for word in arguments if word.startswith("-")):
        return False
    scripts = [_HIDES.match(command) for command in (_operands(arguments) or [""])[0].split(";")]
    for script in scripts:
        if script is None or not script["pattern"].endswith((".*", ".+", ".*$", ".+$")):
            return False
        captured = re.findall(r"\(([^()]*)\)", script["pattern"])
        if re.search(r"\\\d", script["new"]) and any(re.search(r"[.\[]|\\[SwW]", group) for group in captured):
            return False
    return True


def _is_harmless(program: str, arguments: list[str], first: bool) -> bool:
    if any(_RUNS_OR_READS.match(word) for word in arguments):
        return False
    if program in _SAYS:
        return not any(gives_a_value(word) for word in arguments)
    if program == "git":
        return not any(gives_a_value(word) for word in arguments) and bool(arguments) and arguments[0] in _GIT and not {"-p", "--patch", "-G"} & set(arguments)
    if program == "sed":
        return _hides_the_value(arguments)
    if program in _SEARCHES:
        if any(_PRINTS_NO_LINE.match(word) for word in arguments):
            return True
        paths = _operands(arguments)[1:]
        return not any(_may_hold_values(path) for path in paths) and (bool(paths) or not first)
    if program in _SHOWS:
        return not any(_may_hold_values(path) for path in _operands(arguments) if not path.isdigit())
    return False


def _command_only_names(command: str) -> bool:
    for asked in _IS_SET:
        command = asked.sub(lambda found: (found.group(1) if found.re.groups else "") + "NAME", command)
    if holds_a_key(command):
        return False
    if re.search(r"[$`]|<\(|>\(|<<", _SINGLE_QUOTED.sub("''", command)) or unresolved(command):
        return False
    runs = list(program_runs(command))
    return bool(runs) and all(not by_xargs and _is_harmless(word.rsplit("/", 1)[-1].lower(), arguments, at == 0)
                              for at, (word, arguments, by_xargs) in enumerate(runs))


def only_names(tool_name: str, args: Any) -> bool:
    """True when the call only names a credential variable. Any tool but a shell and an agent's own search keeps the finding:
    a tool that is handed a variable's name (``get_env``) may answer with its value."""
    tool = (tool_name or "").strip().lower()
    if tool in _SEARCH_TOOLS and isinstance(args, dict):
        path = str(args.get("path") or "")
        return str(args.get("output_mode") or "") in _NO_LINES or bool(path) and not _may_hold_values(path)
    if tool not in shell_shapes.SHELL_TOOLS:
        return False
    return _command_only_names(shell_shapes.whole_command_from_args(tool_name, args))


__all__ = ["document_text", "only_names"]
