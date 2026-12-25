"""Every caller of the engine SDK in this repository calls only names the SDK really has (BB-LINUX-155).

The 1.10 namespace layout renamed and moved calls (``approvals.waiting`` became ``approvals.list``). A caller still
using an old name fails only when that line runs: ``blackbox approve`` crashed at the release tip. This test reads
every caller and checks each call made on an SDK object against the SDK's own names:

- Python (by its syntax tree): every file that reaches the SDK (the bundled client, ``kernel.bundled_sdk``, or the
  ``blackbox`` package): the plugin, its tests, the documentation's samples. A call ``<x>.<namespace>.<name>(...)``
  must name a method of that namespace (``bb.approvals.list``). ``<root>.<name>(...)`` on a variable the code uses for
  a client or a namespace must name a method of a client or of a namespace. The roots are ``bb``, and in the plugin's
  own code also ``engine`` (``approve(engine)``, with ``engine = bb.approvals``); in tests and samples ``engine`` is
  the FakeEngine.
- JavaScript and TypeScript (by pattern): the dashboard's pages and scripts, every shield's page, the companion app's
  plugin script and the OpenClaw bridge. A call is read when it hangs off a client: a root (``bb``, ``api``,
  ``client``) or a call's answer (``engine().agents.list()``). Every step of the chain must be a namespace, and the
  name called must be one of the last namespace's (camel-cased).
- The SDK's documentation pages, by the same pattern (its changelog is history and names the old calls on purpose).

The names come from the SDK itself: the namespaces an owner and an agent client hold, walked from the clients. A call
the SDK does not have fails here, naming its file, line and the namespace's real names.
"""

from __future__ import annotations

import ast
import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SDK_PYTHON = REPO / "plugins" / "blackbox" / "sdk" / "python"

#: The variable names code gives a client or a namespace of one (``bb = bundled_sdk.connect()``); the plugin's own code
#: also calls a namespace it was handed ``engine`` (``approve(engine)``, ``engine = bb.approvals``).
ROOTS = {"bb"}
PLUGIN_ROOTS = ROOTS | {"engine"}
#: Script names that hold a client or one of its namespaces (``api`` is what a page's ``V.agents()`` answers). WHY not
#: ``client``: the OpenClaw bridge's ``client`` is its graph node's and the pages' is the v1 loader module.
SCRIPT_ROOTS = ("bb", "api")
#: Python files that reach the SDK: a file with one of these is read.
REACHES_SDK = re.compile(r"bundled_sdk|blackbox_sdk_bundled|^\s*(?:import blackbox\b|from blackbox(?:\.| import))", re.MULTILINE)


def _names() -> tuple[dict[str, set[str]], set[str]]:
    """({namespace attribute: its public names}, every name a client or a namespace has), walked from the SDK's own
    owner and agent clients (nothing is connected)."""
    import sys
    if str(SDK_PYTHON) not in sys.path:
        sys.path.insert(0, str(SDK_PYTHON))
    from blackbox import client, namespaces
    by_namespace: dict[str, set[str]] = {}
    every: set[str] = set()

    def walk(holder: object, depth: int) -> None:
        every.update(name for name in dir(holder) if not name.startswith("_"))
        for name in dir(holder):
            value = None if name.startswith("_") else getattr(holder, name, None)
            if isinstance(value, namespaces._Namespace):
                by_namespace.setdefault(name, set()).update(each for each in dir(value) if not each.startswith("_"))
                if depth < 5:
                    walk(value, depth + 1)

    walk(client.Client(None), 0)
    walk(client.AgentClient(None), 0)
    return by_namespace, every


BY_NAMESPACE, EVERY = _names()


def _camel(name: str) -> str:
    return re.sub(r"_([a-z])", lambda found: found.group(1).upper(), name)


#: A method a TypeScript class of the SDK declares (``  withIdempotencyKey<R>(run...``), read from its source: the
#: TypeScript client has a few calls of its own.
TS_METHOD = re.compile(r"^\s+(?:async\s+)?([a-z]\w*)\s*(?:<[^>]*>)?\(", re.MULTILINE)
BY_NAMESPACE_TS = {_camel(space): {_camel(name) for name in names} for space, names in BY_NAMESPACE.items()}
EVERY_TS = {_camel(name) for name in EVERY} | {
    name for source in (REPO / "plugins/blackbox/sdk/typescript/src").glob("*.ts")
    for name in TS_METHOD.findall(source.read_text(encoding="utf-8"))}


def _tracked(*patterns: str) -> list[Path]:
    listed = subprocess.run(["git", "ls-files", "--", *patterns], cwd=REPO, capture_output=True, text=True, check=True)
    return [REPO / line for line in listed.stdout.splitlines() if line]


def _python_files() -> list[Path]:
    found = _tracked("plugins/blackbox/*.py", "tests/plugins/*.py", "tests/test_blackbox_*.py")
    sdk_itself = SDK_PYTHON / "blackbox"
    return [path for path in found if sdk_itself not in path.parents
            and REACHES_SDK.search(path.read_text(encoding="utf-8", errors="replace"))]


def _roots(path: Path) -> set[str]:
    relative = path.relative_to(REPO).as_posix()
    own = relative.startswith("plugins/blackbox/") and not relative.startswith("plugins/blackbox/docs/")
    return PLUGIN_ROOTS if own else ROOTS


def _python_calls(path: Path, roots: set[str] | None = None) -> list[tuple[int, str, str, str]]:
    """(line, how it was told: namespace or root, the namespace or root's name, the called name) of each call made on
    an SDK object in *path* (*roots*: the root names; by default, as :func:`_roots` gives for the file)."""
    roots = _roots(path) if roots is None else roots
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)) or node.func.attr.startswith("_"):
            continue
        receiver = node.func.value
        if isinstance(receiver, ast.Attribute) and receiver.attr in BY_NAMESPACE:
            found.append((node.lineno, "namespace", receiver.attr, node.func.attr))
        elif isinstance(receiver, ast.Name) and receiver.id in roots:
            found.append((node.lineno, "root", receiver.id, node.func.attr))
    return found


#: A call hanging off a client, in JavaScript or TypeScript: a root or a call's answer, the chain, the name called.
ROOTS_PATTERN = "|".join(SCRIPT_ROOTS)
JS_CALL = re.compile(rf"(?:\b(?:{ROOTS_PATTERN})|\))((?:\.[A-Za-z_]\w*)*)\.([A-Za-z_]\w*)\s*\(")


def _script_calls(line: str) -> list[tuple[str, str]]:
    """(the last namespace of the chain, or "" for a call on the root itself, the name called) of each call in *line*
    that hangs off a client through namespaces only (any other chain is another object's)."""
    found = []
    for match in JS_CALL.finditer(line):
        chain = [step for step in match.group(1).split(".") if step]
        if chain and all(step in BY_NAMESPACE_TS for step in chain):
            found.append((chain[-1], match.group(2)))
        elif not chain and match.group(0)[0] != ")":   # a call on the root itself (a client's, or a namespace's)
            found.append(("", match.group(2)))
    return found


def _known_in_script(holder: str, name: str) -> bool:
    return name in (BY_NAMESPACE_TS[holder] if holder else EVERY_TS)


def _script_files() -> list[Path]:
    return [path for path in _tracked("plugins/blackbox/*.js", "plugins/blackbox/*.html", "plugins/blackbox/*.mjs",
                                      "plugins/blackbox/*.ts", "integrations/openclaw/src/*.ts")
            if "sdk/typescript" not in path.as_posix()]


def _doc_files() -> list[Path]:
    return [path for path in _tracked("plugins/blackbox/docs/sdk/*.md", "plugins/blackbox/sdk/*.md")
            if path.name != "CHANGELOG.md"]


def _wrong(path: Path, line_number: int, kind: str, holder: str, name: str) -> str:
    real = BY_NAMESPACE.get(holder) if kind == "namespace" else None
    return f"{path.relative_to(REPO)}:{line_number}: {holder}.{name}() — the SDK has no {name} there" + (
        f" (bb.…{holder} has: {', '.join(sorted(real))})" if real else "")


def test_every_python_caller_calls_only_names_the_sdk_has():
    wrong = []
    files = _python_files()
    assert len(files) > 20, f"only {len(files)} Python callers found: the scope is wrong"
    for path in files:
        for line_number, kind, holder, name in _python_calls(path):
            known = BY_NAMESPACE[holder] if kind == "namespace" else EVERY
            if name not in known:
                wrong.append(_wrong(path, line_number, kind, holder, name))
    assert not wrong, "\n".join(wrong)


def test_every_script_and_page_calls_only_names_the_sdk_has():
    wrong = []
    files = _script_files()
    assert len(files) > 10, f"only {len(files)} scripts and pages found: the scope is wrong"
    for path in files:
        for line_number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            for holder, name in _script_calls(line):
                if not _known_in_script(holder, name):
                    wrong.append(_wrong(path, line_number, "script", holder, name))
    assert not wrong, "\n".join(wrong)


def test_every_sample_in_the_sdks_documentation_calls_only_names_the_sdk_has():
    wrong = []
    for path in _doc_files():
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for holder, name in _script_calls(line):   # a Python sample's names are snake_case, a TypeScript one's camel
                if not _known_in_script(holder, name) and name not in (BY_NAMESPACE.get(holder, set()) if holder else EVERY):
                    wrong.append(_wrong(path, line_number, "doc", holder, name))
    assert not wrong, "\n".join(wrong)


@pytest.mark.parametrize("planted, caught", [
    ("engine.waiting()", "root"),
    ("bb.approvals.waiting()", "namespace"),
    ("bb.settings.update(mode='audit')", "namespace"),
])
def test_the_python_guard_catches_an_old_name_planted_in_a_caller(tmp_path, planted, caught):
    """The guard itself, proven red: an old 1.10 name planted in a caller is found."""
    caller = tmp_path / "caller.py"
    caller.write_text(f"from plugins.blackbox.kernel import bundled_sdk\n\ndef run(bb, engine):\n    {planted}\n",
                      encoding="utf-8")
    calls = _python_calls(caller, PLUGIN_ROOTS)
    assert calls and all(kind == caught for _line, kind, _holder, _name in calls)
    assert any(name not in (BY_NAMESPACE[holder] if kind == "namespace" else EVERY) for _l, kind, holder, name in calls)


def test_the_script_guard_catches_an_old_name_planted_in_a_page():
    for planted, call in (("V.approvals().then(function (api) { return api.waiting(); });", ("", "waiting")),
                          ("return engine().approvals.waiting();", ("approvals", "waiting")),
                          ("await bb.shields.network.freezeMachine({});", ("network", "freezeMachine"))):
        assert call in _script_calls(planted) and not _known_in_script(*call), planted
