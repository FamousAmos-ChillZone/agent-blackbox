"""No test runs a real program from inside a ``.app`` bundle on a person's Mac (structural guard).

WHY: starting a copied or linked Mach-O program from an incomplete, unsigned bundle
(``tmp/Firefox.app/Contents/MacOS/firefox``) makes macOS assess that bundle, and the founder got
"'Firefox' is damaged and can't be opened. Move to Trash?" every time the session-gate test ran on his
Mac. Such a case belongs to the test Macs only: it runs only with ``BLACKBOX_LIVE_PROBES=1``, like the
other probes a person would see.

What counts: a test function under tests/plugins that builds a bundle program path (a relative
``….app/Contents/MacOS/…`` string, or ``"Contents" / "MacOS"`` as path parts; a real app's absolute path
named in text, ``/Applications/…``, is not built) AND copies or links
a program (``shutil.copy*``, ``os.link``, ``os.symlink``, ``symlink_to``, ``hardlink_to``). A shell script
written into a bundle (``write_text("#!/bin/sh …")``) runs ``/bin/sh``, a signed system program, and is
left alone. The gate is the name ``BLACKBOX_LIVE_PROBES`` in the function, its decorators, or a
module-level name it uses. Scope: tests/plugins only (the Blackbox tests); Hermes' own tests mock their
launches.
"""

from __future__ import annotations

import ast
from pathlib import Path

HERE = Path(__file__).resolve().parent
GATE = "BLACKBOX_LIVE_PROBES"
BUNDLE_PROGRAM = ".app/Contents/MacOS"
COPIES = {"copy", "copy2", "copyfile", "link", "symlink", "symlink_to", "hardlink_to"}


def _names_bundle_program(node: ast.AST) -> bool:
    for item in ast.walk(node):
        if (isinstance(item, ast.Constant) and isinstance(item.value, str) and BUNDLE_PROGRAM in item.value
                and not item.value.startswith("/") and not any(ch.isspace() for ch in item.value)):
            return True   # a relative bundle path a test joins onto its own folder, not a real app named in text
        if (isinstance(item, ast.BinOp) and isinstance(item.op, ast.Div) and isinstance(item.right, ast.Constant)
                and item.right.value == "MacOS"):
            return True
    return False


def _copies_a_program(node: ast.AST) -> bool:
    for item in ast.walk(node):
        if isinstance(item, ast.Call):
            called = item.func
            name = called.attr if isinstance(called, ast.Attribute) else called.id if isinstance(called, ast.Name) else ""
            if name in COPIES:
                return True
    return False


def _gated_names(tree: ast.Module, source: str) -> set[str]:
    """Module-level names whose definition carries the live-probe gate (a skipif mark, a constant)."""
    gated: set[str] = set()
    for item in tree.body:
        if isinstance(item, (ast.Assign, ast.AnnAssign)) and GATE in (ast.get_source_segment(source, item) or ""):
            targets = item.targets if isinstance(item, ast.Assign) else [item.target]
            gated.update(target.id for target in targets if isinstance(target, ast.Name))
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and GATE in (ast.get_source_segment(source, item) or ""):
            gated.add(item.name)
    return gated


def _is_gated(function: ast.AST, source: str, gated: set[str]) -> bool:
    segments = [ast.get_source_segment(source, function) or ""]
    segments += [ast.get_source_segment(source, decorator) or "" for decorator in getattr(function, "decorator_list", [])]
    if any(GATE in segment for segment in segments):
        return True
    return any(isinstance(item, ast.Name) and item.id in gated for item in ast.walk(function))


def ungated_bundle_runs(source: str) -> list[str]:
    """The test functions in *source* that put a real program in a bundle with no live-probe gate."""
    tree = ast.parse(source)
    gated = _gated_names(tree, source)
    found = []
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if _names_bundle_program(function) and _copies_a_program(function) and not _is_gated(function, source, gated):
            found.append(function.name)
    return found


def test_no_test_runs_a_copied_program_from_a_bundle_without_the_live_probe_gate():
    offenders = {path.name: names for path in sorted(HERE.glob("test_*.py")) if path.name != Path(__file__).name
                 if (names := ungated_bundle_runs(path.read_text(encoding="utf-8")))}
    assert offenders == {}, f"gate these with BLACKBOX_LIVE_PROBES=1 (test Macs only): {offenders}"


def test_the_guard_finds_the_case_that_showed_the_dialog_and_passes_its_safe_forms():
    shown = ('@pytest.mark.parametrize("where", ["Firefox.app/Contents/MacOS/firefox"])\n'
             'def test_x(tmp_path, where):\n    shutil.copy("/bin/sleep", tmp_path / where)\n')
    assert ungated_bundle_runs(shown) == ["test_x"]
    parts = 'def test_y(tmp_path):\n    os.symlink(sys.executable, tmp_path / "A.app" / "Contents" / "MacOS" / "a")\n'
    assert ungated_bundle_runs(parts) == ["test_y"]
    gated = ('LIVE = pytest.mark.skipif(os.environ.get("BLACKBOX_LIVE_PROBES") != "1", reason="x")\n'
             '@pytest.mark.parametrize("where", [pytest.param("Firefox.app/Contents/MacOS/firefox", marks=LIVE)])\n'
             'def test_x(tmp_path, where):\n    shutil.copy("/bin/sleep", tmp_path / where)\n')
    assert ungated_bundle_runs(gated) == []
    script = ('def test_z(tmp_path):\n    p = tmp_path / "A.app" / "Contents" / "MacOS" / "a"\n'
              '    p.write_text("#!/bin/sh\\n", encoding="utf-8")\n')
    assert ungated_bundle_runs(script) == []
    in_text = ('def test_v(tmp_path):\n    (tmp_path / "b").symlink_to(tmp_path / "c")\n'
               '    (tmp_path / "h").write_text("#!/bin/sh\\nexec /Applications/Hermes.app/Contents/MacOS/hermes\\n")\n')
    assert ungated_bundle_runs(in_text) == []
    named_only = 'def test_w():\n    assert judge("/Applications/Brave.app/Contents/MacOS/Brave")\n'
    assert ungated_bundle_runs(named_only) == []
