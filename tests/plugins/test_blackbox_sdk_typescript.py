"""The TypeScript client's own checks (engine SDK P6). Its behaviour is held to the shared contract by the
conformance suite (``test_blackbox_conformance.py``), which runs every scenario on both clients.

Contracts:
- the committed ``src/models.ts`` is exactly what the engine's records and route table generate;
- the TypeScript sources type-check (``tsc --noEmit``), its ``test/types.ts`` type contract included;
- the guard's shell tools are the engine's own list.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from plugins.blackbox.engine import contract

REPO = Path(__file__).resolve().parents[2]
TS = REPO / "plugins" / "blackbox" / "sdk" / "typescript"
TSC = REPO / "node_modules" / ".bin" / "tsc"

#: The type check's run limit, well inside the runner's per-file limit (LES-268).
RUN_SECONDS = 60


def test_the_committed_typescript_models_are_what_the_source_generates():
    committed = (TS / "src" / "models.ts").read_text(encoding="utf-8")
    assert committed == contract.typescript_models_text(), "run: python -m plugins.blackbox.engine.contract"


@pytest.mark.skipif(not TSC.exists(), reason="typescript not installed")
def test_the_typescript_sources_type_check():
    result = subprocess.run([str(TSC), "--noEmit", "-p", str(TS)], capture_output=True, text=True,
                            timeout=RUN_SECONDS, check=False)
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_guards_shell_tools_are_the_engines():
    """The TypeScript guard sends a shell tool's one string as ``{command}``; which tools those are is the engine's
    list (``detection.shell_shapes.SHELL_TOOLS``), and the two must stay one (LES-137)."""
    from plugins.blackbox.detection import shell_shapes
    script = (f"import({json.dumps((TS / 'dist' / 'agent.js').as_uri())})"
              ".then((m) => console.log(JSON.stringify([...m.SHELL_TOOLS])))")
    shown = subprocess.run([shutil.which("node"), "--input-type=module", "-e", script], capture_output=True, text=True,
                           timeout=RUN_SECONDS, check=True).stdout
    assert set(json.loads(shown)) == set(shell_shapes.SHELL_TOOLS)
