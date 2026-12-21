"""The TypeScript client's own checks (engine SDK P6). Its behaviour is held to the shared contract by the
conformance suite (``test_blackbox_sdk_conformance.py``), which runs every scenario on both clients.

Contracts:
- the committed ``src/models.ts`` is exactly what the engine's records and route table generate;
- the TypeScript sources type-check (``tsc --noEmit``).
"""

from __future__ import annotations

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
