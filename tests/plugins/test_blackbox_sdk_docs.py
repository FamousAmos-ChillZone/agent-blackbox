"""The engine SDK's docs (``plugins/blackbox/docs/sdk/``) show code that runs as it is (DEC-262, DEC-263).

Contracts:
- every code block a page marks ``<!-- sample: <lang>/<file> -->`` is that sample file, byte for byte;
- every sample file is shown on a page, and every sample has a scenario here;
- each Python sample, run as its own program against the FakeEngine (``BLACKBOX_HOME`` names the fake's
  home, as a developer's machine would), prints exactly the block its page marks ``<!-- output: <name> -->``;
- each TypeScript sample, imported by its published package name, prints the same;
- every relative link between the pages resolves, and every image has alt text.

A sample with no engine (``fail_open``) runs with ``BLACKBOX_HOME`` naming an empty folder.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

import pytest

REPO = Path(__file__).resolve().parents[2]
DOCS = REPO / "plugins" / "blackbox" / "docs" / "sdk"
SAMPLES = DOCS / "samples"
SDK_PY = REPO / "plugins" / "blackbox" / "sdk" / "python"
SDK_TS = REPO / "plugins" / "blackbox" / "sdk" / "typescript"
TSX = REPO / "node_modules" / ".bin" / "tsx"
TS_PACKAGE = "@umanitek/blackbox-sdk"
#: One sample's run limit, well inside the runner's per-file limit (LES-268).
RUN_SECONDS = 60
if str(SDK_PY) not in sys.path:
    sys.path.insert(0, str(SDK_PY))

from blackbox_sdk.models import Finding, Verdict
from blackbox_sdk.testing import FakeEngine

MARKED_BLOCK = re.compile(r"<!-- (sample|output): ([\w./-]+) -->\n```[\w-]*\n(.*?)```", re.DOTALL)
LINK = re.compile(r"(!?)\[([^\]]*)\]\(([^)\s]+)\)")
needs_node = pytest.mark.skipif(not TSX.exists() or shutil.which("node") is None, reason="tsx/node not installed")


@dataclass(frozen=True)
class Scenario:
    """How one sample is run: what the fake engine answers, or no engine at all."""

    verdict: Optional[Verdict] = None
    engine: bool = True
    standalone: bool = False   # the sample starts its own engine


FLAGGED = Verdict(decision="flag", message="This package is new; check it before you rely on it.",
                  findings=(Finding(id="f-1", category="package", severity="medium",
                                    title="New package with few downloads"),))
SCENARIOS: dict[str, Scenario] = {
    "quickstart": Scenario(Verdict(decision="block", message="Blocked: this downloads a script and runs it straight away.")),
    "connect_owner": Scenario(),
    "connect_agent": Scenario(),
    "check_command": Scenario(FLAGGED),
    "fail_open": Scenario(engine=False),
    "try_test_engine": Scenario(standalone=True),
}


def _blocks(kind: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for page in sorted(DOCS.glob("*.md")):
        for marked, name, body in MARKED_BLOCK.findall(page.read_text(encoding="utf-8")):
            if marked == kind:
                assert name not in found or found[name] == body, f"{page.name}: two different blocks for {name}"
                found[name] = body
    return found


def _samples(language: str, suffix: str) -> list[Path]:
    return sorted((SAMPLES / language).glob(f"*{suffix}"))


def _run(scenario: Scenario, command: Callable[[dict], subprocess.CompletedProcess], tmp_path: Path) -> str:
    base = {name: os.environ[name] for name in ("PATH", "HOME", "TMPDIR", "LANG") if name in os.environ}
    base["PYTHONPATH"] = str(SDK_PY)
    if scenario.standalone or not scenario.engine:
        empty = tmp_path / "no-engine"
        empty.mkdir()
        result = command({**base, "BLACKBOX_HOME": str(empty)})
    else:
        with FakeEngine() as fake:
            if scenario.verdict is not None:
                fake.script_check(scenario.verdict)
            result = command({**base, "BLACKBOX_HOME": str(fake.home)})
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


def test_every_sample_a_page_shows_is_the_sample_file_as_it_is():
    shown = _blocks("sample")
    assert shown, "no page shows a sample"
    for name, body in shown.items():
        path = SAMPLES / name
        assert path.is_file(), f"a page shows {name}, which is not a sample file"
        assert body == path.read_text(encoding="utf-8"), f"the page's copy of {name} differs from the file"


def test_every_sample_file_is_shown_on_a_page_and_has_a_scenario_and_an_output():
    shown, outputs = _blocks("sample"), _blocks("output")
    for path in _samples("python", ".py") + _samples("typescript", ".ts"):
        relative = path.relative_to(SAMPLES).as_posix()
        assert relative in shown, f"{relative} is on no page"
        assert path.stem in SCENARIOS, f"{relative} has no scenario in this test"
        assert path.stem in outputs, f"no page shows what {relative} prints"


@pytest.mark.parametrize("sample", _samples("python", ".py"), ids=lambda path: path.stem)
def test_a_python_sample_prints_what_its_page_shows(sample: Path, tmp_path: Path):
    def command(env: dict) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(sample)], cwd=tmp_path, env=env, capture_output=True, text=True,
                              timeout=RUN_SECONDS, check=False)

    assert _run(SCENARIOS[sample.stem], command, tmp_path) == _blocks("output")[sample.stem]


@needs_node
@pytest.mark.parametrize("sample", _samples("typescript", ".ts"), ids=lambda path: path.stem)
def test_a_typescript_sample_prints_what_its_page_shows(sample: Path, tmp_path: Path):
    project = tmp_path / "project"
    (project / "node_modules" / "@umanitek").mkdir(parents=True)
    (project / "node_modules" / TS_PACKAGE).symlink_to(SDK_TS)
    (project / "package.json").write_text('{"type": "module"}\n', encoding="utf-8")
    shutil.copy(sample, project / sample.name)

    def command(env: dict) -> subprocess.CompletedProcess:
        return subprocess.run([str(TSX), sample.name], cwd=project, env=env, capture_output=True, text=True,
                              timeout=RUN_SECONDS, check=False)

    assert _run(SCENARIOS[sample.stem], command, tmp_path) == _blocks("output")[sample.stem]


def test_every_link_between_the_pages_resolves_and_every_image_has_alt_text():
    for page in sorted(DOCS.glob("*.md")):
        for image, text, target in LINK.findall(page.read_text(encoding="utf-8")):
            if image:
                assert text.strip(), f"{page.name}: an image with no alt text ({target})"
            if "://" in target or target.startswith("#"):
                continue
            assert (page.parent / target.split("#")[0]).exists(), f"{page.name}: broken link {target}"
