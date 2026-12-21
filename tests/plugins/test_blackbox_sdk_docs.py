"""The engine SDK's docs (``plugins/blackbox/docs/sdk/``) show code that runs as it is (DEC-262, DEC-263).

Contracts:
- every code block a page marks ``<!-- sample: <lang>/<file> -->`` is that sample file, byte for byte;
- every sample file is shown on a page, and every sample has a scenario here;
- each Python sample, run as its own program against the FakeEngine (``BLACKBOX_HOME`` names the fake's
  home, as a developer's machine would), prints exactly the block its page marks ``<!-- output: <name> -->``;
- each TypeScript sample, imported by its install name (``@umanitek/blackbox``) and run by plain Node when it
  runs TypeScript itself (22.18+; the page says so), else by tsx, prints the same;
- the testing page's runner (``run_with_test_engine``), given the quickstart sample, prints what the quickstart
  shows: the pages' "run it against the test engine" note is a recipe that works, not a promise;
- every error code (each the engine may send, and each the client raises itself) has one help page under
  ``errors/``, which names the class the client raises for it and, for an engine code, whether it is safe to retry
  exactly as the engine's table says; the index lists every page, and no page names an unknown code;
- every relative link between the pages resolves (its #anchor too), and every image has alt text.

A sample with no engine (``fail_open``) runs with ``BLACKBOX_HOME`` naming an empty folder: ``connect()`` must still
return a client (DEC-278). A sample that starts its own engine (``fake_engine``) runs the same way.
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
TS_PACKAGE = "@umanitek/blackbox"
#: The first Node that runs a .ts file with no flag (type stripping), as the quickstart says.
NODE_RUNS_TYPESCRIPT = (22, 18)
#: One sample's run limit, well inside the runner's per-file limit (LES-268).
RUN_SECONDS = 60
if str(SDK_PY) not in sys.path:
    sys.path.insert(0, str(SDK_PY))

from blackbox.models import Finding, Verdict
from blackbox import errors as client_errors
from blackbox.testing import FakeEngine

from plugins.blackbox.engine.errors import CODES, RETRYABLE

MARKED_BLOCK = re.compile(r"<!-- (sample|output): ([\w./-]+) -->\n```[\w-]*\n(.*?)```", re.DOTALL)
LINK = re.compile(r"(!?)\[([^\]]*)\]\(([^)\s]+)\)")


def _node_version() -> tuple[int, ...]:
    node = shutil.which("node")
    if node is None:
        return ()
    found = re.match(r"v(\d+)\.(\d+)", subprocess.run([node, "--version"], capture_output=True, text=True,
                                                         check=False).stdout)
    return (int(found.group(1)), int(found.group(2))) if found else ()


NODE = _node_version()
#: How a TypeScript sample is run: as the quickstart tells a developer (plain Node), or by tsx on an older Node.
TS_RUNNER = ["node"] if NODE >= NODE_RUNS_TYPESCRIPT else [str(TSX)]
needs_node = pytest.mark.skipif(not NODE or (NODE < NODE_RUNS_TYPESCRIPT and not TSX.exists()),
                                reason="node (22.18+, or tsx) not installed")


@dataclass(frozen=True)
class Scenario:
    """How one sample is run: what the fake engine answers, or no engine at all."""

    verdict: Optional[Verdict] = None
    engine: bool = True
    standalone: bool = False   # the sample starts its own engine
    runs: str = ""             # the sample takes another sample (this stem) as its argument
    events: tuple[tuple[str, str], ...] = ()   # (kind, summary) the engine has logged before the sample starts
    files: tuple[tuple[str, str], ...] = ()    # (name, text) in the sample's folder, as a past run left them
    trouble: str = ""          # FakeEngine.trouble_on_check


FLAGGED = Verdict(decision="flag", message="This package is new; check it before you rely on it.",
                  findings=(Finding(id="f-1", category="package", severity="medium",
                                    title="New package with few downloads"),))
SCENARIOS: dict[str, Scenario] = {
    "quickstart": Scenario(Verdict(decision="block", message="Blocked: this downloads a script and runs it straight away.")),
    "connect_owner": Scenario(),
    "connect_agent": Scenario(),
    "check_command": Scenario(FLAGGED),
    "fail_open": Scenario(engine=False),
    "agent_guard": Scenario(Verdict(decision="block", message="This command deletes files.")),
    "agent_check": Scenario(),
    "fake_engine": Scenario(standalone=True),
    "run_with_test_engine": Scenario(standalone=True, runs="quickstart"),
    # A cursor saved before the engine's log was reset: the stream must say events were missed, then go on.
    "events_stream": Scenario(events=(("finding", "Risky install script"), ("ask", "Codex asks to reach github.com")),
                              files=(("events.cursor", "e000000.4"),)),
    "events_on": Scenario(events=(("ask", "Codex asks to reach github.com"), ("finding", "Risky install script"))),
    "connection_lost": Scenario(trouble="dropped"),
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


def _run(scenario: Scenario, command: Callable[[dict], subprocess.CompletedProcess], tmp_path: Path,
         workdir: Path) -> str:
    for name, text in scenario.files:
        (workdir / name).write_text(text, encoding="utf-8")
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
            for kind, summary in scenario.events:
                fake.emit(kind, summary=summary)
            fake.trouble_on_check = scenario.trouble or None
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
        scenario = SCENARIOS[sample.stem]
        argument = [str(SAMPLES / "python" / f"{scenario.runs}.py")] if scenario.runs else []
        return subprocess.run([sys.executable, str(sample), *argument], cwd=tmp_path, env=env, capture_output=True, text=True,
                              timeout=RUN_SECONDS, check=False)

    assert _run(SCENARIOS[sample.stem], command, tmp_path, tmp_path) == _blocks("output")[sample.stem]


@needs_node
@pytest.mark.parametrize("sample", _samples("typescript", ".ts"), ids=lambda path: path.stem)
def test_a_typescript_sample_prints_what_its_page_shows(sample: Path, tmp_path: Path):
    project = tmp_path / "project"
    (project / "node_modules" / "@umanitek").mkdir(parents=True)
    (project / "node_modules" / TS_PACKAGE).symlink_to(SDK_TS)
    (project / "package.json").write_text('{"type": "module"}\n', encoding="utf-8")
    shutil.copy(sample, project / sample.name)
    scenario = SCENARIOS[sample.stem]
    argument = [f"{scenario.runs}.ts"] if scenario.runs else []
    if scenario.runs:
        shutil.copy(SAMPLES / "typescript" / argument[0], project / argument[0])

    def command(env: dict) -> subprocess.CompletedProcess:
        return subprocess.run([*TS_RUNNER, sample.name, *argument], cwd=project, env=env, capture_output=True, text=True,
                              timeout=RUN_SECONDS, check=False)

    assert _run(SCENARIOS[sample.stem], command, tmp_path, project) == _blocks("output")[sample.stem]


def test_every_link_between_the_pages_resolves_and_every_image_has_alt_text():
    for page in sorted(DOCS.rglob("*.md")):
        for image, text, target in LINK.findall(page.read_text(encoding="utf-8")):
            if image:
                assert text.strip(), f"{page.name}: an image with no alt text ({target})"
            if "://" in target or target.startswith("#"):
                continue
            file, _, anchor = target.partition("#")
            assert (page.parent / file).exists(), f"{page.name}: broken link {target}"
            if anchor and file.endswith(".md"):
                assert anchor in _anchors(page.parent / file), f"{page.name}: no heading for #{anchor} in {file}"


def _anchors(page: Path) -> set[str]:
    """The #anchors a Markdown viewer gives a page's headings (lower case, punctuation dropped, spaces to dashes)."""
    headings = re.findall(r"^#+ (.+)$", page.read_text(encoding="utf-8"), re.MULTILINE)
    return {re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-") for heading in headings}


ERRORS = DOCS / "errors"


def _client_classes() -> dict[str, type]:
    """Each code the client knows, with the class it raises: the engine's codes by its table, the rest by default."""
    classes = {cls.default_code: cls for cls in vars(client_errors).values()
               if isinstance(cls, type) and issubclass(cls, client_errors.BlackboxError)}
    return {**classes, **client_errors.BY_CODE}


def test_every_error_code_has_one_help_page_that_names_its_class_and_retry():
    codes = set(CODES) | set(_client_classes())
    pages = {page.stem for page in ERRORS.glob("*.md")} - {"README"}
    assert pages == codes, f"codes with no page: {sorted(codes - pages)}; pages for no code: {sorted(pages - codes)}"
    index = (ERRORS / "README.md").read_text(encoding="utf-8")
    for code in codes:
        text = (ERRORS / f"{code}.md").read_text(encoding="utf-8")
        assert f"Error class: `{_client_classes()[code].__name__}`" in text, f"{code}.md names the wrong class"
        if code in CODES:
            expected = "yes" if code in RETRYABLE else "no"
            assert f"Safe to retry as it is: {expected}." in text, f"{code}.md: retry must say {expected}"
        assert f"({code}.md)" in index, f"the error index does not list {code}"
