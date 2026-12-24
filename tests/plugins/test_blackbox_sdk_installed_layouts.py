"""The engine SDK loads and answers from an installed copy of the plugin on every operating system (BB-LINUX-130).

An install copies only its own OS's files (``kernel.os_layout``: a ``platform`` folder keeps this machine's entries),
so a module that imports another OS's file at load time breaks on every install while it passes in the repository,
where every OS's file is present. On a fresh Linux install the bundled SDK's listener imported ``platform.macos``, and
every command through ``kernel.bundled_sdk`` (status, lookup, approve, stop, forget-agent) failed with an ImportError.

Two proofs, each on copies built exactly as an install builds them (``attach.plugin_copy``'s exclusions and
``os_layout.other_os_entries`` for the OS named):

- Linux, macOS and Windows: the Python client loads through ``kernel.bundled_sdk`` from that OS's copy, connects and
  proves a listener, and imports no other OS's module; the TypeScript client's build (``dist``) loads from it and
  proves a listener. The OS is named to the child process after the standard library is loaded (Python) or before
  the client is (Node), so only the SDK's own choice of OS code is under test.
- This machine's OS: ``blackbox status``'s engine part and ``blackbox lookup`` run whole from this machine's copy.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from plugins.blackbox.attach import plugin_copy
from plugins.blackbox.chat import lookup_command
from plugins.blackbox.kernel import os_layout

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGIN = REPO_ROOT / "plugins" / "blackbox"
#: ``sys.platform`` of each operating system an install is built for.
SYSTEMS = ("linux", "darwin", "win32")
#: A port nothing in the test listens on, and no engine record names.
PORT = 9


def _install_copy(src: Path, dest: Path, sys_platform: str) -> None:
    """*src* copied to *dest* as an install on *sys_platform* copies the plugin (``plugin_copy._copy_ignore``)."""
    def ignore(folder: str, names: list[str]) -> list[str]:
        skipped = [n for n in names if n in plugin_copy._COPY_EXCLUDE_DIRS or n.endswith(plugin_copy._COPY_EXCLUDE_SUFFIXES)]
        return skipped + [n for n in os_layout.other_os_entries(folder, names, sys_platform) if n not in skipped]

    shutil.copytree(src, dest, ignore=ignore)


def _sdk_copy(tmp_path: Path, sys_platform: str) -> Path:
    """The parts of an installed plugin the bundled SDK loads from: ``kernel/bundled_sdk`` and ``sdk/``."""
    plugin = tmp_path / sys_platform / "plugins" / "blackbox"
    _install_copy(PLUGIN / "kernel" / "bundled_sdk", plugin / "kernel" / "bundled_sdk", sys_platform)
    _install_copy(PLUGIN / "sdk", plugin / "sdk", sys_platform)
    return plugin


def _clean_env(home: Path) -> dict[str, str]:
    home.mkdir(parents=True, exist_ok=True)
    return {"PATH": os.environ.get("PATH", ""), "HOME": str(home), "HERMES_HOME": str(home / ".hermes"),
            "BLACKBOX_HOME": str(home / "blackbox"), "TZ": "UTC", "LANG": "C.UTF-8"}


# WHY the repository's SDK is loaded first under another name: it imports every standard-library module the client
# uses with this machine's real OS, so naming another OS afterwards changes only the SDK's own choice of OS code.
_PYTHON_CHILD = r"""
import importlib.util, json, sys
from pathlib import Path
fake, plugin, repo_sdk, home, port = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4], int(sys.argv[5])

def load(name, init, search):
    spec = importlib.util.spec_from_file_location(name, init, submodule_search_locations=search)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

load("warm_sdk", repo_sdk / "__init__.py", [str(repo_sdk)]).prove_listener(port, home)
for name in [n for n in sys.modules if n == "warm_sdk" or n.startswith("warm_sdk.")]:
    del sys.modules[name]
sys.platform = fake
bundled_sdk = load("installed_bundled_sdk", plugin / "kernel" / "bundled_sdk" / "__init__.py", None)
sdk = bundled_sdk.client()
bb = sdk.connect(home=home)
print(json.dumps({"running": bb.running, "why": bb.why_not_running, "proof": sdk.prove_listener(port, home),
                  "os_code": sorted(n.rsplit(".", 1)[1] for n in sys.modules if n.startswith(bundled_sdk.PACKAGE + ".platform."))}))
"""


@pytest.mark.parametrize("system", SYSTEMS)
def test_the_python_client_loads_through_bundled_sdk_from_each_oss_installed_copy(tmp_path, system):
    plugin = _sdk_copy(tmp_path, system)
    home = tmp_path / "home"
    done = subprocess.run([sys.executable, "-I", "-c", _PYTHON_CHILD, system, str(plugin),
                           str(PLUGIN / "sdk" / "python" / "blackbox"), str(home / "blackbox"), str(PORT)],
                          check=False, capture_output=True, text=True, env=_clean_env(home), timeout=120)
    assert done.returncode == 0, done.stderr[-2000:]
    answer = json.loads(done.stdout.strip().splitlines()[-1])
    assert answer["running"] is False and answer["why"] == "not running"
    assert answer["proof"] == ("unchecked" if system == "win32" else "could-not-tell")
    assert set(answer["os_code"]) <= {os_layout.os_folder(system)}, "another OS's module was imported"


_NODE_CHILD = r"""
const [fake, dist, home, port] = process.argv.slice(1);
Object.defineProperty(process, "platform", { value: fake });
const sdk = await import(new URL("file://" + dist + "/index.js").href);
console.log(JSON.stringify({ proof: sdk.proveListener(Number(port), home) }));
"""


@pytest.mark.parametrize("system", SYSTEMS)
def test_the_typescript_clients_build_loads_from_each_oss_installed_copy(tmp_path, system):
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is not installed")
    dist = _sdk_copy(tmp_path, system) / "sdk" / "typescript" / "dist"
    kept = {p.name.split(".", 1)[0] for p in (dist / "platform").iterdir()}
    assert kept == ({os_layout.os_folder(system)} if system != "win32" else set()), "the copy keeps only this OS's build"
    home = tmp_path / "home"
    done = subprocess.run([node, "--input-type=module", "-e", _NODE_CHILD, system, str(dist), str(home / "blackbox"),
                           str(PORT)], check=False, capture_output=True, text=True, env=_clean_env(home), timeout=120)
    assert done.returncode == 0, done.stderr[-2000:]
    assert json.loads(done.stdout.strip().splitlines()[-1]) == {
        "proof": "unchecked" if system == "win32" else "could-not-tell"}


_CLI_CHILD = r"""
import argparse, contextlib, io, sys
sys.path[:0] = [sys.argv[1], sys.argv[2]]
from plugins.blackbox import cli
from plugins.blackbox.chat import lookup_command
printed = io.StringIO()
with contextlib.redirect_stdout(printed):
    code = lookup_command.cmd_lookup(argparse.Namespace(value="example.com"))
    cli._print_engine()
print(code)
print(printed.getvalue())
"""


def test_status_and_lookup_run_from_this_machines_installed_copy(tmp_path):
    root = tmp_path / "installed"
    _install_copy(PLUGIN, root / "plugins" / "blackbox", sys.platform)
    (root / "plugins" / "__init__.py").write_text("", encoding="utf-8")
    home = tmp_path / "home"
    done = subprocess.run([sys.executable, "-c", _CLI_CHILD, str(root), str(REPO_ROOT)],
                          check=False, capture_output=True, text=True, env=_clean_env(home), timeout=180)
    assert done.returncode == 0, done.stderr[-2000:]
    code, _, printed = done.stdout.partition("\n")
    assert int(code) == lookup_command.COULD_NOT_TELL
    assert "example.com: could not tell — Blackbox's engine is not running" in printed, printed
    assert "engine:            not running" in printed, printed

