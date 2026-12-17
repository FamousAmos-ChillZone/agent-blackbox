"""No web page can write to the node's rule store, and the node still can.

The store the node runs takes updates on a loopback port with no login and no ``Origin`` check, so a
page in any browser could change it. ``sync.store_port`` gives the node a preload that moves the store
to a port browsers refuse and lets the node, alone, reach it there.

Node's ``fetch`` stands in for the browser here: it follows the fetch standard's blocked-port list,
the same list browsers carry. The browsers themselves are tested in a VM.
"""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from plugins.blackbox.sync import managed_node

NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="Node.js is not installed")

#: A stand-in DKG CLI with dkg's own process names. ``start`` runs ``daemon-worker``, which runs a
#: stand-in store on the port the config names, writes to it and reads from it with ``fetch``, as the
#: node does. Then a "web page", a process with none of the node's options, tries the same port.
FAKE_DKG = r"""
const http = require('node:http'), fs = require('node:fs'), path = require('node:path');
const { execFile, spawnSync } = require('node:child_process');
const home = process.env.DKG_HOME, command = process.argv[2];
if (command === 'start') process.exit(spawnSync(process.execPath, [__filename, 'daemon-worker'], { stdio: 'inherit' }).status);
if (command !== 'daemon-worker') process.exit(0);
const port = JSON.parse(fs.readFileSync(path.join(home, 'config.json'))).store.options?.port ?? 7878;
const writes = [];
const store = http.createServer((request, response) => {
  let body = '';
  request.on('data', (part) => { body += part; });
  request.on('end', () => {
    if (request.url === '/update') writes.push(body);
    response.end(request.url === '/query' ? 'rows' : '');
  });
});
const PAGE = `
  const post = (host) => fetch('http://' + host + ':${port}/update', { method: 'POST', mode: 'no-cors',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'update=page@' + host });
  Promise.allSettled([post('127.0.0.1'), post('localhost')]).then(() => process.exit(0));`;
store.listen(port, () => (async () => {
  const at = 'http://127.0.0.1:' + port;
  let read = '';
  try {
    await fetch(at + '/update', { method: 'POST', headers: { 'Content-Type': 'application/sparql-update' }, body: 'node' });
    read = await (await fetch(at + '/query', { method: 'POST', body: 'SELECT' })).text();
  } catch (error) { read = String(error.cause?.message ?? error.message); }
  const { NODE_OPTIONS, ...plain } = process.env;
  await new Promise((done) => { execFile(process.execPath, ['-e', PAGE], { env: plain }, done); });
  fs.writeFileSync(path.join(home, 'seen.json'), JSON.stringify({ port, writes, read, options: NODE_OPTIONS ?? '' }));
  process.exit(0);
})());
"""


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _home(tmp_path: Path, port: int | None, backend: str = "oxigraph-server", name: str = "dkg") -> Path:
    home = tmp_path / name
    home.mkdir()
    options = {"location": str(home / "data"), **({"port": port} if port is not None else {})}
    (home / "config.json").write_text(json.dumps({"name": "n", "store": {"backend": backend, "options": options}}),
                                      encoding="utf-8")
    return home


def _config(home: Path) -> dict:
    return json.loads((home / "config.json").read_text(encoding="utf-8"))


def _port(home: Path) -> int:
    return _config(home)["store"]["options"]["port"]


def _cfg(home: Path, command: Path | str = "dkg") -> SimpleNamespace:
    return SimpleNamespace(dkg_home=str(home), dkg_bin=str(command), context_graph_id="g", graph_peer_id="",
                           snapshot_sync=None)


@pytest.fixture
def restart(tmp_path, monkeypatch):
    """Restart a node the way Blackbox does, with the stand-in CLI; returns what the store saw."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    script = tmp_path / "dkg.cjs"
    script.write_text(FAKE_DKG, encoding="utf-8")
    command = tmp_path / "dkg-bin"
    command.write_text(f'#!/bin/sh\nexec "{NODE}" "{script}" "$@"\n', encoding="utf-8")
    command.chmod(0o755)
    monkeypatch.setattr(managed_node, "_daemon_pid", lambda _cfg: None)
    monkeypatch.setattr(managed_node, "_managed_dkg_node_executable", lambda _cfg: None)
    monkeypatch.setattr(managed_node.node_service, "registered", lambda _cfg: None)
    monkeypatch.setattr(managed_node, "_stop_managed_dkg", lambda *_args: None)
    monkeypatch.setattr(managed_node, "_wait_for_managed_dkg_ready", lambda *_args: None)

    def run(home: Path) -> dict:
        managed_node._restart_managed_dkg(_cfg(home, command))
        return json.loads((home / "seen.json").read_text(encoding="utf-8"))
    return run


# ------------------------------------------------ the finding: a page's write never lands

@needs_node
def test_a_web_page_can_not_write_to_the_store_and_the_node_still_can(restart, tmp_path):
    seen = restart(_home(tmp_path, _free_port()))
    assert seen["writes"] == ["node"], "a web page wrote to the rule store"
    assert seen["read"] == "rows", "the node can not read its own store"
    assert "--max-old-space-size" in seen["options"] and "--require" not in seen["options"], \
        "the store's process passes the preload on to its children, or lost its own options"


@needs_node
def test_a_node_home_with_a_space_in_its_path_works_too(restart, tmp_path):
    seen = restart(_home(tmp_path, _free_port(), name="a home with spaces"))
    assert seen["writes"] == ["node"] and "--require" not in seen["options"]


# ------------------------------------------------ the preload, process by process

def _node(home: Path, node_options: str, *arguments: str, code: str = "console.log('started')") -> subprocess.CompletedProcess:
    script = home / "cli.js"
    script.write_text(code, encoding="utf-8")
    return subprocess.run([str(NODE), str(script), *arguments], env={"PATH": "/usr/bin:/bin", "NODE_OPTIONS": node_options},
                          capture_output=True, text=True, timeout=60, check=False)


@needs_node
@pytest.mark.parametrize("command", ["daemon-worker", "daemon-foreground-worker"])
@pytest.mark.parametrize("port", [7879, None, "10080"], ids=["ordinary", "the node's default", "not a number the node reads"])
def test_every_start_puts_the_store_back_on_a_closed_port(tmp_path, command, port):
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, port)
    assert _node(home, store_port.prepare(home), command).stdout == "started\n"
    assert store_port.is_closed(home)


@needs_node
@pytest.mark.parametrize("command", ["start", "stop", "status", "daemon-supervisor"])
def test_a_command_that_does_not_run_the_store_changes_nothing(tmp_path, command):
    """`dkg start` beside a running node ends with "already running": the config must not move under it."""
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, 7879)
    same = "console.log(fetch.toString().includes('native') || !fetch.toString().includes('pathInStore'))"
    assert _node(home, store_port.prepare(home), command, code=same).stdout == "true\n"
    assert _port(home) == 7879


@needs_node
def test_only_the_port_in_the_config_changes(tmp_path):
    from plugins.blackbox.kernel.store import BROWSER_BLOCKED_PORTS
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, 7879)
    before = _config(home)
    (home / "config.json").chmod(0o600)
    options = store_port.prepare(home)
    _node(home, options, "daemon-worker")
    after = _config(home)
    assert after["store"]["options"].pop("port") in BROWSER_BLOCKED_PORTS
    del before["store"]["options"]["port"]
    assert after == before, "the data folder and every other setting stay"
    assert (home / "config.json").stat().st_mode & 0o777 == 0o600
    stamp = (home / "config.json").stat().st_mtime_ns
    _node(home, options, "daemon-worker")
    assert (home / "config.json").stat().st_mtime_ns == stamp, "a second start moves nothing"
    assert sorted(path.name for path in home.iterdir()) == ["blackbox-store-port.cjs", "cli.js", "config.json"]


@needs_node
def test_a_taken_port_is_skipped_and_with_none_free_the_node_does_not_start(tmp_path, monkeypatch):
    from plugins.blackbox.sync.store_port import port as module
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        busy, free = taken.getsockname()[1], _free_port()
        monkeypatch.setattr(module, "BROWSER_BLOCKED_PORTS", (busy, free))
        home = _home(tmp_path, 7879)
        _node(home, module.prepare(home), "daemon-worker")
        assert _port(home) == free
        monkeypatch.setattr(module, "BROWSER_BLOCKED_PORTS", (busy,))
        other = _home(tmp_path, 7879, name="other")
        refused = _node(other, module.prepare(other), "daemon-worker")
    assert refused.returncode == 78 and "started" not in refused.stdout and "not started" in refused.stderr
    assert _port(other) == 7879


@needs_node
def test_a_config_that_can_not_be_read_keeps_the_node_from_starting(tmp_path):
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, 7879)
    options = store_port.prepare(home)
    (home / "config.json").write_text("{not json", encoding="utf-8")
    assert _node(home, options, "daemon-worker").returncode == 78


@needs_node
def test_a_store_the_node_does_not_run_is_left_alone(tmp_path):
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, None, backend="blazegraph")
    text = (home / "config.json").read_text(encoding="utf-8")
    assert _node(home, store_port.prepare(home), "daemon-worker").stdout == "started\n"
    assert (home / "config.json").read_text(encoding="utf-8") == text


@needs_node
def test_without_the_preload_the_node_can_not_reach_its_store(tmp_path):
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, 7879)
    _node(home, store_port.prepare(home), "daemon-worker")
    ask = f"fetch('http://127.0.0.1:{_port(home)}/query').catch(e => console.log(e.cause.message))"
    assert _node(home, "", "daemon-worker", code=ask).stdout == "bad port\n"


@needs_node
def test_the_preload_opens_the_one_port_and_no_other(tmp_path):
    from plugins.blackbox.kernel.store import BROWSER_BLOCKED_PORTS
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, BROWSER_BLOCKED_PORTS[0])
    code = ("const at = ['http://127.0.0.1:PORT/', 'http://localhost:PORT/', 'https://127.0.0.1:PORT/', 'http://127.0.0.1:OTHER/'];"
            "Promise.all(at.map(u => fetch(u).catch(e => e.cause.code ?? e.cause.message))).then(r => console.log(JSON.stringify(r)))")
    code = code.replace("PORT", str(BROWSER_BLOCKED_PORTS[0])).replace("OTHER", str(BROWSER_BLOCKED_PORTS[1]))
    # The first is let through to a store that is down. The node restarts its store on this very error.
    assert json.loads(_node(home, store_port.prepare(home), "daemon-worker", code=code).stdout) == \
        ["ECONNREFUSED", "bad port", "bad port", "bad port"]


@needs_node
def test_every_port_on_the_list_is_one_fetch_refuses():
    """Goes red when a port leaves the fetch standard's list, as this Node.js carries it."""
    from plugins.blackbox.kernel.store import BROWSER_BLOCKED_PORTS
    code = ("Promise.all(process.argv.slice(1).map(p => fetch('http://127.0.0.1:'+p).then(() => 'open', "
            "e => e.cause.message))).then(r => console.log(JSON.stringify(r)))")
    answer = subprocess.run([str(NODE), "-e", code, *map(str, BROWSER_BLOCKED_PORTS)], capture_output=True, text=True,
                            timeout=60, check=True)
    assert json.loads(answer.stdout) == ["bad port"] * len(BROWSER_BLOCKED_PORTS)


# ------------------------------------------------ an update, whole or cut short

@needs_node
def test_an_update_cut_at_any_point_leaves_a_node_that_starts(tmp_path):
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, 7879)
    options = store_port.prepare(home)                                      # cut here: the old service, the old config
    assert _node(home, "", "daemon-worker").stdout == "started\n" and _port(home) == 7879
    assert _node(home, options, "daemon-worker").stdout == "started\n"      # the new service: its first start moves the store
    assert store_port.is_closed(home)


def test_the_installer_runs_it_by_path_before_the_plugin_can_be_imported(tmp_path):
    from plugins.blackbox.sync.store_port import port as module

    def run(*arguments: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-I", module.__file__, *arguments], capture_output=True, text=True,
                              timeout=60, check=False, cwd=tmp_path)
    home = tmp_path / "not there yet"
    done = run("prepare", str(home), "--max-old-space-size=8192")
    assert done.stdout == f'--max-old-space-size=8192 --require="{home / module.PRELOAD_NAME}"\n' and done.returncode == 0
    assert run("prepare", str(home), done.stdout.strip()).stdout == done.stdout, "run again, it adds nothing"
    assert run("check", str(home)).returncode == 1                          # no config: not known to be closed
    assert run("check", str(_home(tmp_path, 7879))).returncode == 1
    assert run("check", str(_home(tmp_path, 10080, name="closed"))).returncode == 0
    assert run("check", str(_home(tmp_path, None, backend="blazegraph", name="other"))).returncode == 0


@pytest.mark.parametrize("port, says_so", [(7879, True), (10080, False)])
def test_a_service_restart_refreshes_the_preload_and_says_when_the_installer_is_needed(tmp_path, caplog, port, says_so):
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, port)
    managed_node._prepare_store_port_for_service(_cfg(home), 123)
    assert (home / store_port.PRELOAD_NAME).is_file() and _port(home) == port
    assert ("open to web pages" in caplog.text) is says_so


# ------------------------------------------------ one list, and every layer follows it

def test_every_layer_closes_whichever_port_the_store_is_on(tmp_path, monkeypatch):
    """Drift guard: the sandbox lists (macOS and Linux), the firewall plan, self-protection and the
    read front's own port check all follow the one kernel list."""
    from plugins.blackbox.kernel import config, store
    from plugins.blackbox.kernel.store import BROWSER_BLOCKED_PORTS, node_config
    from plugins.blackbox.shields.files.sandbox.platform.linux import network
    from plugins.blackbox.shields.files.sandbox.platform.macos import profile
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    assert store.DEFAULT_READ_FRONT_PORT not in BROWSER_BLOCKED_PORTS
    for port in BROWSER_BLOCKED_PORTS:
        home = _home(tmp_path, port, name=f"dkg-{port}")
        monkeypatch.setattr(node_config.config, "dkg_home", lambda home=home: home)
        ends = store.StoreEndpoints(store.configured_ports(), store.DEFAULT_READ_FRONT_PORT)
        assert ends.store_ports == (port,)
        assert network.store_ports_closed(ends) == (port,)
        assert f'(remote ip "localhost:{port}")' in "\n".join(profile.store_lines(ends))
        with pytest.raises(ValueError):
            store.write_read_front_record(port)
    (home / "config.json").write_text("{not json", encoding="utf-8")
    assert set(BROWSER_BLOCKED_PORTS) < set(store.configured_ports()), "a config that can not be read closes them all"
    assert config.dkg_home() == home


def test_an_agent_can_not_change_the_preload_or_the_service_that_names_it(tmp_path, monkeypatch):
    from plugins.blackbox.detection.paths.guard_settings import tampering
    from plugins.blackbox.kernel import config
    from plugins.blackbox.sync import store_port
    home = _home(tmp_path, 10080)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(config, "node_homes", lambda: (str(home),))
    places = [home / store_port.PRELOAD_NAME, home / "config.json",
              tmp_path / "Library" / "LaunchAgents" / "ai.umanitek.blackbox-dkg.plist",
              tmp_path / ".config" / "systemd" / "user" / "blackbox-dkg.service"]
    for place in places:
        assert tampering("write_file", {"path": str(place), "content": "x"})[1], place
        assert tampering("terminal", {"command": f"sed -i '' s/require/x/ {place}"})[1], place
    assert not tampering("write_file", {"path": str(tmp_path / "notes.txt"), "content": "x"})[1]
