"""A Blazegraph container is published again on a listed port, or everything is as before.

``scripts/blackbox-blazegraph-move.mjs``: the container is replaced, its volume never; the node is
pointed at the new one only when it shows the same records; a move cut short at any step is settled
by ``finish``. Docker is a stand-in that keeps its containers in a file and refuses to remove a
volume; the store is a small server that answers on every port it is published on.
"""

from __future__ import annotations

import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
NAME = "dkg-blazegraph-n"
PATH_IN_STORE = "/bigdata/namespace/n/sparql"

DOCKER = r'''#!PYTHON
import json, os, sys
from pathlib import Path
state = Path(os.environ["DOCKER_STATE"]); args = sys.argv[1:]
boxes = json.loads(state.read_text()); log = state.with_suffix(".log")
with log.open("a") as out: out.write(" ".join(args) + "\n")
def save(): state.write_text(json.dumps(boxes))
def need(name):
    if name not in boxes: sys.exit(f"No such container: {name}")
    return boxes[name]
if "-v" in args[1:] and args[0] == "rm" or args[0] == "volume": sys.exit("a volume must never be removed")
if args[0] == os.environ.get("DOCKER_FAILS"): sys.exit("the stand-in was told to fail")
if args[0] == "ps": print("\n".join(boxes))
elif args[0] == "inspect":
    box = need(args[1])
    print(json.dumps([{"HostConfig": {"PortBindings": {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(box["port"])}]},
        "RestartPolicy": {"Name": box["restart"]}}, "State": {"Running": box["up"]}, "Mounts": [{"Type": "volume", "Name": box["volume"]}]}]))
elif args[0] == "stop": need(args[-1])["up"] = False; save()
elif args[0] == "start": need(args[-1])["up"] = True; save()
elif args[0] == "update": need(args[-1])["restart"] = args[2]; save()
elif args[0] == "rename": boxes[args[2]] = boxes.pop(args[1]) if args[1] in boxes else need(args[1]); save()
elif args[0] == "rm": need(args[-1]); del boxes[args[-1]]; save()
elif args[0] == "run": boxes[args[1]] = {"port": int(args[2]), "restart": "unless-stopped", "up": True, "volume": args[1] + "-data"}; save()
if args[0] == os.environ.get("CUT_AFTER"): os.kill(os.getppid(), 9)
'''
#: The provisioner's place: reuses the named container, else makes it on the port it is given.
PROVISIONER = r"""
import { execFileSync } from 'node:child_process';
const [, , , namespace, port] = process.argv; const name = `dkg-blazegraph-${namespace}`;
const docker = (...args) => execFileSync('docker', args, { encoding: 'utf8' });
if (!docker('ps').split('\n').includes(name)) docker('run', name, port); else docker('start', name);
const at = JSON.parse(docker('inspect', name))[0].HostConfig.PortBindings['8080/tcp'][0].HostPort;
console.log(JSON.stringify({ url: `http://127.0.0.1:${at}/bigdata/namespace/${namespace}/sparql`, port: Number(at), containerName: name }));
"""


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class _Bench:
    """One node home with its container on an ordinary port, and the store behind both ports."""

    def __init__(self, tmp_path: Path, monkeypatch) -> None:
        from plugins.blackbox.sync.store_port import port as module
        self.old, self.new = _free_port(), _free_port()
        monkeypatch.setattr(module, "BROWSER_BLOCKED_PORTS", (self.new,))
        self.home = tmp_path / "dkg"
        self.home.mkdir()
        module.prepare(self.home)
        self.config = self.home / "config.json"
        self.config.write_text(json.dumps({"name": "n", "store": {"backend": "blazegraph", "options": {
            "url": self.url(self.old), "managedByDkg": True}}}), encoding="utf-8")
        tools = tmp_path / "bin"
        tools.mkdir()
        (tools / "docker").write_text(DOCKER.replace("#!PYTHON", f"#!{sys.executable}"), encoding="utf-8")
        (tools / "docker").chmod(0o755)
        self.scripts = tmp_path / "scripts"
        self.scripts.mkdir()
        shutil.copy(SCRIPTS / "blackbox-blazegraph-move.mjs", self.scripts)
        (self.scripts / "blackbox-blazegraph.mjs").write_text(PROVISIONER, encoding="utf-8")
        self.state = tmp_path / "docker.json"
        self.boxes = {NAME: {"port": self.old, "restart": "unless-stopped", "up": True, "volume": f"{NAME}-data"}}
        self.state.write_text(json.dumps(self.boxes), encoding="utf-8")
        self.env = {"PATH": f"{tools}:{os.environ['PATH']}", "DOCKER_STATE": str(self.state)}
        self.held = {self.old: 473, self.new: 473}

    def url(self, port: int) -> str:
        return f"http://127.0.0.1:{port}{PATH_IN_STORE}"

    def run(self, mode: str, **env: str) -> subprocess.CompletedProcess:
        more = ["checkout", "n"] if mode == "move" else []
        return subprocess.run([str(NODE), str(self.scripts / "blackbox-blazegraph-move.mjs"), mode, str(self.home), *more],
                              env={**self.env, **env}, capture_output=True, text=True, timeout=120, check=False)

    def containers(self) -> dict:
        return json.loads(self.state.read_text(encoding="utf-8"))

    def node_url(self) -> str:
        return json.loads(self.config.read_text(encoding="utf-8"))["store"]["options"]["url"]

    def as_before(self) -> bool:
        return (self.containers() == self.boxes and self.node_url() == self.url(self.old)
                and not (self.home / "blackbox-store-move.json").exists())

    def asked(self) -> str:
        return self.state.with_suffix(".log").read_text(encoding="utf-8")


@pytest.fixture
def bench(tmp_path, monkeypatch):
    made = _Bench(tmp_path, monkeypatch)

    class _Store(http.server.BaseHTTPRequestHandler):
        def _answer(self) -> None:
            port = self.server.server_address[1]
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            up = any(box["up"] and box["port"] == port for box in made.containers().values())
            text = f'<data rangeCount="{made.held[port]}" milliseconds="1"/>' if "ESTCARD" in self.path else \
                json.dumps({"results": {"bindings": [{"s": {"value": f"urn:{made.held[port]}"}}]}})
            self.send_response(200 if up else 503)
            self.end_headers()
            self.wfile.write(text.encode())

        do_GET = do_POST = _answer

        def log_message(self, *_args) -> None:
            pass
    servers = [http.server.ThreadingHTTPServer(("127.0.0.1", made.old), _Store)]
    listed = http.server.ThreadingHTTPServer(("127.0.0.1", made.new), _Store, bind_and_activate=False)
    servers.append(listed)
    bound = threading.Event()

    def serve_listed() -> None:   # only once the new container is made: the port has to be free until then
        while not bound.is_set():
            if any(box["port"] == made.new for box in made.containers().values()):
                listed.server_bind()
                listed.server_activate()
                listed.serve_forever(0.05)
                return
            bound.wait(0.05)
    threads = [threading.Thread(target=servers[0].serve_forever, args=(0.05,), daemon=True), threading.Thread(target=serve_listed, daemon=True)]
    for thread in threads:
        thread.start()
    yield made
    bound.set()
    servers[0].shutdown()
    if any(box["port"] == made.new for box in made.containers().values()):
        listed.shutdown()
    for server in servers:
        server.server_close()


def test_the_container_moves_with_its_volume_and_the_old_one_never_starts_by_itself(bench):
    done = bench.run("move")
    assert done.returncode == 0, done.stderr
    assert bench.node_url() == bench.url(bench.new) and "473 records are the same" in done.stderr
    boxes = bench.containers()
    aside = next(name for name in boxes if name != NAME)
    assert boxes[NAME] == {"port": bench.new, "restart": "unless-stopped", "up": True, "volume": f"{NAME}-data"}
    assert (boxes[aside]["up"], boxes[aside]["restart"], boxes[aside]["volume"]) == (False, "no", f"{NAME}-data")
    assert bench.run("done").returncode == 0 and list(bench.containers()) == [NAME]
    assert not (bench.home / "blackbox-store-move.json").exists()
    assert bench.run("move").returncode == 0 and list(bench.containers()) == [NAME], "a second run changes nothing"


def test_a_container_that_shows_other_records_is_not_used(bench):
    bench.held[bench.new] = 0
    done = bench.run("move")
    assert done.returncode == 1 and "shows 0 records, not the 473" in done.stderr and bench.as_before()


def test_the_count_is_taken_once_the_last_writes_are_in(bench):
    """A write the node sent before it stopped finishes after the first reading."""
    bench.held[bench.old] = 470
    timer = threading.Timer(1.0, lambda: bench.held.update({bench.old: 473}))
    timer.start()
    done = bench.run("move")
    timer.join()
    assert done.returncode == 0 and bench.node_url() == bench.url(bench.new), done.stderr


@pytest.mark.parametrize("step", ["stop", "update", "rename", "run"])
def test_a_step_that_fails_leaves_everything_as_it_was(bench, step):
    failed = bench.run("move", DOCKER_FAILS=step)
    if step in ("update", "rename"):   # the same command is needed to go back: the next start does it
        assert bench.run("finish").returncode == 0
    assert failed.returncode == 1 and bench.as_before()


@pytest.mark.parametrize("step, ends_moved", [("stop", False), ("update", False), ("rename", False)])
def test_a_power_cut_after_any_step_is_settled_at_the_nodes_next_start(bench, step, ends_moved):
    assert bench.run("move", CUT_AFTER=step).returncode == -9
    assert bench.run("finish").returncode == 0 and bench.as_before() is not ends_moved


def test_a_power_cut_once_the_new_container_is_there_is_completed(bench):
    assert bench.run("move", CUT_AFTER="run").returncode != 0   # its provisioner is what dies
    record = {"name": NAME, "aside": f"{NAME}-pre-move-1", "oldUrl": bench.url(bench.old), "newUrl": bench.url(bench.new),
              "held": {"records": 473, "sample": json.dumps([{"s": {"value": "urn:473"}}], separators=(",", ":"))}}
    boxes = {f"{NAME}-pre-move-1": {**bench.boxes[NAME], "up": False, "restart": "no"},
             NAME: {"port": bench.new, "restart": "unless-stopped", "up": False, "volume": f"{NAME}-data"}}
    bench.state.write_text(json.dumps(boxes), encoding="utf-8")
    (bench.home / "blackbox-store-move.json").write_text(json.dumps(record), encoding="utf-8")
    done = bench.run("finish")
    assert done.returncode == 0 and bench.node_url() == bench.url(bench.new), done.stderr
    assert bench.run("back").returncode == 0 and bench.as_before(), "a failed install still gets the old one back"


def test_while_docker_does_not_answer_nothing_is_decided(bench):
    assert bench.run("move", CUT_AFTER="rename").returncode == -9
    before = (bench.containers(), bench.node_url())
    assert bench.run("finish", DOCKER_FAILS="ps").returncode == 1
    assert (bench.containers(), bench.node_url()) == before and bench.run("finish").returncode == 0 and bench.as_before()


def test_a_container_with_its_data_elsewhere_is_not_touched(bench):
    bench.boxes[NAME]["volume"] = "an old place"
    bench.state.write_text(json.dumps(bench.boxes), encoding="utf-8")
    done = bench.run("move")
    assert done.returncode == 1 and "is not touched" in done.stderr and bench.containers() == bench.boxes
    assert json.loads((bench.home / "blackbox-store-move.json").read_text(encoding="utf-8")) == {"refused": "volume"}
    assert bench.run("finish").returncode == bench.run("back").returncode == bench.run("done").returncode == 0
    assert bench.containers() == bench.boxes and not any(word in bench.asked() for word in ("stop", "rename", "rm "))
