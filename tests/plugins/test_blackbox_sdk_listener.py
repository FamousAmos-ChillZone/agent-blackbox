"""An agent connection proves the engine's listener (U2, DEC-176 for an agent that holds no key): the TypeScript SDK's
``proveListener`` (``src/listener.ts``, ``src/platform/linux.ts``) and OpenClaw's verdict client using it.

Contracts:
- the lookup finds the ONE process holding the LISTEN socket on the port (loopback or any address), among this user's
  processes; two owners, no listener, another port's listener or an unreadable table is could-not-tell (null);
- ``proveListener``: "proven" only when that process is the pid ``engine.json`` records and started no later than the
  record; another pid is "not-ours"; no record, no owner, another port is "could-not-tell"; an OS with no lookup is
  "unchecked" (as the hook runner, which does not check there);
- OpenClaw asks nothing of a listener that is not proven: its own checks decide (null), and it says why.
Run with a fake /proc tree (the lookup is Linux's; this Mac has no /proc).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
TSX = str(REPO / "node_modules/.bin/tsx") if (REPO / "node_modules/.bin/tsx").exists() else shutil.which("tsx")
SRC = REPO / "plugins/blackbox/sdk/typescript/src"
PORT = 9732
TCP_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def _row(address: str, port: int, state: str, inode: int) -> str:
    return f"   0: {address}:{port:04X} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000  501        0 {inode} 1\n"


def _proc(tmp: Path, *, owners: dict, rows: str, start_ticks: int = 500) -> Path:
    root = tmp / "proc"
    (root / "net").mkdir(parents=True)
    (root / "net" / "tcp").write_text(TCP_HEADER + rows, encoding="latin-1")
    (root / "net" / "tcp6").write_text(TCP_HEADER, encoding="latin-1")
    (root / "stat").write_text("cpu 0\nbtime 1000000\n", encoding="latin-1")
    for pid, inodes in owners.items():
        (root / str(pid) / "fd").mkdir(parents=True)
        for number, inode in enumerate(inodes):
            os.symlink(f"socket:[{inode}]", root / str(pid) / "fd" / str(number + 3))
        fields = ["S"] + ["0"] * 18 + [str(start_ticks)]
        (root / str(pid) / "stat").write_text(f"{pid} (python3) " + " ".join(fields) + "\n", encoding="latin-1")
    return root


HARNESS = """
import { listeningOwner, startedAt } from "%(src)s/platform/linux.ts";
import { proveListener } from "%(src)s/listener.ts";
import { VerdictClient } from "%(client)s";
const root = %(root)s, home = %(home)s, port = %(port)d;
const out = {
  owner: listeningOwner(port, root), other_port: listeningOwner(port + 1, root),
  started: startedAt(4242, root),
  proof: proveListener(port, home, "linux", {}, root),
  darwin: proveListener(port, home, "darwin", {}, root),
  no_home: proveListener(port, "/nowhere", "linux", {}, root),
};
const asked = [];
const link = { request: async () => { asked.push(1); return { status: 200, body: { decision: "allow", checked: true, findings: [], message: "" } }; } };
for (const proof of ["not-ours", "could-not-tell", "unchecked", "proven"]) {
  const client = new VerdictClient("http://127.0.0.1:9700", { link, prove: () => proof }, 2000);
  const got = await client.ask("exec", { command: "ls" });
  out["client_" + proof] = { got: got === null ? null : "verdict", why: client.lastUnproven };
}
out.asked = asked.length;
process.stdout.write(JSON.stringify(out));
"""


def _run(tmp: Path, root: Path, record: dict) -> dict:
    home = tmp / "home"
    home.mkdir()
    (home / "engine.json").write_text(json.dumps(record), encoding="utf-8")
    script = tmp / "harness.mts"
    script.write_text(HARNESS % {"src": SRC.as_uri(), "client": (REPO / "integrations/openclaw/src/verdictClient.ts").as_uri(),
                                 "root": json.dumps(str(root)), "home": json.dumps(str(home)), "port": PORT}, encoding="utf-8")
    done = subprocess.run([TSX, str(script)], capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


RECORD = {"api": "v1", "engine_version": "1.10.0", "port": PORT, "pid": 4242, "started_at": 1000010, "instance_id": "i-1"}
pytestmark = [pytest.mark.skipif(TSX is None, reason="tsx runs the SDK's TypeScript (npm install in the main checkout)"),
              pytest.mark.skipif(sys.platform == "win32", reason="the fake /proc tree uses symlinks")]


def test_the_one_listener_and_its_start_are_found_and_proven(tmp_path):
    root = _proc(tmp_path, owners={4242: [555], 77: [999]}, rows=_row("0100007F", PORT, "0A", 555)
                 + _row("0100007F", PORT, "01", 999) + _row("0100007F", PORT + 1, "0A", 888))
    out = _run(tmp_path, root, RECORD)
    assert (out["owner"], out["other_port"], out["started"]) == (4242, None, 1000005.0)   # btime + 500 ticks / 100
    assert (out["proof"], out["darwin"], out["no_home"]) == ("proven", "unchecked", "could-not-tell")


def test_another_process_or_a_later_start_is_not_ours_and_two_owners_can_not_be_told(tmp_path):
    root = _proc(tmp_path, owners={31337: [555]}, rows=_row("00000000", PORT, "0A", 555))
    assert _run(tmp_path, root, RECORD)["proof"] == "not-ours"
    late = tmp_path / "late"
    late.mkdir()
    root = _proc(late, owners={4242: [555]}, rows=_row("0100007F", PORT, "0A", 555), start_ticks=5_000)   # after it
    assert _run(late, root, RECORD)["proof"] == "not-ours"
    shared = tmp_path / "shared"
    shared.mkdir()
    root = _proc(shared, owners={4242: [555], 31337: [555]}, rows=_row("0100007F", PORT, "0A", 555))
    assert _run(shared, root, RECORD)["owner"] is None and _run_again(shared, root) == "could-not-tell"


def _run_again(tmp: Path, root: Path) -> str:
    again = tmp / "again"
    again.mkdir()
    return _run(again, root, RECORD)["proof"]


def test_openclaw_asks_nothing_of_a_listener_that_is_not_proven(tmp_path):
    root = _proc(tmp_path, owners={4242: [555]}, rows=_row("0100007F", PORT, "0A", 555))
    out = _run(tmp_path, root, RECORD)
    assert out["client_not-ours"] == {"got": None, "why": "not-ours"}
    assert out["client_could-not-tell"] == {"got": None, "why": "could-not-tell"}
    assert out["client_unchecked"] == {"got": "verdict", "why": ""} and out["client_proven"] == {"got": "verdict", "why": ""}
    assert out["asked"] == 2   # only the unchecked and the proven listener were asked
