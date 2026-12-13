"""The Linux sandbox's "no access to programs outside" layer reads enforced only when it is proven here.

Security finding (LOOP-002 cycle 25, map N5/N37: agent sandbox on Linux, depth 2). The sandbox hides
protected files with mounts inside its own mount namespace. Below kernel 6.12 (Ubuntu 22.04 and
24.04 among them) the only thing that keeps a sandboxed agent away from ``/proc/<pid>/root`` of the
person's own processes, where every hidden file shows unmasked, is a PID namespace with a FRESH
``/proc``. Reading another process's root needs only same-uid read access, which Yama's ptrace
scope does not limit. Two parts of it are taken on trust:

* the launcher (``helper/src/platform/linux/sandbox/mod.rs`` ``enter``) prints a warning and
  carries on when the fresh ``/proc`` cannot be mounted. The kernel refuses one wherever the
  existing ``/proc`` has overmounts (LXD and LXC's lxcfs, hardened ``/proc`` setups), so the
  agent then still sees the outside processes;
* the launcher's probe reports ``signals: "pid-namespace"`` from the kernel version alone, never
  mounting a ``/proc`` in its test child, and the status page shows the layer as enforced.

Contract: the status shows this layer as enforced only when the probe proved a fresh ``/proc``
mounts on this machine (``"fresh_proc": true``), or when Landlock's scope does the job. Red on
fcc7e81d31. The launcher half (refuse to start, exit 126, as for a lock failure) is in the private
record; it is Rust and needs a live check below 6.12 in a container with an overmounted ``/proc``.
"""

from __future__ import annotations

import importlib

import pytest

probe_module = importlib.import_module("plugins.blackbox.shields.files.sandbox.platform.linux.probe")

BASE = {"userns": True, "seccomp": True, "abstract_sockets": "none", "helper_rules": True, "scope": True}


def _signals_layer(monkeypatch, tmp_path, answer: dict) -> str:
    monkeypatch.setattr(probe_module, "probe", lambda sandbox=probe_module.SANDBOX, now=None: answer)
    rows = {row["layer"]: row for row in probe_module.layers("/nonexistent", runtime=str(tmp_path))}
    return rows["signals"]["enforced"]


def test_landlock_scope_is_enforced(monkeypatch, tmp_path):
    assert _signals_layer(monkeypatch, tmp_path, {**BASE, "signals": "landlock-scope"}) == "yes"


@pytest.mark.parametrize("answer", [{"signals": "pid-namespace"}, {"signals": "pid-namespace", "fresh_proc": False}])
def test_a_pid_namespace_without_a_proven_fresh_proc_is_not_shown_enforced(monkeypatch, tmp_path, answer):
    assert _signals_layer(monkeypatch, tmp_path, {**BASE, **answer}) == "no", \
        "the layer reads enforced although nothing proved a fresh /proc mounts here"
