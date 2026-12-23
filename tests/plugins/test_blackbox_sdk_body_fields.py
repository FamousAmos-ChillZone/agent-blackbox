"""Both clients send every field of a change's request record (the guard the dropped ``ports``, ``row`` and settings
fields called for: the namespaces build each body by hand, so a field the contract gains can be left out).

For every v1 operation that takes a body, each client's method is called with EVERY field of its request record set
(the field lists and their values come from the engine's contract, ``engine.models.fields_of``; never written here),
on a connection that keeps what is sent, and the body sent must carry every field, nested records' fields too. The call
table below says only HOW each method is called. Completeness: an operation with a body that has no entry in a client's
table fails, so a new method can not slip past; an operation no namespace sends is named in :data:`NOT_A_NAMESPACE`
with the test that covers it, and a field left out on purpose in :data:`LEFT_OUT` with its reason.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import types
from pathlib import Path
from typing import Any, Callable

import pytest
from _blackbox_loader import load_blackbox

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk"
if str(SDK / "python") not in sys.path:
    sys.path.insert(0, str(SDK / "python"))

from blackbox import models as client_models
from blackbox import namespaces
from blackbox._namespaces.approvals import Approvals
from blackbox._namespaces.network import NetworkShield
from blackbox._namespaces.notifications import Notifications
from blackbox._namespaces.permissions import Permissions
from blackbox._namespaces.settings import Settings

TS_NAMESPACES = (SDK / "typescript" / "dist" / "namespaces.js").as_uri()
#: Operations with a body that no namespace sends, each with what covers its body instead.
NOT_A_NAMESPACE = {"check.run": "sent by the client's own check(), not a namespace: its tool, args, cwd and agent are "
                                "held by test_blackbox_sdk_conformance (both clients, both engines)"}
#: Fields a method leaves out on purpose: operation -> {field: why}. Empty: every field is sent.
LEFT_OUT: dict[str, dict[str, str]] = {}


def _contract():
    engine = load_blackbox("engine")
    return engine.models, [route for route in engine.contract.ROUTES
                           if route.request and not route.internal and route.request in engine.models.MODELS]


def _value(fact: Any, models: Any) -> Any:
    if fact.kind == "record":
        one: Any = _sample(fact.inner, models)
    elif fact.kind in ("object", "map"):
        one = {"k": "v"}
    elif fact.choices:
        one = fact.choices[0]
    else:
        one = {"str": f"{fact.name}-1", "int": 7, "float": 2.5, "bool": True}[fact.kind]
    return [one] if fact.many else one


def _sample(record: type, models: Any) -> dict[str, Any]:
    """Every field of *record* set, each to a value of its type (a choice it takes, when it takes only some)."""
    return {fact.name: _value(fact, models) for fact in models.fields_of(record)}


def _missing(body: Any, record: type, models: Any, where: str = "") -> list[str]:
    """The fields of *record* (and of its nested records) *body* does not carry."""
    if not isinstance(body, dict):
        return [where or "(the body)"]
    gone = []
    for fact in models.fields_of(record):
        name = where + fact.name
        if body.get(fact.name) is None:
            gone.append(name)
        elif fact.kind == "record":
            for item in body[fact.name] if fact.many else [body[fact.name]]:
                gone += _missing(item, fact.inner, models, name + ".")
    return gone


# -- the Python client --------------------------------------------------------------------------------------------

class _Recording:
    """A connection that keeps every body sent and answers 200 with an empty body (a decode error after is ignored)."""

    options = types.SimpleNamespace(timeout=5.0)

    def __init__(self):
        self.bodies: list[Any] = []

    def request(self, method, path, query=None, body=None, **_options):
        self.bodies.append(body)
        return types.SimpleNamespace(status=200, body={}, replayed=False)


def _pairs(rows: list[dict]) -> dict[str, list[str]]:
    return {row["key"]: row["values"] for row in rows}


#: operation -> how to call the Python method with *f* (the record's fields, every one set) on connection *c*.
PY_CALLS: dict[str, Callable[[Any, dict], Any]] = {
    "approvals.answer": lambda c, f: Approvals(c).answer("a-1", approve=f["approve"], proof=f["proof"]),
    "permissions.set": lambda c, f: Permissions(c).set(f["capability"], f["mode"], agents=tuple(f["agents"]),
                                                       project=f["project"], ports=tuple(f["ports"])),
    "permissions.clear": lambda c, f: Permissions(c).clear(f["permission"], agent=f["agent"], project=f["project"],
                                                           target=f["target"], row=f["row"]),
    "permissions.folders_set": lambda c, f: Permissions(c).set_folder(f["path"], f["access"], agent=f["agent"],
                                                                      project=f["project"]),
    "permissions.folders_clear": lambda c, f: Permissions(c).clear_folder(f["path"], agent=f["agent"],
                                                                          project=f["project"], row=f["row"]),
    "permissions.open_place_accept": lambda c, f: Permissions(c).accept_open_place(f["path"], row=f["row"]),
    "permissions.open_place_clear": lambda c, f: Permissions(c).clear_open_place(f["path"], row=f["row"]),
    "permissions.stop_for_restart": lambda c, f: Permissions(c).stop_for_restart(f["instance"]),
    "permissions.request": lambda c, f: namespaces.AgentPermissions(c).request(f["capability"], what=f["what"],
                                                                              reason=f["reason"]),
    "permissions.answer": lambda c, f: Permissions(c).answer("ask-1", f["answer"], project=f["project"]),
    "agents.set_hooks": lambda c, f: namespaces.Agents(c).set_hooks("claude-code", f["on"]),
    "agents.protect": lambda c, f: namespaces.Agents(c).protect("claude-code", f["on"]),
    "shields.change_addition": lambda c, f: namespaces.Shields(c).change_addition("file-shield", f["name"], f["body"]),
    "shields.network.ssh_settings": lambda c, f: NetworkShield(c).ssh_settings(
        level=f["level"], remove_unreadable=f["remove_unreadable"]),
    "shields.network.approve_key": lambda c, f: NetworkShield(c).approve_key(f["fingerprint"], f["users"],
                                                                             label=f["label"]),
    "shields.network.unapprove_key": lambda c, f: NetworkShield(c).unapprove_key(f["fingerprint"]),
    "shields.network.remove_key": lambda c, f: NetworkShield(c).remove_key(f["user"], f["fingerprint"]),
    "shields.network.freeze_machine": lambda c, f: NetworkShield(c).freeze_machine(f["reason"],
                                                                                   f["auto_release_seconds"]),
    # two methods send it: the organisation's code, and its signed release (together every field)
    "shields.network.unfreeze": lambda c, f: (NetworkShield(c).unfreeze(f["release_code"]),
                                              NetworkShield(c).unfreeze_signed(
                                                  f["signature_hex"], command_id=f["command_id"],
                                                  expires_at=f["expires_at"], machine_id=f["machine_id"])),
    "shields.network.accept_list_size": lambda c, f: NetworkShield(c).accept_list_size(f["list"]),
    "shields.network.remote_settings": lambda c, f: NetworkShield(c).remote_settings(
        lock=f["lock"], auto_block=f["brute_force_enabled"], failures=f["brute_force_failures"],
        window_minutes=f["brute_force_window_minutes"], block_minutes=f["brute_force_block_minutes"]),
    "shields.network.posture_fix": lambda c, f: NetworkShield(c).posture_fix(f["fix"], f["apply"]),
    "shields.network.tamper_guard": lambda c, f: NetworkShield(c).tamper_guard(f["on"]),
    "shields.network.end_session": lambda c, f: NetworkShield(c).end_session(f["session_id"]),
    "shields.network.block_address": lambda c, f: NetworkShield(c).block_address(f["ip"], f["minutes"]),
    "shields.network.unblock": lambda c, f: NetworkShield(c).unblock(f["ip"]),
    "shields.files.protect": lambda c, f: namespaces.FileShield(c).protect(f["path"]),
    "shields.files.unprotect": lambda c, f: namespaces.FileShield(c).unprotect(f["path"]),
    "shields.files.open": lambda c, f: namespaces.FileShield(c).open_in_sandbox(f["app"]),
    "protection.set": lambda c, f: namespaces.Protection(c).set(stopped=f["stopped"]),
    "shields.update_settings": lambda c, f: namespaces.Shields(c).update_settings(
        "file-shield", enabled=f["enabled"], values=_pairs(f["values"]), remove_unreadable=_pairs(f["remove_unreadable"])),
    "settings.update": lambda c, f: Settings(c).update(
        **{name: value for name, value in f.items() if name not in ("notifications", "categories")},
        notifications=client_models.NotificationPolicyChange.from_json(f["notifications"]),
        categories=[client_models.CategoryChange.from_json(each) for each in f["categories"]]),
    "notifications.lease": lambda c, f: Notifications(c).lease(f["holder"], f["seconds"]),
    "notifications.delivered": lambda c, f: Notifications(c).mark_delivered(f["seq"]),
}


def _sent(call: Callable[[Any, dict], Any], fields: dict) -> list[Any]:
    """The bodies *call* sent. An error AFTER a body was sent is the empty answer not decoding (ignored); an error
    before any was sent means the method can not be called with these fields (a parameter it does not take): that is
    the finding, said as the method says it."""
    connection = _Recording()
    try:
        call(connection, fields)
    except Exception as failed:
        if not connection.bodies:
            pytest.fail(f"the method can not send every field: {type(failed).__name__}: {failed}")
    return connection.bodies


def _merged(bodies: list[Any]) -> dict:
    """The fields the bodies sent carry together (a field set in any of them)."""
    merged: dict = {}
    for body in bodies:
        if isinstance(body, dict):
            merged.update({name: value for name, value in body.items() if value is not None})
    return merged


def test_every_python_method_with_a_body_is_in_the_table():
    _models, routes = _contract()
    assert set(PY_CALLS) | set(NOT_A_NAMESPACE) == {route.operation for route in routes}


@pytest.mark.parametrize("operation", sorted(PY_CALLS))
def test_the_python_client_sends_every_field_of_the_request_record(operation):
    models, routes = _contract()
    record = models.MODELS[next(route.request for route in routes if route.operation == operation)]
    body = _merged(_sent(PY_CALLS[operation], _sample(record, models)))
    missing = [name for name in _missing(body, record, models) if name not in LEFT_OUT.get(operation, {})]
    assert not missing, f"{operation} drops {missing}"


# -- the TypeScript client ----------------------------------------------------------------------------------------

#: operation -> the TypeScript call, with `f` the record's fields (every one set) and the namespace classes in scope.
TS_CALLS = {
    "approvals.answer": "new Approvals(c).answer('a-1', { approve: f.approve, proof: f.proof })",
    "permissions.set": "new Permissions(c).set(f.capability, f.mode, { agents: f.agents, project: f.project, ports: f.ports })",
    "permissions.clear": "new Permissions(c).clear({ permission: f.permission, agent: f.agent, project: f.project, target: f.target, row: f.row })",
    "permissions.folders_set": "new Permissions(c).setFolder(f.path, f.access, { agent: f.agent, project: f.project })",
    "permissions.folders_clear": "new Permissions(c).clearFolder({ path: f.path, agent: f.agent, project: f.project, row: f.row })",
    "permissions.open_place_accept": "new Permissions(c).acceptOpenPlace({ path: f.path, row: f.row })",
    "permissions.open_place_clear": "new Permissions(c).clearOpenPlace({ path: f.path, row: f.row })",
    "permissions.stop_for_restart": "new Permissions(c).stopForRestart(f.instance)",
    "permissions.request": "new AgentPermissions(c).request(f.capability, { what: f.what, reason: f.reason })",
    "permissions.answer": "new Permissions(c).answer('ask-1', f.answer, f.project)",
    "agents.set_hooks": "new Agents(c).setHooks('claude-code', f.on)",
    "agents.protect": "new Agents(c).protect('claude-code', f.on)",
    "shields.change_addition": "new Shields(c).changeAddition('file-shield', f.name, f.body)",
    "shields.network.ssh_settings": "new NetworkShield(c).sshSettings({ level: f.level, removeUnreadable: f.remove_unreadable })",
    "shields.network.approve_key": "new NetworkShield(c).approveKey(f.fingerprint, f.users, f.label)",
    "shields.network.unapprove_key": "new NetworkShield(c).unapproveKey(f.fingerprint)",
    "shields.network.remove_key": "new NetworkShield(c).removeKey(f.user, f.fingerprint)",
    "shields.network.freeze_machine": "new NetworkShield(c).freezeMachine({ reason: f.reason, autoReleaseSeconds: f.auto_release_seconds })",
    "shields.network.unfreeze": "(async () => { await new NetworkShield(c).unfreeze(f.release_code).catch(() => {}); return new NetworkShield(c).unfreezeSigned(f.signature_hex, { commandId: f.command_id, expiresAt: f.expires_at, machineId: f.machine_id }); })()",
    "shields.network.accept_list_size": "new NetworkShield(c).acceptListSize(f.list)",
    "shields.network.remote_settings": "new NetworkShield(c).remoteSettings({ lock: f.lock, autoBlock: f.brute_force_enabled, failures: f.brute_force_failures, windowMinutes: f.brute_force_window_minutes, blockMinutes: f.brute_force_block_minutes })",
    "shields.network.posture_fix": "new NetworkShield(c).postureFix(f.fix, f.apply)",
    "shields.network.tamper_guard": "new NetworkShield(c).tamperGuard(f.on)",
    "shields.network.end_session": "new NetworkShield(c).endSession(f.session_id)",
    "shields.network.block_address": "new NetworkShield(c).blockAddress(f.ip, f.minutes)",
    "shields.network.unblock": "new NetworkShield(c).unblock(f.ip)",
    "shields.files.protect": "new FileShield(c).protect(f.path)",
    "shields.files.unprotect": "new FileShield(c).unprotect(f.path)",
    "shields.files.open": "new FileShield(c).openInSandbox(f.app)",
    "protection.set": "new Protection(c).set(f.stopped)",
    "shields.update_settings": "new Shields(c).updateSettings('file-shield', { enabled: f.enabled, values: Object.fromEntries(f.values.map((r) => [r.key, r.values])), removeUnreadable: Object.fromEntries(f.remove_unreadable.map((r) => [r.key, r.values])) })",
    "settings.update": "new Settings(c).update(f)",
    "notifications.lease": "new Notifications(c).lease(f.holder, f.seconds)",
    "notifications.delivered": "new Notifications(c).markDelivered(f.seq)",
}


def test_every_typescript_method_with_a_body_is_in_the_table():
    _models, routes = _contract()
    assert set(TS_CALLS) | set(NOT_A_NAMESPACE) == {route.operation for route in routes}


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_typescript_client_sends_every_field_of_the_request_record():
    models, routes = _contract()
    records = {route.operation: models.MODELS[route.request] for route in routes if route.operation in TS_CALLS}
    samples = {operation: _sample(record, models) for operation, record in records.items()}
    calls = ",\n".join(f"  {json.dumps(operation)}: async (c, f) => {code}" for operation, code in TS_CALLS.items())
    script = f"""
      const {{ AgentPermissions, Agents, Approvals, FileShield, NetworkShield, Notifications, Permissions, Protection,
              Settings, Shields }} = await import({json.dumps(TS_NAMESPACES)});
      const samples = {json.dumps(samples)};
      const calls = {{\n{calls}\n}};
      const sent = {{}};
      for (const [operation, call] of Object.entries(calls)) {{
        const bodies = [];
        const c = {{ options: {{ timeoutMs: 5000 }},
                     request: async (method, path, options = {{}}) => {{ bodies.push(options.body ?? null);
                       return {{ status: 200, body: {{}}, requestId: "r" }}; }} }};
        try {{ await call(c, samples[operation]); }} catch (failed) {{
          // after a body was sent: the empty answer not decoding (ignored); before: the method could not send it
          if (!bodies.length) bodies.push({{ "could not send": String(failed) }});
        }}
        sent[operation] = bodies;
      }}
      console.log(JSON.stringify(sent));
    """
    done = subprocess.run([shutil.which("node"), "--input-type=module", "-e", script], capture_output=True, text=True,
                          timeout=60, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    sent = json.loads(done.stdout)
    dropped = {}
    for operation, record in records.items():
        missing = [name for name in _missing(_merged(sent[operation]), record, models)
                   if name not in LEFT_OUT.get(operation, {})]
        if missing:
            dropped[operation] = missing
    assert not dropped, f"the TypeScript client drops: {dropped}"
