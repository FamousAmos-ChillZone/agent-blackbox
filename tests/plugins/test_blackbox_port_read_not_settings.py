"""Reading who listens on Blackbox's port is not a change to its settings (BB-393).

`lsof -iTCP:9700`, `ss`, `netstat` only LIST who holds the dashboard's port; they do not talk to the control
API. They were refused as "Change to Blackbox's own settings" because the curl write-flag heuristic matched the
`T` in `-iTCP` and a leading `sudo` defeated the reader check. A write over the API (curl -X POST, code that
posts, a non-reader like socat) still counts.
"""

from __future__ import annotations

from plugins.blackbox.detection.paths import guard_commands as gc

PORTS = (9700,)


def test_reading_the_port_is_not_control_api_use():
    for cmd in ("lsof -iTCP:9700", "lsof -i :9700", "lsof -nP -iTCP:9700 -sTCP:LISTEN",
                "sudo lsof -iTCP:9700", "sudo lsof -i :9700", "ss -ltnp sport = :9700", "netstat -an -p tcp"):
        assert gc.uses_control_api(cmd, PORTS) is False, cmd


def test_a_write_or_a_non_reader_on_the_port_still_counts():
    for cmd in ("curl -X POST http://127.0.0.1:9700/api/settings",
                "curl -XPOST http://127.0.0.1:9700/api/settings",
                "wget --post-data=x http://127.0.0.1:9700/api/settings",
                "socat - TCP:127.0.0.1:9700",
                "python3 -c \"import requests; requests.post('http://127.0.0.1:9700/api/settings')\""):
        assert gc.uses_control_api(cmd, PORTS) is True, cmd


def test_a_plain_read_of_a_read_only_route_is_left_alone():
    assert gc.uses_control_api("curl -s http://127.0.0.1:9700/api/findings", PORTS) is False
    assert gc.uses_control_api("curl http://127.0.0.1:9700/api/health", PORTS) is False


def test_end_to_end_lsof_on_the_port_is_not_flagged_as_a_settings_change(tmp_path, monkeypatch):
    """Through the real verdict, with 9700 as a Blackbox port: the lsof reads raise no blackbox-settings finding."""
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    monkeypatch.setenv("TERMINAL_CWD", str(tmp_path))
    from plugins.blackbox.detection.paths import guard_settings
    monkeypatch.setattr(guard_settings, "_ports", lambda: (9700,))
    from plugins.blackbox import guard
    for cmd in ("sudo lsof -iTCP:9700", "lsof -nP -iTCP:9700 -sTCP:LISTEN"):
        verdict = guard.tool_call_verdict("terminal", {"command": cmd})
        matched = {f.get("matched") for f in (verdict.get("findings") or [])}
        assert "blackbox-settings" not in matched, (cmd, matched)
