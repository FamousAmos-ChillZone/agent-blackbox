"""An update ends by naming every plugin it turned off or back on (FIX-1006)."""
from __future__ import annotations

import json

from hermes_cli import update_completion


def test_the_dependency_warnings_are_the_last_thing_the_update_prints(tmp_path, monkeypatch, capsys):
    """The real completion, with its steps stubbed: the sync's warning comes after "Update complete!"."""
    from hermes_cli import update_receipt

    warning = "Disabled plugin 'guard' in /home/x: versions conflict; it is OFF until a later update"
    request = {"receipt": {"update_id": "u1"}, "gateway_mode": False, "windows_resume": None,
               "pm_receipt": {"update_id": "u1", "warnings": [{"message": warning, "at": "now"}]}}
    monkeypatch.setattr(update_completion, "_resume_receipt", lambda receipt: None)
    monkeypatch.setattr(update_completion, "_complete_selected", lambda request: print("✓ Update complete!") or True)
    monkeypatch.setattr(update_completion, "_read_terminal_receipt", lambda request: {"outcome": "success"})
    monkeypatch.setattr(update_receipt, "record_stage", lambda *args: None)
    monkeypatch.setattr(update_receipt, "finalize_pending_update_receipt", lambda *args: None)
    monkeypatch.setattr("hermes_cli.update_cmd._resume_windows_gateways_after_update", lambda token: None)

    assert update_completion._finish(request, tmp_path / "result.json") == 0

    lines = capsys.readouterr().out.strip().splitlines()
    assert lines[0] == "✓ Update complete!" and lines[-1].endswith(warning)
    assert json.loads((tmp_path / "result.json").read_text(encoding="utf-8"))["exit_code"] == 0


def test_an_update_without_warnings_adds_nothing(capsys):
    update_completion._repeat_dependency_warnings({"pm_receipt": {"warnings": []}})
    update_completion._repeat_dependency_warnings({"pm_receipt": None})
    assert capsys.readouterr().out == ""
