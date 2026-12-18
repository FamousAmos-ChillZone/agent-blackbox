"""A chosen public list that downloads nothing is never read as on (BB-092): a fresh install whose list answers
404 says on Network Shield's card and in ``blackbox status`` that the list could not be downloaded and blocks
nothing; once a download works the row counts its names. An integration check (`-m integration`) proves each shipped list still downloads."""

from __future__ import annotations

import io
import urllib.error

import pytest

from plugins.blackbox.shields.network import mode as network_mode, status
from plugins.blackbox.shields.network.protect import blocklists, enforcer_status


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setattr(blocklists, "_memory", {})
    monkeypatch.setattr(enforcer_status.system_helper, "installed", lambda: False)
    return tmp_path


def _pack():
    return next(pack for pack in network_mode.list_packs() if pack.id == "hagezi-multi")


def _answer(monkeypatch, body: bytes | None) -> None:
    def opened(request, timeout):
        if body is None:
            raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, io.BytesIO(b""))
        return io.BytesIO(body)
    monkeypatch.setattr(blocklists._OPENER, "open", opened)


def _list_rows(mode) -> list:
    return [row for section in status.build(mode).sections for row in section.rows if _pack().name in row.text]


def test_a_list_that_answers_404_is_never_read_as_on(monkeypatch):
    _answer(monkeypatch, None)
    assert blocklists.domains(_pack()) == frozenset()
    rows = _list_rows(network_mode.build(enabled=True, lists=("hagezi-multi",)))
    assert len(rows) == 1 and rows[0].state == "warn" and rows[0].state != "active"
    assert "could not be downloaded" in rows[0].text and "blocks nothing" in rows[0].text and "404" in rows[0].sub


def test_once_it_downloads_its_row_counts_its_names(monkeypatch):
    _answer(monkeypatch, None)
    blocklists.domains(_pack())
    _answer(monkeypatch, b"# list\nads.example.com\ntrack.example.net\n")
    monkeypatch.setattr(blocklists, "_memory", {})
    blocklists._cache_path(_pack()).unlink(missing_ok=True)
    assert blocklists.domains(_pack()) == frozenset({"ads.example.com", "track.example.net"})
    rows = _list_rows(network_mode.build(enabled=True, lists=("hagezi-multi",)))
    assert rows[0].state == "active" and "2 names" in rows[0].text and "could not" not in rows[0].text


def test_a_list_not_chosen_has_no_row(monkeypatch):
    _answer(monkeypatch, None)
    assert _list_rows(network_mode.build(enabled=True, lists=())) == []


def test_blackbox_status_says_it_loudly(monkeypatch, capsys):
    from plugins.blackbox import cli
    _answer(monkeypatch, None)
    blocklists.domains(_pack())
    from plugins.blackbox.kernel import config as config_mod
    stored = {"mode": "block", "shields": {"network-shield": {"enabled": True, "lists": ["hagezi-multi"]}}}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: stored)
    cli._print_shield_warnings()
    said = capsys.readouterr().out
    assert "!!" in said and "could not be downloaded" in said and _pack().name in said


@pytest.mark.integration   # reaches the list hosts: excluded by default
@pytest.mark.parametrize("pack", [pack for pack in network_mode.list_packs() if pack.status == "supported"], ids=lambda pack: pack.id)
def test_every_shipped_list_still_downloads_names(pack):
    blocklists._memory.clear()
    assert len(blocklists.domains(pack)) > 1000, f"{pack.id} downloads nothing from its url"
