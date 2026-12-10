"""SSH access: keys, approved entries, the person's setting and what is in force with an
organisation's rules (``shields/network/ssh_access``: keys, settings, organisation).

Contracts: a fingerprint is OpenSSH's own (``ssh-keygen -lf``) worked out from the key, and an
entry whose key and fingerprint disagree is refused; a stored list is read entry by entry (one bad
entry drops alone, LES-PENDING-72c44c) while a save is strict; strict or maximum with no approved
entry is refused at write time (the lockout guard); the general settings route can not change SSH
access (it would skip the person's confirmation) and carries its keys over unchanged; an
organisation's level can not be lowered, its entries always count, the person's only when it
allows them, revoked and expired entries never count, and a broken provider counts as none.
"""

from __future__ import annotations

import time

import pytest

from plugins.blackbox.shields.network import mode as network_mode
from plugins.blackbox.shields.network.ssh_access import (ApprovedEntry, OrganisationAccess, SettingsRefused,
                                                       clear_organisation_access, effective,
                                                       register_organisation_access, save_settings, settings)
from plugins.blackbox.shields.network.ssh_access import keys
from plugins.blackbox.shields.network.ssh_access.settings import read_settings

#: Made with ssh-keygen; the fingerprints are what ``ssh-keygen -lf`` printed for them.
LAPTOP = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL06HzReaXIJpmjhfpz2hVDqGVjsTsAGJ41BcfiSHFvA laptop"
LAPTOP_FP = "SHA256:K+saOvCuCHNdu2ozdsc/Uf3iorV0y8+y5TXImCSp4YQ"
CA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHwp/mxeZyfcH//aRReihS1OV2FGaeE6ivPOxvP4nLqr ca"
CA_FP = "SHA256:NQHDJuCxt9icvkF7hlMInR0fq9kTgwqVINS9BPmo1LE"


def _entry(fingerprint=LAPTOP_FP, kind="key", origin="organisation", public_key="", expires_at=0, users=()):
    return ApprovedEntry(fingerprint=fingerprint, kind=kind, public_key=public_key, users=users, sources=(), label="",
                         origin=origin, expires_at=expires_at)


def _org(level=None, approved=(), revoked=(), local=True):
    return OrganisationAccess(name="Acme", level=level, approved=tuple(approved), revoked_fingerprints=tuple(revoked),
                              keep_reachable=(), auto_freeze_level="trusted", release_public_key="", local_entries_allowed=local)


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    section: dict = {}
    monkeypatch.setattr(network_mode, "stored_section", lambda: dict(section))
    monkeypatch.setattr(network_mode, "current", lambda: network_mode.build(enabled=True))
    clear_organisation_access()
    yield section
    clear_organisation_access()


# ------------------------------------------------------------------ keys


def test_a_fingerprint_is_the_one_ssh_keygen_prints():
    assert keys.fingerprint_of(LAPTOP) == LAPTOP_FP
    assert keys.fingerprint_of(CA) == CA_FP
    assert keys.key_without_comment(LAPTOP) == LAPTOP.rsplit(" ", 1)[0]


@pytest.mark.parametrize("bad", ["", "ssh-ed25519", "ssh-rsa " + LAPTOP.split()[1], "ssh-ed25519 not*base64", "ssh-dss AAAA"])
def test_anything_but_a_public_key_has_no_fingerprint(bad):
    assert keys.fingerprint_of(bad) is None


def test_an_entry_whose_key_and_fingerprint_disagree_is_refused():
    assert keys.read_entry({"fingerprint": CA_FP, "public_key": LAPTOP}) is None
    entry = keys.read_entry({"public_key": LAPTOP})
    assert entry is not None and entry.fingerprint == LAPTOP_FP and entry.public_key == LAPTOP.rsplit(" ", 1)[0]


@pytest.mark.parametrize("bad", [
    {"kind": "authority", "fingerprint": CA_FP},                  # an authority needs its key
    {"fingerprint": LAPTOP_FP, "users": ["root; rm"]},
    {"fingerprint": LAPTOP_FP, "sources": ["example.com"]},
    {"fingerprint": LAPTOP_FP, "expires_at": "soon"},
    {"fingerprint": "SHA256:short"},
    {"fingerprint": LAPTOP_FP, "kind": "password"},
])
def test_an_invalid_entry_is_refused(bad):
    assert keys.read_entry(bad) is None


# ------------------------------------------------------------------ the person's setting


def test_a_bad_stored_entry_drops_alone_and_is_named():
    found = read_settings({"ssh_level": "strict", "ssh_approved": [{"fingerprint": "nope"}, {"fingerprint": LAPTOP_FP}]})
    assert found.level == "strict" and [e.fingerprint for e in found.entries] == [LAPTOP_FP]
    assert found.problems == ("shields.network-shield.ssh_approved[0] is not valid and is ignored",)


def test_an_unknown_stored_level_reads_as_flag_and_says_so():
    found = read_settings({"ssh_level": "paranoid"})
    assert found.level == "flag" and found.problems


def test_a_save_is_strict_and_stores_nothing_on_a_bad_entry(monkeypatch):
    written = []
    monkeypatch.setattr("plugins.blackbox.kernel.settings.write_settings", lambda *a, **k: written.append(a) or {"ok": True})
    with pytest.raises(SettingsRefused):
        save_settings("flag", [{"fingerprint": LAPTOP_FP}, {"fingerprint": "bad"}])
    assert written == []


def test_strict_or_maximum_with_nothing_approved_is_refused_as_a_lockout(monkeypatch):
    written = []
    monkeypatch.setattr("plugins.blackbox.kernel.settings.write_settings", lambda *a, **k: written.append(a) or {"ok": True})
    for level in ("strict", "maximum"):
        with pytest.raises(SettingsRefused, match="nobody could log in"):
            save_settings(level, [])
    expired = {"fingerprint": LAPTOP_FP, "expires_at": int(time.time()) - 10}
    with pytest.raises(SettingsRefused, match="nobody could log in"):
        save_settings("strict", [expired])
    assert written == []


def test_strict_with_an_approved_key_is_written_with_ssh_access_s_keys(home, monkeypatch):
    written = []
    monkeypatch.setattr("plugins.blackbox.kernel.settings.write_settings", lambda payload, **k: written.append(payload) or {"ok": True})
    save_settings("strict", [{"public_key": LAPTOP, "users": ["ops"]}])
    section = written[0]["shields"]["network-shield"]
    assert section["ssh_level"] == "strict" and section["ssh_approved"][0]["fingerprint"] == LAPTOP_FP
    assert section["enabled"] is True, "the rest of the shield's section is written complete"


def test_an_organisation_entry_satisfies_the_lockout_guard(monkeypatch):
    monkeypatch.setattr("plugins.blackbox.kernel.settings.write_settings", lambda *a, **k: {"ok": True})
    register_organisation_access(lambda: _org(approved=[_entry()]))
    save_settings("strict", [])


def test_the_general_settings_route_can_not_change_ssh_access_and_carries_it_over(home):
    _, section, errors = network_mode.validate({"shields": {"network-shield": {"ssh_level": "flag"}}})
    assert section == {} and errors and "SSH access panel" in errors[0]
    home.update({"ssh_level": "strict", "ssh_approved": [{"fingerprint": LAPTOP_FP}]})
    _, section, errors = network_mode.validate({"shields": {"network-shield": {"block": ["tracker.example"]}}})
    assert not errors and section["ssh_level"] == "strict" and section["ssh_approved"] == [{"fingerprint": LAPTOP_FP}]


# ------------------------------------------------------------------ with an organisation


def test_the_organisation_s_level_can_not_be_lowered(home):
    home.update({"ssh_level": "flag"})
    register_organisation_access(lambda: _org(level="strict", approved=[_entry()]))
    assert effective().level == "strict"
    home.update({"ssh_level": "maximum"})
    assert effective().level == "maximum", "the person may go higher"


def test_local_entries_count_only_when_the_organisation_allows_them(home):
    home.update({"ssh_approved": [{"public_key": CA, "kind": "authority"}]})
    register_organisation_access(lambda: _org(approved=[_entry()], local=False))
    assert [e.fingerprint for e in effective().approved] == [LAPTOP_FP]
    register_organisation_access(lambda: _org(approved=[_entry()], local=True))
    assert {e.fingerprint for e in effective().approved} == {LAPTOP_FP, CA_FP}


def test_revoked_expired_and_invalid_organisation_entries_never_count(home):
    now = time.time()
    register_organisation_access(lambda: _org(approved=[_entry(), _entry(CA_FP, "authority", public_key=keys.key_without_comment(CA),
                                                                         expires_at=int(now) - 1),
                                                        _entry("SHA256:bogus")], revoked=[LAPTOP_FP]))
    assert effective(now).approved == ()


def test_a_broken_provider_counts_as_no_organisation(home):
    def broken():
        raise RuntimeError("add-on bug")
    register_organisation_access(broken)
    current = effective()
    assert current.organisation is None and current.level == "flag"
