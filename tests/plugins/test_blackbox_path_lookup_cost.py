"""Judging a path reads the disk once per path, and never a folder the Mac mounts on demand.

``cat /home/ubuntu/x`` on a Mac (a server's path, named in an ordinary command) was looked up once per protected
pattern: thousands of directory-service questions, about 25 s for one call, past the time an agent waits for its
hook. ``/net/<host>`` can ask a server on the network, which the check between an agent and its action never may.
Contracts: the number of lookups does not grow with the number of protected patterns; an on-demand folder is
judged by its text; links and protected places are still found.
"""

from __future__ import annotations

import collections
import os
import pwd
import random

import pytest

from plugins.blackbox.detection import detect_custom_fileaccess, protected_path_touches
from plugins.blackbox.detection.paths.protected import matching, rule
from plugins.blackbox.kernel import path_spelling

ON_DEMAND = ("/home/", "/net/", "/Network/Servers/")


@pytest.fixture
def looked_up(monkeypatch):
    """Every path and user name the checks look up, counted."""
    seen: collections.Counter[str] = collections.Counter()
    real_lstat, real_stat, real_user = os.lstat, os.stat, pwd.getpwnam

    def counted(real, name):
        seen[str(name)] += 1
        return real(name)
    monkeypatch.setattr(os, "lstat", lambda path, *a, **k: (seen.update([str(path)]), real_lstat(path, *a, **k))[1])
    monkeypatch.setattr(os, "stat", lambda path, *a, **k: (seen.update([str(path)]), real_stat(path, *a, **k))[1])
    monkeypatch.setattr(pwd, "getpwnam", lambda name: counted(real_user, name))
    return seen


def _touches(command: str, patterns: list[str]) -> list[str]:
    return [touch.pattern for touch in protected_path_touches("terminal", {"command": command}, patterns)]


MANY = [f"~/kept-{number}/*" for number in range(40)]


@pytest.mark.parametrize("word,name", [("{folder}/plain/x.txt", "{folder}/plain"), ("~nobody-by-this-name/x", "nobody-by-this-name")])
def test_a_path_is_looked_up_the_same_number_of_times_for_one_pattern_and_for_forty(looked_up, tmp_path, word, name):
    folder = os.path.realpath(tmp_path)
    (tmp_path / "plain").mkdir()
    word, name = word.format(folder=folder), name.format(folder=folder)
    counts = []
    for patterns in (MANY[:1], MANY):
        looked_up.clear()
        assert _touches(f"cat {word}", patterns) == []
        counts.append(looked_up[name])
    assert counts[0] == counts[1] <= 4, counts


@pytest.mark.parametrize("path", ["/home/ubuntu/app/x", "/net/some-host/x", "/Network/Servers/h/x", "/home/ubuntu/*.pem", "/System/Volumes/Data/home/u/x"])
def test_a_folder_mounted_on_demand_is_never_looked_up(looked_up, monkeypatch, path):
    monkeypatch.setattr(path_spelling, "ON_DEMAND", ON_DEMAND, raising=False)
    _touches(f"cat {path}", MANY)
    protected_path_touches("read_file", {"path": path}, MANY)
    assert [each for each in looked_up if each.startswith(("/home/", "/net/", "/Network/Servers/", "/System/Volumes/Data/home"))] == []


def test_a_protected_place_there_is_still_judged_by_its_text(monkeypatch):
    monkeypatch.setattr(path_spelling, "ON_DEMAND", ON_DEMAND, raising=False)
    assert _touches("cat /home/me/secret/key", ["/home/me/secret/*"]) and _touches("tar czf x.tgz /home/me", ["/home/me/secret/*"])
    assert detect_custom_fileaccess("read_file", {"path": "/home/me/secret/../secret/key"}, ["/home/me/secret/*"])
    assert _touches("cat server.k* /home/x/.env*", [".env"])


def test_a_home_that_is_itself_mounted_there_keeps_every_protection(monkeypatch, tmp_path):
    """Some companies mount people's homes under ``/home`` on a Mac: the person's own home is looked up as any home."""
    root = os.path.realpath(tmp_path)
    home = tmp_path / "me"
    (home / "kept").mkdir(parents=True)
    (home / "kept" / "key").write_text("x", encoding="utf-8")
    (home / "link").symlink_to(home / "kept")
    (tmp_path / "meg").mkdir()
    monkeypatch.setenv("HOME", f"{root}/me")
    monkeypatch.setattr(path_spelling, "ON_DEMAND", (root + "/",), raising=False)
    for command in ("cat ~/link/key", f"cat {root}/me/link/key", "cat ~/ke*/k*", "cat ~/kept/key"):
        assert _touches(command, ["~/kept/*"]) == ["~/kept/*"], command
    assert path_spelling.on_demand(f"{root}/meg/x") and path_spelling.on_demand(f"{root}/other") and not path_spelling.on_demand("~/x")


def test_links_wildcards_and_the_home_sign_still_lead_to_the_protected_file(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / "kept").mkdir()
    (tmp_path / "kept" / "key").write_text("x", encoding="utf-8")
    (tmp_path / "link").symlink_to(tmp_path / "kept")
    for command in ("cat ~/link/key", f"cat {tmp_path}/ke*/k*", "cat ~/kept/../kept/key", f"cp -r {tmp_path}/link /tmp/x"):
        assert _touches(command, ["~/kept/*"]) == ["~/kept/*"], command


def test_a_home_or_a_variable_that_changes_is_never_judged_by_what_it_was(monkeypatch, tmp_path):
    """What a path's text means is kept between calls, but never past a change of the home or of a variable."""
    for name in ("one", "two"):
        monkeypatch.setenv("HOME", str(tmp_path / name))
        monkeypatch.setenv("PLACE", str(tmp_path / name / "kept"))
        for path in (f"{tmp_path}/{name}/kept/key", "~/kept/key", "$PLACE/key"):
            assert detect_custom_fileaccess("read_file", {"path": path}, ["~/kept/*"]), (name, path)
    assert not detect_custom_fileaccess("read_file", {"path": f"{tmp_path}/one/kept/key"}, ["~/kept/*"])


def test_a_word_no_pattern_can_name_is_not_compared_with_each_of_them(monkeypatch):
    asked: list[str] = []
    real = rule._protects
    monkeypatch.setattr(rule, "_protects", lambda path, *rest: (asked.append(path), real(path, *rest))[1])
    assert _touches("\n".join(f"cp in/{number}.txt out/{number}.txt" for number in range(50)), MANY) == []
    assert asked == []
    assert _touches("cp ~/kept-7/x out/", MANY) == ["~/kept-7/*"] and asked


PARTS = ["~", "", "..", ".", "kept", "Kept", "a", "b.pem", ".env", ".env.example", "x*", "*", "?", "[ab]", "**", "deep", "\u00e9", "e\u0301", " s p", "$HOME", "a+b", "(", "c|d"]


def test_the_quick_question_never_says_no_where_one_pattern_protects(monkeypatch, tmp_path):
    """The one combined question against the exact answer of every pattern, on seeded random paths and patterns."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(matching, "_names_overlap", lambda *_: True)   # the widest exact answer, without its search of real folders
    source, yes, no = random.Random(20261217), 0, 0
    for _ in range(6000):
        patterns = ["/".join(source.choice(PARTS) for _ in range(source.randint(1, 4))) or "x" for _ in range(source.randint(1, 6))]
        path, mode = "/".join(source.choice(PARTS) for _ in range(source.randint(1, 4))), source.choice(["read", "write", "copy", "tree", "copy-names:*.pem"])
        found = [path, f"{tmp_path}/{path}"] if source.random() < 0.5 else [path]
        exact = [pattern for pattern in patterns if matching._protects(path, found, mode, pattern)]
        quick = matching.could_reach(found, mode, tuple(patterns))
        assert quick or not exact, (path, mode, exact)
        yes, no = yes + bool(exact), no + (not quick)
    assert yes > 300 and no > 300   # both answers were really tried
