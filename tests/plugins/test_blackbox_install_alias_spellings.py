"""An install is an install in every spelling its manager accepts (BB-330).

``gem i NAME`` and ``cargo +nightly install NAME`` were not read as installs at all, so in Block mode a package listed
as malware in every version went through and nothing was recorded. The same held for any shortening RubyGems and npm
accept (``gem inst``, ``npm upd``), for a manager option with a value in front of the verb (``pip --proxy URL install
NAME``), and for the installs that name no package but take a whole lockfile (``npm clean-install``, ``npm ins``).

The spellings are the managers' own: npm's ``lib/utils/cmd-list.js`` (11.6, 11.20 and 12.0 agree), RubyGems'
``Gem::CommandManager#find_command`` and the ``--help`` of pip, cargo and uv.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.detection import detect_dependency, parse_dependency_installs
from plugins.blackbox.detection.manifests.commands import install_sites
from plugins.blackbox.ruleset import Ruleset

NAMED = {
    "rubygems": ["gem i", "gem ins", "gem inst", "gem insta", "gem instal", "gem install", "gem up", "gem update", "gem exec",
                 "gem --config-file f install", "gem -q i", "gem3.1 install"],
    "cargo": ["cargo +nightly install", "cargo +stable add", "cargo +1.80.0 install", "cargo +nightly -q install",
              "cargo --color never install", "cargo -Z unstable-options install", "cargo -q install",
              "rustup run nightly cargo install", "~/.cargo/bin/cargo +nightly install"],
    "npm": ["npm ins", "npm inst", "npm isntal", "npm upd", "npm upgrad", "npm exe", "npm link", "npm ln", "npm install-t",
            "npm --color always i", "npm --color i", "npm --global true i", "npm --loglevel error i",
            "npm --prefix exec install", "bun --cwd x add", "pnpm -w add", "npm -p i", "npm -P i", "pnpm --color always add",
            "pnpm --reporter silent add", "pnpm upgrade", "yarn --cache-folder d add", "yarn --cwd d workspace w add",
            "bun --cwd d add", "deno i"],
    "pypi": ["pip --proxy http://p.test install", "pip --timeout 5 install", "pip --log f install", "pip --cache-dir d install",
             "pip --python p install", "pip3.12 --retries 2 install", "python3 -m pip --proxy http://p.test install",
             "uv --color never add", "uv --directory d add", "uv pip --python p install", "uv tool -q install",
             "uv --config-file f tool run", "poetry --directory d add", "poetry -P d add", "pdm -p d add"],
}


@pytest.mark.parametrize("ecosystem, start", [(ecosystem, start) for ecosystem, starts in NAMED.items() for start in starts])
def test_every_spelling_of_an_install_names_its_package(ecosystem, start):
    assert parse_dependency_installs(f"{start} evil") == [{"ecosystem": ecosystem, "name": "evil", "version": ""}]
    rules = Ruleset(dependency={f"{ecosystem}:evil@*": {"identifier": f"dep:{ecosystem}:evil@*", "severity": "critical", "name": "x"}})
    assert [found.identifier for found in detect_dependency("Bash", {"command": f"{start} evil"}, rules)] == [f"dep:{ecosystem}:evil@*"]


@pytest.mark.parametrize("start", ["npm cr", "npm crea", "npm inn", "npm innit"])
def test_every_spelling_of_npm_init_runs_the_create_package(start):
    assert parse_dependency_installs(f"{start} evil") == [{"ecosystem": "npm", "name": "create-evil", "version": ""}]


@pytest.mark.parametrize("command", [
    "gem in evil",                      # ambiguous (info, install): RubyGems refuses it
    "gem u evil", "gem uninstall evil", "gem info evil", "gem list evil", "gem unpack evil",
    "npm un evil", "npm r evil", "npm run install evil", "npm view evil", "npm t evil", "npm se evil",
    "npm --loglevel error run evil", "npm --silent uninstall evil",
    "cargo +nightly uninstall evil", "cargo +nightly run evil", "cargo +nightly build", "cargo + install",
    "pip --proxy http://p.test uninstall evil", "pip --proxy http://p.test show evil", "uv --color never run evil.py", "uv -q run evil.py",
    "gem update --system 3.5.0", "gem; i evil", "cargo +nightly; install evil"])
def test_what_installs_nothing_by_name_still_names_nothing(command):
    assert parse_dependency_installs(command) == []


@pytest.mark.parametrize("command, manager, strict", [
    ("npm ins", "npm", False), ("npm it", "npm", False), ("npm isntal", "npm", False), ("npm --loglevel error install", "npm", False),
    ("npm clean-install", "npm", True), ("npm ic", "npm", True), ("npm cit", "npm", True), ("npm sit", "npm", True),
    ("npm install-clean", "npm", True), ("npm --loglevel error ci", "npm", True), ("pnpm --reporter silent i", "pnpm", False),
    ("cargo +nightly build", "cargo", False), ("cargo +nightly --color never build", "cargo", False), ("uv --color never sync", "uv", False)])
def test_every_spelling_of_a_lockfile_install_is_one(command, manager, strict):
    [site] = install_sites(command, folder="/work")
    assert (site.manager, site.folder, site.named, site.strict) == (manager, "/work", (), strict)


def test_an_option_in_front_of_the_verb_still_moves_the_folder():
    assert [site.folder for site in install_sites("npm --prefix app ins && npm --loglevel error --prefix web clean-install", folder="/work")] == [
        "/work/app", "/work/web"]
    [site] = install_sites("pip3.12 --proxy http://p.test install -r r.txt", folder="/work")
    assert (site.manager, site.files) == ("pip", ("/work/r.txt",))


def test_a_lockfile_verb_that_installs_nothing_is_no_site():
    for command in ("npm test", "npm c get x", "npm cl", "cargo +nightly run", "cargo +nightly", "npm --loglevel error run ci"):
        assert install_sites(command, folder="/work") == [], command
