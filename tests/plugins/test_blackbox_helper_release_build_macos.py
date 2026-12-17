"""The macOS helper release build (plugins/blackbox/helper/release-build-macos.sh) and the check that a
release file names neither the machine nor the person that built it (release-check-private.sh).

The real scripts run with stand-ins for cargo, rustc, lipo, codesign, security and notarytool, so nothing is
compiled, signed or sent anywhere and no keychain is opened:

* one `<sha256>  <asset>` line per processor, the names the installer asks for, when both builds agree;
* a file that holds a home-folder path, the account's name or the machine's name is refused, and nothing
  is written; what is said never repeats the name;
* both processors' files get the same kind of signature; --sign takes a Developer ID certificate only, asks
  for nothing secret, and writes nothing unless Apple accepted the files.
"""

from __future__ import annotations

import getpass
import hashlib
import os
import shutil
import subprocess
from pathlib import Path

import pytest

HELPER = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "helper"
BUILD, CHECK = "release-build-macos.sh", "release-check-private.sh"
ASSETS = ["blackbox-netd-darwin-arm64", "blackbox-netd-darwin-x86_64"]
IDENTITY = "Developer ID Application: Example (TEAM123456)"

TOOLS = {
    "uname": "echo Darwin",
    "rustc": 'echo "rustc ${FAKE_RUST:-1.100.0} (x 2026-11-05)"',
    # Writes a "program" for the --target, holding FAKE_TEXT; FAKE_VARY makes each run differ.
    "cargo": r"""printf '%s\n' "$*|$CARGO_ENCODED_RUSTFLAGS" | tr '\037' ' ' >>"$FAKE_LOG"
for word in "$@"; do triple="$word"; done
mkdir -p "$CARGO_TARGET_DIR/$triple/release"
{ echo "program for $triple"; printf '%s\n' "${FAKE_TEXT:-/rustc/abc/library/core/src/panic.rs /Users/ /home/}"; [ -z "${FAKE_VARY:-}" ] || echo "$CARGO_TARGET_DIR" | cksum; } \
    >"$CARGO_TARGET_DIR/$triple/release/blackbox-netd" """,
    "lipo": 'case "$(head -n 1 "$2")" in *aarch64*) echo arm64 ;; *) echo x86_64 ;; esac',
    "codesign": r"""echo "codesign $*" >>"$FAKE_LOG"
case "$1" in --force) for word in "$@"; do file="$word"; done; echo signed >>"$file" ;; esac""",
    "security": f'echo "  1) ABC \\"{IDENTITY}\\""',
    "xcrun": 'echo "xcrun $*" >>"$FAKE_LOG"; echo "  status: ${FAKE_NOTARY:-Accepted}"',
    "scutil": 'echo "${FAKE_MACHINE_NAME:-Build Mac 07}"',
}


def _run(tmp_path: Path, *args: str, **env: str) -> tuple[subprocess.CompletedProcess[str], Path, str]:
    crate, bin_dir, out = tmp_path / "crate dir", tmp_path / "bin", tmp_path / "out"
    for folder in (crate, bin_dir):
        folder.mkdir(exist_ok=True)
    for name in (BUILD, CHECK):
        shutil.copy(HELPER / name, crate / name)
    for name, body in TOOLS.items():
        (bin_dir / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        (bin_dir / name).chmod(0o755)
    log = tmp_path / "log"
    done = subprocess.run(["/bin/bash", str(crate / BUILD), "--out", str(out), *args], capture_output=True, text=True, timeout=60,
                          check=False, stdin=subprocess.DEVNULL,
                          env={"PATH": f"{bin_dir}:/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(tmp_path), "TMPDIR": str(tmp_path),
                               "FAKE_LOG": str(log), **env})
    return done, out, log.read_text(encoding="utf-8") if log.exists() else ""


def test_two_equal_builds_give_one_line_per_processor(tmp_path):
    done, out, log = _run(tmp_path)
    assert done.returncode == 0, done.stderr
    assert done.stdout == "".join(f"{hashlib.sha256((out / name).read_bytes()).hexdigest()}  {name}\n" for name in ASSETS)
    assert (out / "SHA256SUMS-darwin").read_text(encoding="utf-8") == done.stdout
    builds = [line for line in log.splitlines() if line.startswith("build ")]
    assert len(builds) == 4 and all("--release --locked" in line for line in builds)
    for renamed in (f"{(tmp_path / 'crate dir').resolve()}=helper", f"{tmp_path}/.cargo=cargo", f"{tmp_path}/.rustup=rustup"):
        assert all(f"--remap-path-prefix={renamed}" in line for line in builds), renamed


def test_both_processors_files_get_the_same_ad_hoc_signature(tmp_path):
    _done, _out, log = _run(tmp_path)
    signed = [line.rsplit(" ", 1) for line in log.splitlines() if line.startswith("codesign --force")]
    assert len(signed) == 2 and signed[0][0] == signed[1][0] and signed[0][0].endswith("--sign -")


@pytest.mark.parametrize("text, said", [
    ("/Users/someone/.cargo/registry/src/x.rs", "inside a home or per-user folder"),
    ("/home/someone/.cargo/x.rs", "inside a home or per-user folder"),
    ("C:\\Users\\someone\\x.rs", "inside a home or per-user folder"),
    ("/var/folders/wk/60s3h/T/x.rs", "inside a home or per-user folder"),
    ("built on Build Mac 07 today", "the machine's name"),
])
def test_a_file_that_names_the_builder_is_refused(tmp_path, text, said):
    done, out, _log = _run(tmp_path, FAKE_TEXT=text)
    assert done.returncode != 0 and said in done.stderr and done.stdout == ""
    assert not list(out.glob("*")) if out.exists() else True
    assert "someone" not in done.stderr and "Build Mac 07" not in done.stderr, "the message does not repeat the name"


@pytest.mark.skipif(len(getpass.getuser()) < 4 or getpass.getuser() == "root", reason="this account's name is too short or common to look for")
def test_the_accounts_own_name_is_refused(tmp_path):
    file = tmp_path / "program"
    file.write_bytes(b"\0\x01by " + getpass.getuser().encode() + b"\0")
    done = subprocess.run(["/bin/bash", str(HELPER / CHECK), str(file)], capture_output=True, text=True, timeout=30, check=False)
    assert done.returncode == 1 and "the account's name" in done.stderr and getpass.getuser() not in done.stderr


def test_the_check_needs_a_file_to_read(tmp_path):
    """A missing or empty file is never "names nobody"."""
    (tmp_path / "empty").touch()
    for name in ("missing", "empty"):
        done = subprocess.run(["/bin/bash", str(HELPER / CHECK), str(tmp_path / name)], capture_output=True, text=True, timeout=30, check=False)
        assert done.returncode == 2


@pytest.mark.parametrize("env", [{"FAKE_VARY": "1"}, {"FAKE_RUST": "1.99.0"}], ids=["builds-differ", "another-rust"])
def test_a_refused_build_leaves_no_earlier_result(tmp_path, env):
    out = tmp_path / "out"
    out.mkdir()
    for name in (*ASSETS, "SHA256SUMS-darwin", "kept.txt"):
        (out / name).write_text("earlier", encoding="utf-8")
    done, out, _log = _run(tmp_path, **env)
    assert done.returncode != 0 and done.stdout == "" and [path.name for path in out.iterdir()] == ["kept.txt"]


def test_signing_takes_a_distribution_certificate_and_waits_for_apple(tmp_path):
    wanted = {"BLACKBOX_SIGN_IDENTITY": IDENTITY, "BLACKBOX_NOTARY_PROFILE": "blackbox"}
    done, out, log = _run(tmp_path, "--sign", **wanted)
    assert done.returncode == 0 and len(done.stdout.splitlines()) == 2, done.stderr
    assert log.count(f"--options runtime --timestamp --sign {IDENTITY}") == 2 and "--keychain-profile blackbox --wait" in log
    done, out, _log = _run(tmp_path, "--sign", FAKE_NOTARY="Invalid", **wanted)
    assert done.returncode != 0 and not list(out.glob("*")), "nothing is kept that Apple did not accept"


@pytest.mark.parametrize("env", [{}, {"BLACKBOX_SIGN_IDENTITY": "Apple Development: Someone (X)", "BLACKBOX_NOTARY_PROFILE": "p"},
                                 {"BLACKBOX_SIGN_IDENTITY": IDENTITY}, {"BLACKBOX_SIGN_IDENTITY": IDENTITY + "x", "BLACKBOX_NOTARY_PROFILE": "p"}],
                         ids=["nothing-set", "a-testing-certificate", "no-notary-profile", "not-in-the-keychain"])
def test_signing_without_what_it_needs_stops_before_building(tmp_path, env):
    done, _out, log = _run(tmp_path, "--sign", **env)
    assert done.returncode != 0 and "build --release" not in log


def test_the_scripts_are_programs_and_hold_no_secret_option():
    for name in (BUILD, CHECK):
        assert os.access(HELPER / name, os.X_OK)
    text = (HELPER / BUILD).read_text(encoding="utf-8")
    assert not any(word in text for word in ("--password", "--apple-id", ".p12", "--key "))
