"""The Linux helper release build (plugins/blackbox/helper/release-build-linux.sh, BB-LINUX-046).

The script builds the static Linux `blackbox-netd` for x86_64 and arm64 in one builder image pinned
by digest, twice per architecture, and prints the release-manifest lines only when both builds of
each are byte-identical. These tests run the real script against a fake `docker` that stands in for
the builder (it writes an ELF-shaped program to the mounted /out folder and logs how it was asked),
so the contract is checked without Docker, a network or a Linux machine:

* reproducible builds give one `<sha256>  blackbox-netd-linux-<arch>` line per architecture, the
  asset names the installer asks for, and a SHA256SUMS-linux file;
* two builds that differ, or a program for the wrong architecture, give no line at all;
* every build runs the digest-pinned image for its own platform, with the crate mounted read-only;
* no Docker engine is a clear refusal, never an empty manifest line.
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "plugins" / "blackbox" / "helper" / "release-build-linux.sh"

# The fake builder: `docker info` answers by FAKE_INFO_RC; `docker run` logs its words (one line per
# run) and writes /out/blackbox-netd: an ELF header for the machine its TRIPLE names (or FAKE_MACHINE),
# then a body that is the same every run unless FAKE_VARY makes each run differ.
FAKE_DOCKER = r"""#!/bin/sh
if [ "$1" = info ]; then exit "${FAKE_INFO_RC:-0}"; fi
{ printf '%s' "$*" | tr '\n' ' '; echo; } >> "$FAKE_LOG"
out=""; triple=""; prev=""
for word in "$@"; do
    case "$prev" in
        -v) case "$word" in *:/out) out="${word%:/out}" ;; esac ;;
        -e) case "$word" in TRIPLE=*) triple="${word#TRIPLE=}" ;; esac ;;
    esac
    prev="$word"
done
count=$(( $(cat "$FAKE_COUNTER" 2>/dev/null || echo 0) + 1 ))
echo "$count" > "$FAKE_COUNTER"
case "${FAKE_MACHINE:-$triple}" in
    x86_64*) machine='\076\000' ;;
    *) machine='\267\000' ;;
esac
{
    printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\002\000'
    printf "$machine"
    printf 'program for %s' "$triple"
    if [ -n "${FAKE_VARY:-}" ]; then printf ' run %s' "$count"; fi
} > "$out/blackbox-netd"
"""


def _run(tmp_path: Path, *args: str, **fake: str) -> tuple[subprocess.CompletedProcess[str], Path, list[str]]:
    """Runs a copy of the script from a crate folder outside git (so no commit check applies)."""
    crate = tmp_path / "helper"
    crate.mkdir()
    shutil.copy(SCRIPT, crate / SCRIPT.name)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text(FAKE_DOCKER, encoding="utf-8")
    docker.chmod(0o755)
    log = tmp_path / "docker-runs"
    out = tmp_path / "out"
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path), "TMPDIR": str(tmp_path),
           "FAKE_LOG": str(log), "FAKE_COUNTER": str(tmp_path / "count"), **fake}
    done = subprocess.run(["/bin/bash", str(crate / SCRIPT.name), "--out", str(out), *args], capture_output=True,
                          text=True, timeout=60, env=env, stdin=subprocess.DEVNULL, check=False)
    runs = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    return done, out, runs


def test_reproducible_builds_give_one_manifest_line_per_architecture(tmp_path):
    done, out, runs = _run(tmp_path)
    assert done.returncode == 0, done.stderr
    lines = done.stdout.splitlines()
    assert [line.split("  ")[1] for line in lines] == ["blackbox-netd-linux-x86_64", "blackbox-netd-linux-arm64"]
    for line in lines:
        sha, asset = line.split("  ")
        assert sha == hashlib.sha256((out / asset).read_bytes()).hexdigest()
    assert (out / "SHA256SUMS-linux").read_text(encoding="utf-8") == done.stdout
    assert len(runs) == 4, "each architecture is built twice"


def test_every_build_runs_the_pinned_image_for_its_own_platform_with_the_crate_read_only(tmp_path):
    _done, _out, runs = _run(tmp_path)
    for run, (platform, triple) in zip(runs, [("linux/amd64", "x86_64-unknown-linux-musl")] * 2
                                       + [("linux/arm64", "aarch64-unknown-linux-musl")] * 2):
        assert run.startswith("run --rm "), run
        assert f"--platform {platform} " in run and f"TRIPLE={triple}" in run, run
        assert "docker.io/library/rust:" in run and "@sha256:" in run, "the builder image is pinned by digest"
        assert f"{tmp_path}/helper:/src:ro" in run, "the crate is mounted read-only"
        assert "cargo build --release --locked" in run, run


def test_two_builds_that_differ_give_no_manifest_line(tmp_path):
    done, out, _runs = _run(tmp_path, FAKE_VARY="1")
    assert done.returncode != 0 and "not reproducible" in done.stderr, done.stderr
    assert done.stdout == "" and not (out / "SHA256SUMS-linux").exists()


def test_a_program_for_the_wrong_architecture_is_refused(tmp_path):
    done, _out, _runs = _run(tmp_path, "--arch", "arm64", FAKE_MACHINE="x86_64")
    assert done.returncode != 0 and "is not a 64-bit ELF for arm64" in done.stderr, done.stderr
    assert done.stdout == ""


def test_a_single_build_is_kept_but_gives_no_manifest_line(tmp_path):
    done, out, runs = _run(tmp_path, "--arch", "x86_64", "--once")
    assert done.returncode == 0 and done.stdout == "" and len(runs) == 1, done.stderr
    assert (out / "blackbox-netd-linux-x86_64").exists() and not (out / "SHA256SUMS-linux").exists()


def test_without_a_running_docker_engine_nothing_is_built(tmp_path):
    done, out, runs = _run(tmp_path, FAKE_INFO_RC="1")
    assert done.returncode != 0 and "engine is not running" in done.stderr, done.stderr
    assert runs == [] and done.stdout == "" and not out.exists()
