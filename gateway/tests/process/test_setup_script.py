"""The two shell scripts that put Purser on a machine (step 64): `setup.sh` fetches the newest
release and hands over to `purser-admin setup`; `install.sh` writes the units for its own checkout.
Neither gets a yes here, so no system command can run."""

import os
import shutil
import subprocess

import pytest

from test_service import GATEWAY
from test_upgrade_service import git, release

pytestmark = pytest.mark.skipif(os.getuid() == 0, reason="setup refuses root")


@pytest.fixture
def repo(tmp_path):
    repo = tmp_path / "origin"
    repo.mkdir()
    for name in ("purser", "service"):
        shutil.copytree(GATEWAY / name, repo / "gateway" / name, ignore=shutil.ignore_patterns("__pycache__"))
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "test@example.test")
    git(repo, "config", "user.name", "test")
    release(repo, "v0.9.0", [("v0.9.0", 13)])
    release(repo, "v0.64.0", [("v0.64.0", 13)])
    release(repo, "v0.10.0", [("v0.10.0", 13)])
    git(repo, "tag", "v0.99.0-rc1")
    return repo


def run(tmp_path, script, stdin="", **env):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    out = subprocess.run(["sh", str(script)], input=stdin, capture_output=True, text=True, timeout=60,
                         env={**os.environ, "HOME": str(home), **env})
    return home, out


def test_the_newest_release_is_fetched_once_and_setup_starts(tmp_path, repo):
    home, out = run(tmp_path, GATEWAY / "service/setup.sh", PURSER_REPO=str(repo))
    assert "Fetching Purser v0.64.0" in out.stdout, out.stderr  # by version, not by date or name
    assert git(home / "purser", "describe", "--exact-match", "--tags") == "v0.64.0"
    assert out.returncode == 1 and out.stderr  # setup itself ran, and stopped: no one said yes here
    release(repo, "v0.70.0", [("v0.70.0", 13)])
    home, out = run(tmp_path, GATEWAY / "service/setup.sh", PURSER_REPO=str(repo))
    assert "Fetching" not in out.stdout and "Purser v0.70.0" in out.stdout  # not set up yet: the newest code

    # Once Purser has settings, only `purser-admin upgrade` moves it.
    (home / ".purser/service").mkdir(parents=True)
    (home / ".purser/service/service.json").write_text("{}")
    release(repo, "v0.71.0", [("v0.71.0", 13)])
    for env in ({}, {"PURSER_VERSION": "v0.71.0"}):
        _, out = run(tmp_path, GATEWAY / "service/setup.sh", PURSER_REPO=str(repo), **env)
        assert "Purser v0.70.0" in out.stdout


def test_a_branch_moves_with_a_new_push_but_never_over_local_changes(tmp_path, repo):
    git(repo, "checkout", "-q", "-b", "trial")
    home, _ = run(tmp_path, GATEWAY / "service/setup.sh", PURSER_REPO=str(repo), PURSER_VERSION="trial")
    git(repo, "commit", "-q", "--allow-empty", "-m", "a fix")
    run(tmp_path, GATEWAY / "service/setup.sh", PURSER_REPO=str(repo), PURSER_VERSION="trial")
    assert git(home / "purser", "rev-parse", "HEAD") == git(repo, "rev-parse", "HEAD")
    before = git(repo, "rev-parse", "HEAD")
    git(repo, "commit", "-q", "--allow-empty", "-m", "another")
    (home / "purser/RELEASES.md").write_text("mine")
    _, out = run(tmp_path, GATEWAY / "service/setup.sh", PURSER_REPO=str(repo), PURSER_VERSION="trial")
    assert "local changes" in out.stdout and git(home / "purser", "rev-parse", "HEAD") == before
    assert (home / "purser/RELEASES.md").read_text() == "mine"


def test_a_folder_that_is_not_a_release_is_left_alone(tmp_path, repo):
    (tmp_path / "home" / "purser").mkdir(parents=True)
    (tmp_path / "home" / "purser" / "mine.txt").write_text("mine")
    home, out = run(tmp_path, GATEWAY / "service/setup.sh", PURSER_REPO=str(repo))
    assert out.returncode == 1 and "Move it away" in out.stderr
    assert (home / "purser" / "mine.txt").read_text() == "mine"


def test_install_sh_writes_the_unit_and_command_for_its_checkout(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("ps", "echo systemd"), ("systemctl", f"echo \"$*\" >> {tmp_path}/systemctl.log")):
        (bin_dir / name).write_text(f"#!/bin/sh\n{body}\n")
        (bin_dir / name).chmod(0o755)
    home, out = run(tmp_path, GATEWAY / "service/install.sh", PATH=f"{bin_dir}:{os.environ['PATH']}")
    assert out.returncode == 0 and "No configuration yet" in out.stdout, out.stderr
    unit = (home / ".config/systemd/user/purser.service").read_text()
    assert f"WorkingDirectory={GATEWAY}\n" in unit and "--state %h/.purser/service\n" in unit
    assert (tmp_path / "systemctl.log").read_text() == "--user daemon-reload\n"  # nothing started without settings
    usage = subprocess.run([home / ".local/bin/purser-admin", "--help"], capture_output=True, text=True)
    assert usage.returncode == 0 and "setup" in usage.stdout
