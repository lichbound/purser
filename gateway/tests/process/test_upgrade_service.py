"""`purser-admin upgrade` across real releases (D35-C4, step 58).

A throwaway git repository holds the gateway at several annotated tags: a good
release, one with a new migration, and broken ones with and without a schema
change. A stand-in `systemctl` on PATH starts and stops the service from that
repository's checkout, as the user unit would. `upgrade` runs as its own process.
Outcomes are read from git, the state directory, the snapshot directory and the
running service.
"""

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from test_service import GATEWAY, purser_command

PYTHON = sys.executable
RELEASES = "| Tag | Storage schema | Wire protocol | What |\n|---|---|---|---|\n"

FAKE_SYSTEMCTL = textwrap.dedent('''\
    #!{python}
    """A stand-in for `systemctl --user start|stop purser`: runs the service from the checkout."""
    import os, signal, subprocess, sys, time
    from pathlib import Path
    verb = sys.argv[2]
    state, repo = os.environ["FAKE_STATE"], os.environ["FAKE_REPO"]
    pidfile = Path(state + ".pid")
    with open(state + ".systemctl.log", "a") as log:
        log.write(verb + "\\n")
    if verb == "start":
        out = open(state + ".service.log", "a")
        p = subprocess.Popen(["{python}", "-m", "purser.service", "--state", state, "--remote-host",
                              "127.0.0.1", "--remote-port", "0"], cwd=repo + "/gateway", stdout=out,
                             stderr=out, start_new_session=True)
        pidfile.write_text(str(p.pid))
    elif verb == "is-active":  # running, and not a zombie
        try:
            state_ = Path(f"/proc/{{int(pidfile.read_text())}}/stat").read_text().split()[2]
        except (OSError, ValueError):
            sys.exit(3)
        sys.exit(3 if state_ == "Z" else 0)
    elif verb == "stop" and pidfile.exists():
        pid = int(pidfile.read_text())
        try:
            os.kill(pid, signal.SIGTERM)
            for _ in range(200):
                os.kill(pid, 0)
                time.sleep(0.1)
        except ProcessLookupError:
            pass
        pidfile.unlink()
''')


def git(repo, *args):
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


def release(repo, tag, rows, edits=()):
    (repo / "RELEASES.md").write_text(RELEASES + "".join(f"| {t} | {s} | 1 | x |\n" for t, s in rows))
    for path, old, new in edits:
        p = repo / path
        text = p.read_text()
        assert text.count(old) == 1, (path, old)
        p.write_text(text.replace(old, new))
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", tag)
    git(repo, "tag", "-a", tag, "-m", tag)


MIGRATION = ('''    (13, "Web Push subscriptions (D33-C2, step 49)", _push_subscriptions),\n''',
             '''    (13, "Web Push subscriptions (D33-C2, step 49)", _push_subscriptions),\n'''
             '''    ({n}, "a test table", lambda db: db.execute("CREATE TABLE t{n}(x)")),\n''')
@pytest.fixture(scope="module")
def template(tmp_path_factory):
    """Tags: v0.1.0 (13), v0.2.0 (13), v0.2.1 broken (13), v0.3.0 (14), v0.4.0 broken (15)."""
    repo = tmp_path_factory.mktemp("template") / "repo"
    (repo / "gateway").mkdir(parents=True)
    for name in ("purser", "adapters", "sdk", "testsupport"):
        shutil.copytree(GATEWAY / name, repo / "gateway" / name,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "test@example.test")
    git(repo, "config", "user.name", "test")
    release(repo, "v0.1.0", [("v0.1.0", 13)])
    release(repo, "v0.2.0", [("v0.1.0", 13), ("v0.2.0", 13)])
    broken = ("gateway/purser/service.py", "    lock = lock_state(state)\n",
              "    lock = lock_state(state)\n    raise SystemExit('this release is broken')\n")
    release(repo, "v0.2.1", [("v0.2.1", 13)], [broken])
    unbroken = (broken[0], broken[2], broken[1])
    m14 = ("gateway/purser/migrations.py", MIGRATION[0], MIGRATION[1].format(n=14))
    release(repo, "v0.3.0", [("v0.3.0", 14)], [unbroken, m14])
    m15 = ("gateway/purser/migrations.py", MIGRATION[1].format(n=14),
           MIGRATION[1].format(n=14) + f'    (15, "another", lambda db: db.execute("CREATE TABLE t15(x)")),\n')
    late_break = ("gateway/purser/service.py", "        Service(state, load_settings(state, args), vulns).run()\n",
                  "        Service(state, load_settings(state, args), vulns)\n"
                  "        raise SystemExit('this release is broken')\n")
    release(repo, "v0.4.0", [("v0.4.0", 15)], [m15, late_break])
    git(repo, "tag", "v0.5.0")  # lightweight: not a release
    # v0.2.3, beside the others from v0.2.0: it starts, but its own check fails.
    git(repo, "checkout", "-q", "--detach", "v0.2.0^{}")
    failing = ("gateway/purser/check.py", "def live(service) -> dict:\n",
               "def live(service) -> dict:\n    return summarize('running', [_item('x', 'fail', 'broken')])\n\n\n"
               "def _live(service) -> dict:\n")
    release(repo, "v0.2.3", [("v0.2.3", 13)], [failing])
    git(repo, "checkout", "-q", "-")
    return repo


class Box:
    """A clone at a tag, its state directory, and the stand-in systemctl."""

    def __init__(self, template, tmp, tag="v0.1.0"):
        self.repo, self.state = tmp / "repo", tmp / "service"
        git(tmp, "clone", "-q", str(template), str(self.repo))
        git(self.repo, "checkout", "-q", "--detach", tag)
        self.state.mkdir(mode=0o700)
        (self.state / "service.json").write_text(json.dumps({"locker": "file"}))
        os.chmod(self.state / "service.json", 0o600)
        bin_ = tmp / "bin"
        bin_.mkdir()
        (bin_ / "systemctl").write_text(FAKE_SYSTEMCTL.format(python=PYTHON))
        (bin_ / "systemctl").chmod(0o755)
        self.snapshots = tmp / ".purser/snapshots"  # under HOME, as upgrade puts them
        self.env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "FAKE_STATE": str(self.state),
                    "FAKE_REPO": str(self.repo), "HOME": str(tmp)}
        self.systemctl("start")
        assert self.admin("status").returncode == 0 or self._wait()

    def _wait(self):
        import time
        for _ in range(100):
            if self.admin("status").returncode == 0:
                return True
            time.sleep(0.1)
        raise AssertionError((self.state.parent / "service.service.log").read_text())

    def systemctl(self, verb):
        subprocess.run([str(self.state.parent / "bin/systemctl"), "--user", verb, "purser"], env=self.env,
                       check=True, timeout=60)

    def admin(self, *args, vulns=()):
        return subprocess.run([*purser_command("purser.admin", vulns, self.repo / "gateway"),
                               "--state", str(self.state), *args],
                              cwd=self.repo / "gateway", env=self.env, capture_output=True, text=True,
                              timeout=300)

    def upgrade(self, tag, *extra, vulns=()):
        r = self.admin("upgrade", tag, "--no-fetch", "--json", *extra, vulns=vulns)
        return r, (json.loads(r.stdout) if r.stdout.strip() else None)

    def at(self):
        return git(self.repo, "describe", "--tags", "--exact-match")

    def schema(self):
        with sqlite3.connect(self.state / "broker.db") as db:
            return db.execute("PRAGMA user_version").fetchone()[0]

    def running(self):
        return self.admin("status").returncode == 0

    def stop(self):
        self.systemctl("stop")


@pytest.fixture
def box(template, tmp_path):
    b = Box(template, tmp_path)
    yield b
    b.stop()


def test_an_upgrade_checks_snapshots_switches_and_checks_again(box):
    r, result = box.upgrade("v0.3.0")
    assert r.returncode == 0, r.stderr
    assert result["upgraded"] == "v0.3.0" and result["schema"] == {"before": 13, "after": 14}
    assert box.at() == "v0.3.0" and box.running() and box.schema() == 14
    snap = Path(result["snapshot"])
    assert snap.parent == box.snapshots and snap.name.startswith("before-v0.3.0-")
    assert json.loads((snap / "manifest.json").read_text())["schema"] == 13
    assert list(box.state.glob("broker.db.v13-*.bak"))  # the migration's own copy
    with sqlite3.connect(box.state / "broker.db") as db:
        entries = [json.loads(b) for (b,) in db.execute("SELECT body FROM journal ORDER BY seq")]
    assert any(e["kind"] == "operator" and e.get("action") == "snapshot" for e in entries)
    calls = (box.state.parent / "service.systemctl.log").read_text().split()
    assert [c for c in calls if c != "is-active"] == ["start", "stop", "start"]


def test_going_back_is_refused(box):
    assert box.upgrade("v0.3.0")[0].returncode == 0
    r, _ = box.upgrade("v0.2.0")
    assert r.returncode == 1 and "downgrade" in r.stderr and box.at() == "v0.3.0" and box.running()


def test_switch_going_back_installs_the_older_code(box):
    assert box.upgrade("v0.3.0")[0].returncode == 0
    r, result = box.upgrade("v0.2.0", vulns=["upgrade_allows_downgrade"])
    assert box.at() == "v0.3.0"  # the old code can't open schema 14, so it came back, stopped
    assert result["upgraded"] is None and result["schema"] == {"before": 14, "after": 14}


@pytest.mark.parametrize("vulns", [(), ("upgrade_dirty_tree",)], ids=["real", "upgrade_dirty_tree"])
def test_local_changes_stop_an_upgrade(box, vulns):
    p = box.repo / "gateway/purser/units.py"
    p.write_text(p.read_text() + "\n# a local edit\n")
    r, _ = box.upgrade("v0.2.0", vulns=vulns)
    if vulns:  # the local edit now runs as if it were the release
        assert r.returncode == 0 and box.at() == "v0.2.0" and "a local edit" in p.read_text()
    else:
        assert r.returncode == 1 and "local_changes" in r.stderr and box.at() == "v0.1.0"
        assert not box.snapshots.exists()
    assert box.running()


@pytest.mark.parametrize("tag, reason", [("v0.5.0", "unknown_tag"), ("v9.9.9", "unknown_tag"),
                                         ("main", "bad_tag"), ("v0.2.1", "unlisted")])
def test_only_an_annotated_listed_release(box, tag, reason):
    if tag == "v0.2.1":  # v0.2.1's own RELEASES.md lists it; make one that doesn't
        git(box.repo, "-c", "user.name=t", "-c", "user.email=t@example.test", "tag", "-a", "v0.2.2",
            "-m", "x", "v0.2.0^{}")
        tag = "v0.2.2"
    r, _ = box.upgrade(tag)
    assert r.returncode == 1 and reason in r.stderr and box.at() == "v0.1.0" and box.running()


@pytest.mark.parametrize("vulns", [(), ("upgrade_skips_check",)], ids=["real", "upgrade_skips_check"])
def test_a_failing_check_stops_an_upgrade(box, vulns):
    os.chmod(box.state, 0o755)  # check fails: the state directory must be owner-only
    r, result = box.upgrade("v0.2.0", vulns=vulns)
    os.chmod(box.state, 0o700)
    if vulns:
        assert result["upgraded"] == "v0.2.0"
    else:
        assert r.returncode == 1 and "check_failed" in r.stderr and box.at() == "v0.1.0"
        assert not box.snapshots.exists()


def test_a_release_whose_check_fails_puts_the_old_code_back(box):
    r, result = box.upgrade("v0.2.3")
    assert r.returncode == 1 and result["failed"] == "the check failed on the new release"
    assert "check after: x: broken" in r.stderr
    assert result["rolled_back"] == "code" and box.at() == "v0.1.0" and box.running()


def test_no_service_waits_for_the_operator_and_checks_they_stopped_it(box):
    """With --no-service the operator is asked to stop it; pressing Enter without stopping changes nothing."""
    r = subprocess.run([PYTHON, "-m", "purser.admin", "--state", str(box.state), "upgrade", "v0.2.0",
                        "--no-fetch", "--no-service", "--ready-seconds", "2"], cwd=box.repo / "gateway",
                       env=box.env, input="\n\n", capture_output=True, text=True, timeout=120)
    assert r.returncode == 1 and "still_running" in r.stderr and "systemctl --user stop purser" in r.stdout
    assert box.at() == "v0.1.0" and box.running()
    assert "stop" not in (box.state.parent / "service.systemctl.log").read_text().split()


def test_a_broken_release_without_a_schema_change_puts_the_old_code_back(box):
    r, result = box.upgrade("v0.2.1")
    assert r.returncode == 1 and result["failed"] == "the new release didn't start"
    assert result["rolled_back"] == "code" and box.at() == "v0.1.0" and box.running() and box.schema() == 13


@pytest.mark.parametrize("vulns", [(), ("upgrade_restores_itself",)], ids=["real", "upgrade_restores_itself"])
def test_a_broken_release_that_moved_the_schema_waits_for_the_operator(box, vulns):
    assert box.upgrade("v0.3.0")[0].returncode == 0
    r, result = box.upgrade("v0.4.0", vulns=vulns)
    assert r.returncode == 1 and box.at() == "v0.3.0"
    if vulns:
        assert result["rolled_back"] == "restored" and box.schema() == 14
        assert list(box.state.parent.glob("service.before-restore-*"))
    else:
        assert result["rolled_back"] is None and box.schema() == 15 and not box.running()
        assert result["restore"] == f"purser-admin restore {result['snapshot']}"
        assert "ends every grant" in r.stderr
        assert not list(box.state.parent.glob("service.before-restore-*"))


@pytest.mark.parametrize("vulns", [(), ("upgrade_without_snapshot",)], ids=["real", "upgrade_without_snapshot"])
def test_every_upgrade_takes_a_snapshot_first(box, vulns):
    r, result = box.upgrade("v0.2.0", vulns=vulns)
    assert r.returncode == 0, r.stderr
    taken = list(box.snapshots.glob("before-v0.2.0-*")) if box.snapshots.exists() else []
    assert (len(taken) == 1) != bool(vulns) and (result["snapshot"] is None) == bool(vulns)


def test_a_fetch_that_fails_says_why(template, tmp_path):
    """A tag made here that differs from origin's stops the fetch; the message names the tag."""
    from purser.upgrade import Upgrade, UpgradeError
    repo = tmp_path / "repo"
    git(tmp_path, "clone", "-q", str(template), str(repo))
    git(repo, "-c", "user.name=t", "-c", "user.email=t@example.test", "tag", "-f", "-a", "v0.2.0", "-m", "local",
        "v0.2.0^{}")
    with pytest.raises(UpgradeError) as exc:
        Upgrade(tmp_path / "service", "v0.2.0", repo=repo, say=lambda *a: None).preflight()
    assert "v0.2.0" in str(exc.value) and "would clobber existing tag" in str(exc.value)
