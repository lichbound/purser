"""`purser-admin upgrade TAG`: move a running service forward to a release (D35(6), D35-C4, step 58).

    1. fetch tags from `origin` (unless --no-fetch)
    2. refuse: local changes to tracked files; a tag that isn't annotated or isn't listed in
       RELEASES.md at that tag; a release whose schema is older than the database's (going
       back is a restore, through the fence)
    3. `check` must pass
    4. snapshot to ~/.purser/snapshots/before-TAG-TIME
    5. stop the service (`systemctl --user stop purser`), `git checkout --detach TAG`
    6. start it (it migrates, keeping its own .bak copy) and `check` again

If the new release won't start or its check fails, the code goes back to the commit it
came from. If the database's schema didn't change, the old code starts again and nothing
else has changed. If it did, the old code can't open it: `upgrade` stops and prints the
`restore` command for its snapshot. It never restores on its own, because a restore ends
every grant (D35-C3) and that is the operator's call.

Only the user unit is touched, never anything system-wide. With `--no-service` the
operator stops and starts the service when told to.
"""

from __future__ import annotations

import re
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TAG = re.compile(r"v\d+\.\d+\.\d+")
ROW = re.compile(r"^\|\s*`?(v\d+\.\d+\.\d+)`?\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|")
READY_SECONDS = 60.0

# Vulnerable controls, for tests only: each removes one protection.
VULNERABILITIES = frozenset({
    "upgrade_skips_check",  # a failing check doesn't stop the upgrade, before or after
    "upgrade_without_snapshot",  # no snapshot is taken before the code changes
    "upgrade_dirty_tree",  # local changes to tracked files are checked out over
    "upgrade_allows_downgrade",  # a release older than the database's schema is installed
    "upgrade_restores_itself",  # a failed upgrade restores its snapshot without the operator
})


class UpgradeError(Exception):
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


def releases(text: str) -> dict[str, dict]:
    """RELEASES.md's table: each tag's storage schema and wire protocol."""
    out = {}
    for line in text.splitlines():
        if m := ROW.match(line.strip()):
            out[m.group(1)] = {"schema": int(m.group(2)), "protocol": int(m.group(3))}
    return out


def git(*args, repo: Path = REPO, check=True) -> str:
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=120)
    if check and r.returncode != 0:
        raise UpgradeError("git", f"git {' '.join(args)}: {r.stderr.strip() or r.stdout.strip()}")
    return r.stdout.strip()


def db_schema(state: Path) -> int:
    db = sqlite3.connect(f"file:{state / 'broker.db'}?mode=ro", uri=True)
    try:
        return db.execute("PRAGMA user_version").fetchone()[0]
    finally:
        db.close()


class Upgrade:
    def __init__(self, state: Path, tag: str, *, fetch=True, service=True, say=print,
                 wait=None, vulns=(), repo: Path = REPO, snapshots: Path | None = None,
                 ready_seconds: float = READY_SECONDS):
        if set(vulns) - VULNERABILITIES:
            raise ValueError("unknown upgrade vulnerability")
        self.state, self.tag, self.fetch, self.service = Path(state), tag, fetch, service
        self.say, self.vulns, self.repo = say, set(vulns), repo
        self.wait = wait or (lambda prompt: input(prompt + " Press Enter when done. "))
        self.snapshots = snapshots or Path.home() / ".purser" / "snapshots"
        self.ready_seconds = ready_seconds

    # ---- the service ----

    def _request(self, op, **args):
        from .admin import AdminError, request
        try:
            return request(self.state, op, **args)
        except (AdminError, OSError) as exc:  # OSError: the service went away mid-request
            raise UpgradeError("service", str(exc)) from None

    def _systemctl(self, verb):
        if not self.service:
            self.wait(f"{verb.capitalize()} the Purser service now (systemctl --user {verb} purser).")
            return
        r = subprocess.run(["systemctl", "--user", verb, "purser"], capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise UpgradeError("systemctl", f"systemctl --user {verb} purser: {r.stderr.strip()}")

    def _running(self) -> bool:
        from .admin import AdminError, request
        try:
            request(self.state, "status")
            return True
        except (AdminError, OSError):  # not there, or going away as we asked
            return False

    def _unit_failed(self) -> bool:
        """The unit is no longer active: the service exited (systemd may be about to restart it)."""
        if not self.service:
            return False
        r = subprocess.run(["systemctl", "--user", "is-active", "--quiet", "purser"], timeout=30)
        return r.returncode != 0

    def _await(self, up: bool) -> bool:
        deadline = time.monotonic() + self.ready_seconds
        while time.monotonic() < deadline:
            if self._running() == up:
                return True
            if up and self._unit_failed():
                return False
            time.sleep(0.2)
        return False

    def _check(self, when) -> dict:
        report = self._request("check")
        failed = [c for c in report["checks"] if c["status"] == "fail"]
        for c in failed:
            self.say(f"  check {when}: {c['check']}: {c['detail']}")
        return {"fail": len(failed), "warn": report["summary"]["warn"]}

    # ---- the steps ----

    def preflight(self) -> dict:
        if not TAG.fullmatch(self.tag):
            raise UpgradeError("bad_tag", "a release tag looks like v0.58.0")
        if self.fetch:
            self.say("Fetching release tags from origin...")
            git("fetch", "--tags", "origin", repo=self.repo)  # not --quiet, which hides why it refused a tag
        if git("cat-file", "-t", f"refs/tags/{self.tag}", repo=self.repo, check=False) != "tag":
            raise UpgradeError("unknown_tag", f"{self.tag} isn't an annotated tag here")
        if git("status", "--porcelain", "--untracked-files=no", repo=self.repo) and \
                "upgrade_dirty_tree" not in self.vulns:
            raise UpgradeError("local_changes", f"{self.repo} has changes to tracked files; commit or "
                                                "discard them first")
        listed = releases(git("show", f"{self.tag}:RELEASES.md", repo=self.repo, check=False))
        if self.tag not in listed:
            raise UpgradeError("unlisted", f"{self.tag} isn't in RELEASES.md at that tag")
        target = listed[self.tag]
        current = db_schema(self.state)
        if target["schema"] < current and "upgrade_allows_downgrade" not in self.vulns:
            raise UpgradeError("downgrade", f"{self.tag} knows schema {target['schema']}; the database is at "
                                            f"{current}. Going back is a restore, through the fence")
        return {"from": git("rev-parse", "HEAD", repo=self.repo), "schema": current, "target": target}

    def run(self) -> dict:
        plan = self.preflight()
        before = self._check("before")
        if before["fail"] and "upgrade_skips_check" not in self.vulns:
            raise UpgradeError("check_failed", "fix what `purser-admin check` reports, then upgrade")
        snapshot = None
        if "upgrade_without_snapshot" not in self.vulns:
            self.snapshots.mkdir(mode=0o700, parents=True, exist_ok=True)
            path = self.snapshots / f"before-{self.tag}-{time.strftime('%Y%m%d-%H%M%S')}"
            snapshot = self._request("snapshot", path=str(path))["snapshot"]
            self.say(f"Snapshot: {snapshot}")
        self._systemctl("stop")
        if not self._await(False):
            raise UpgradeError("still_running", "the service didn't stop; nothing was changed")
        git("checkout", "--quiet", "--detach", self.tag, repo=self.repo)
        self.say(f"Checked out {self.tag}. Starting it...")
        self._systemctl("start")
        failure = None
        if not self._await(True):
            failure = "the new release didn't start"
        else:
            after = self._check("after")
            if after["fail"] and "upgrade_skips_check" not in self.vulns:
                failure = "the check failed on the new release"
        if failure is None:
            return {"upgraded": self.tag, "from": plan["from"], "snapshot": snapshot,
                    "schema": {"before": plan["schema"], "after": db_schema(self.state)}}
        return self._back(plan, snapshot, failure)

    def _back(self, plan, snapshot, failure) -> dict:
        self.say(f"{failure}. Putting the previous code back.")
        self._systemctl("stop")
        self._await(False)
        git("checkout", "--quiet", "--detach", plan["from"], repo=self.repo)
        now = db_schema(self.state)
        result = {"upgraded": None, "failed": failure, "from": plan["from"], "snapshot": snapshot,
                  "schema": {"before": plan["schema"], "after": now}}
        if now == plan["schema"]:
            self._systemctl("start")
            result["rolled_back"] = "code" if self._await(True) else "code, but it didn't start"
            return result
        if "upgrade_restores_itself" in self.vulns and snapshot:
            from .snapshot import restore
            restore(self.state, Path(snapshot))
            self._systemctl("start")
            result["rolled_back"] = "restored"
            return result
        result["rolled_back"] = None
        result["restore"] = (f"purser-admin restore {snapshot}" if snapshot else
                             "no snapshot was taken; restore one you trust")
        self.say(f"The database moved to schema {now}, which the previous code can't open. The service "
                 f"stays stopped. To go back, run `{result['restore']}`, which ends every grant (D35-C3), "
                 "then start the service.")
        return result
