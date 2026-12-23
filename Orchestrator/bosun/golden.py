"""`bosun golden`: the golden path from a fresh install to one report (D34, D35(7), D34-C1).

Run it on a fresh, disposable Ubuntu 26.04 (or 24.04) machine, from a checkout of a release tag:

    python3 -m bosun.golden --person matt --inbox you@example.com            # hermetic run
    python3 -m bosun.golden --person matt --inbox you@example.com --real \\
        --mail-config ~/.purser/icloud.json --model gemini-3.5-flash-lite     # then the real one

It is resumable. Each stage checks the gateway for what is already done, does
what it can, and stops with exact instructions for anything that needs you:
a sudo command, the portal, or an approval on your phone. Run the same command
again to carry on. Progress is kept in `~/.bosun/golden/progress.json`.

Stages: preflight, the hermetic mailbox (hermetic only), install (`install.sh`
with `purser-admin init` answers), the first person's passkey in the portal,
the mail account (approved on the phone), the Gemini key (real only, typed by
you), connecting the agent from the portal, Bosun's signed setup (approved on
the phone), one report (its email approved on the phone), and the evidence,
read from the gateway's own views and, for the hermetic run, the mailbox's log.

Bosun stays an ordinary client: it imports no Purser code. It runs the
operator CLI and `install.sh` as subprocesses, never reads a credential file
(only passes its path to Purser), and never runs sudo.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import time

from .channel import read_bundle, secret_file

ORCH = Path(__file__).resolve().parents[1]
GATEWAY = ORCH.parent / "gateway"
HOME = Path.home()
STATE = HOME / ".purser" / "service"
GEMINI_ORIGIN = "https://generativelanguage.googleapis.com"
APPROVAL_REQUIRED = "approval-required@bosun.invalid"  # never deliverable: mail to the inbox needs approval
PORTAL_PORT, REMOTE_PORT = 8755, 8753
LAB_PORTAL = "purser-golden.test"
REPORTS = 7
SINK_LABEL = "golden-sink"
SINK_UNIT = "bosun-golden-sink.service"


def schedule_name(mode):
    """Each mode's reports have their own names: a worker's peer name is `RUN_ROLE`, and the gateway
    refuses a taken name, so the real coordinator's first run can't reuse the hermetic run's names."""
    return "golden" if mode == "hermetic" else f"golden-{mode}"


class Stop(Exception):
    """A stage needs something from the person. Nothing half-done is left behind."""

    def __init__(self, message, commands=()):
        super().__init__(message)
        self.commands = list(commands)


class Golden:
    def __init__(self, *, person, inbox, real=False, mail_config=None, model=None, model_calls=2,
                 lab=False, home=HOME, state=STATE, gateway=GATEWAY, run=subprocess.run, ask=input,
                 say=print, sleep=time.sleep, wait=600.0, tag=None, service_control=None):
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", person):
            raise ValueError("person: a lowercase name")
        if not re.fullmatch(r"[A-Za-z0-9_.+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+", inbox):
            raise ValueError("inbox: one plain address")
        if real and not mail_config:
            raise ValueError("--real needs --mail-config (its path goes to Purser; Bosun never opens it)")
        if model and not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", model):
            raise ValueError("model: a Gemini model name")
        self.person, self.inbox, self.real, self.lab = person, inbox.lower(), real, lab
        self.mail_config = Path(mail_config).expanduser().absolute() if mail_config else None
        self.model, self.model_calls = model, model_calls
        self.mode = "real" if real else "hermetic"
        self.home, self.state, self.gateway = Path(home), Path(state), Path(gateway)
        self.directory = self.home / ".bosun" / "golden"
        self.run_, self.ask, self.say, self.sleep, self.wait = run, ask, say, sleep, wait
        self.tag = tag
        self.service_control = service_control or (
            lambda action: self.run_(["systemctl", "--user", action, "purser"], check=True))
        self.progress_path = self.directory / "progress.json"
        self.progress = (read_bundle(self.progress_path) if self.progress_path.exists()
                         else {"schema": 1, "person": self.person, "inbox": self.inbox, "done": {}})
        if (self.progress.get("person"), self.progress.get("inbox")) != (self.person, self.inbox):
            raise ValueError("progress.json belongs to another person or inbox; this path is for one person")

    # ---- plumbing ----

    def save(self, stage, **facts):
        self.progress["done"][f"{self.mode}:{stage}" if stage in MODE_STAGES else stage] = {
            "at": time.time(), **facts}
        secret_file(self.progress_path, self.progress)

    def done(self, stage):
        return (f"{self.mode}:{stage}" if stage in MODE_STAGES else stage) in self.progress["done"]

    def admin(self, *arguments, interactive=False, check=True):
        """The operator CLI, as a subprocess. Interactive runs share this terminal (prompts, QR code)."""
        command = [sys.executable, "-m", "purser.admin", "--state", str(self.state), *map(str, arguments)]
        if interactive:
            result = self.run_(command, cwd=self.gateway)
            if check and result.returncode:
                raise Stop(f"purser-admin {arguments[0]} {arguments[1] if len(arguments) > 1 else ''} "
                           "stopped; see above, then run this again")
            return result.returncode
        result = self.run_(command, cwd=self.gateway, capture_output=True, text=True, timeout=120)
        if result.returncode:
            if not check:
                try:  # `check` exits 1 when anything fails, and still prints its findings
                    return json.loads(result.stdout) if result.stdout.strip() else None
                except ValueError:
                    return None
            # Its stdout can hold an invitation or a code: never echo it.
            raise Stop(f"purser-admin {arguments[0]} failed: {result.stderr.strip()[-400:]}")
        return json.loads(result.stdout) if result.stdout.strip() else {}

    def poll(self, what, ready, *, every=5.0):
        """Wait up to `wait` seconds for `ready()`; say what the person should do while waiting."""
        deadline = time.monotonic() + self.wait
        self.say(what)
        while True:
            got = ready()
            if got:
                return got
            if time.monotonic() >= deadline:
                raise Stop(f"Still waiting: {what} Run this again once it's done.")
            self.sleep(every)

    # ---- stages ----

    def preflight(self):
        problems, commands = [], []
        if platform.system() != "Linux":
            raise Stop("the golden path runs on Linux (a fresh Ubuntu 26.04 or 24.04 machine)")
        release = _os_release()
        if release.get("ID") != "ubuntu" or release.get("VERSION_ID") not in ("24.04", "26.04"):
            self.say(f"Note: this is {release.get('PRETTY_NAME', 'an unknown system')}; "
                     "the golden path is written for Ubuntu 26.04 and 24.04.")
        repo = self.gateway.parent  # the checkout Purser is installed from, at a release tag
        tag = self.run_(["git", "-C", str(repo), "describe", "--exact-match", "--tags", "HEAD"],
                        capture_output=True, text=True)
        dirty = self.run_(["git", "-C", str(repo), "status", "--porcelain", "--untracked-files=no"],
                          capture_output=True, text=True)
        if tag.returncode:
            self.say("Note: this checkout isn't at a release tag; `purser-admin upgrade` will want one later.")
        if dirty.stdout.strip():
            problems.append("the checkout has local changes to tracked files")
            commands.append(f"git -C {repo} status")
        if not shutil.which("bwrap"):
            problems.append("bubblewrap isn't installed")
            commands.append("sudo apt-get install -y bubblewrap python3-cryptography")
        portal = None
        if self.lab:
            self.say("Lab mode: the `file` Locker and a lab portal certificate. This is a rehearsal, not the "
                     "golden path's evidence.")
        else:
            if not _openable("/dev/tpmrm0"):
                problems.append("this user can't open the TPM (/dev/tpmrm0)")
                commands += ["sudo usermod -aG tss $USER", "then log out and in again (or reboot)"]
            status = self.run_(["tailscale", "status", "--json"], capture_output=True, text=True) \
                if shutil.which("tailscale") else None
            if status is None or status.returncode:
                problems.append("Tailscale isn't installed or isn't up (the portal needs its certificate)")
                commands += ["curl -fsSL https://tailscale.com/install.sh | sh", "sudo tailscale up",
                             "sudo tailscale set --operator=$USER"]
            else:
                portal = json.loads(status.stdout).get("Self", {}).get("DNSName", "").rstrip(".") or None
                if not portal:
                    problems.append("Tailscale has no name for this machine (MagicDNS and HTTPS certificates "
                                    "must be on in the tailnet's admin console)")
        linger = self.run_(["loginctl", "show-user", os.environ.get("USER", ""), "--property=Linger"],
                           capture_output=True, text=True)
        if "Linger=yes" not in linger.stdout:
            problems.append("lingering is off, so the service stops when you log out")
            commands.append("sudo loginctl enable-linger $USER")
        if problems:
            raise Stop("Before the install: " + "; ".join(problems) + ".", commands)
        self.save("preflight", portal=portal)

    def mail_file(self):
        """Before the real run changes anything: Purser refuses a mail configuration others can read, and
        `mail` revokes the hermetic account first. Looks at the file's mode and owner; never opens it."""
        path, name = self.mail_config, shlex.quote(str(self.mail_config))
        try:
            found = path.stat()
        except OSError:
            raise Stop(f"The mail configuration {path} isn't there, or this user can't look at it.") from None
        if not stat.S_ISREG(found.st_mode):
            raise Stop(f"The mail configuration {path} isn't a regular file.")
        if found.st_uid != os.getuid():
            raise Stop(f"The mail configuration {path} belongs to another user.", [f"ls -l {name}"])
        if found.st_mode & 0o077:
            raise Stop(f"Other users can open the mail configuration {path}, so Purser would refuse it.",
                       [f"chmod 600 {name}"])

    def sink(self):
        """The hermetic mailbox, as a user service, so it outlives this command."""
        from .golden_sink import init
        directory = self.directory / "sink"
        config = init(directory)
        units = self.home / ".config" / "systemd" / "user"
        units.mkdir(parents=True, exist_ok=True)
        (units / SINK_UNIT).write_text(
            "[Unit]\nDescription=Bosun golden path: hermetic mailbox (loopback only)\n\n"
            f"[Service]\nWorkingDirectory={ORCH}\n"
            f"ExecStart={sys.executable} -m bosun.golden_sink --directory {directory} serve\n"
            "UMask=0077\nRestart=on-failure\n\n[Install]\nWantedBy=default.target\n")
        for command in (["systemctl", "--user", "daemon-reload"],
                        ["systemctl", "--user", "enable", "--now", SINK_UNIT]):
            if self.run_(command).returncode:
                raise Stop(f"couldn't start the hermetic mailbox ({' '.join(command)})")
        cfg = json.loads(config.read_text())
        self.poll("Starting the hermetic mailbox...", lambda: _listening(cfg["port"]), every=1.0)
        self.save("sink", config=str(config))

    def answers(self) -> dict:
        portal_name = self.progress["done"]["preflight"].get("portal")
        envelope = {"recipients": sorted({self.inbox, APPROVAL_REQUIRED})}
        if self.model:
            envelope["endpoints"] = [f"POST {GEMINI_ORIGIN}/v1beta/models/{self.model}:generateContent"]
        caps = {"ops": ["derive", "http", "read", "send", "write"], "max_seconds": 7 * 86400,
                "budgets": {"send": 100, "http": 100}, "envelopes": {self.person: envelope}}
        answers = {"locker": "file" if self.lab else "linux-tpm", "remote_host": "127.0.0.1",
                   "remote_port": REMOTE_PORT, "root_request_caps": caps}
        if self.lab:
            answers["portal"] = {"lab": LAB_PORTAL}
        elif portal_name:
            tls = self.home / ".purser" / "tls"
            answers["portal"] = {"origin": f"https://{portal_name}:{PORTAL_PORT}", "port": PORTAL_PORT,
                                 "cert": str(tls / f"{portal_name}.crt"), "key": str(tls / f"{portal_name}.key")}
        return answers

    def install(self):
        if (self.state / "service.json").exists():
            raise Stop(f"{self.state} already has a configuration that this golden path didn't write. "
                       "It starts from a fresh install; use a fresh machine, or move that state aside yourself.")
        answers = self.directory / "init-answers.json"
        # Purser reads this file, so it is plain JSON: Bosun's state envelope adds `schema`, which
        # `purser-admin init` refuses.
        answers.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(answers, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.answers(), f, indent=2)
        self.say("Installing Purser (install.sh runs purser-admin init with the golden path's answers)...")
        env = {**os.environ, "PURSER_INIT_ANSWERS": str(answers)}
        result = self.run_(["sh", str(self.gateway / "service" / "install.sh")], cwd=self.gateway, env=env)
        if result.returncode or not (self.state / "service.json").exists():
            raise Stop("The install stopped before configuring anything. Run the commands it printed above "
                       "(they may need sudo), then run this again.")
        self.poll("Waiting for the service to start...", lambda: self.admin("status", check=False), every=2.0)
        self.save("install")

    def installed(self):
        if self.done("install"):
            if not self.admin("status", check=False):
                raise Stop("The Purser service isn't answering.", ["systemctl --user status purser",
                                                                   "journalctl --user -u purser -n 50"])
            return True
        return False

    def first_person(self):
        if self._active_device():
            return self.save("person")
        self.say(f"\n{self.person}'s first passkey: purser-admin prints a link and a QR code. Open it on your "
                 "phone, make the passkey, then compare the fingerprint the phone shows with the one here.")
        self.admin("person", "add", self.person, interactive=True)
        if not self._active_device():
            raise Stop(f"{self.person} has no active device yet; run this again to try once more")
        self.save("person")

    def _active_device(self):
        """The first person has an active device: `check` counts people and who has none."""
        found = self.admin("check", "--json", check=False) or {}
        people = next((i for i in found.get("checks", []) if i.get("check") == "people"), None)
        return bool(people and people["status"] == "ok" and not people["detail"].startswith("0 "))

    def _mail_accounts(self):
        listed = self.admin("account", "list").get("accounts", [])
        return [a for a in listed if a.get("kind") == "mail" and a.get("owner") == self.person
                and a.get("status") == "available"]

    def mail(self):
        label = "icloud-mail" if self.real else SINK_LABEL
        wanted = f"{self.person}/{label}"
        if self.real:
            for account in self._mail_accounts():
                if account["name"].endswith("/" + SINK_LABEL):  # one mail account at a time: two are ambiguous
                    self.say(f"Revoking the hermetic mailbox's account ({account['name']}).")
                    self.admin("account", "revoke", account["name"])
        if not any(a["name"] == wanted for a in self._mail_accounts()):
            source = self.mail_config if self.real else Path(self.progress["done"]["hermetic:sink"]["config"])
            key = f"{self.mode}:mail-request"
            if key not in self.progress:
                self.progress[key] = f"golden-{self.mode}-mail-{int(time.time())}"
                secret_file(self.progress_path, self.progress)
            self.admin("account", "import-mail", "--owner", self.person, "--from", source, "--label", label,
                       "--idem", self.progress[key])
            self.poll(f"Approve the mail account {wanted} on your phone (the portal's Waiting list).",
                      lambda: any(a["name"] == wanted for a in self._mail_accounts()))
        self.save("mail", account=wanted)

    def model_key(self):
        self.say(f"\nThe Gemini key: purser-admin asks for it without echo and keeps it in the Locker. "
                 "Bosun never sees it.")
        self.admin("credential", "set", GEMINI_ORIGIN, "--header", "x-goog-api-key", interactive=True)
        self.save("model-key")

    def agent_name(self):
        return f"bosun-{self.mode}"

    def connect(self):
        path = self.directory / f"invitation-{self.mode}.json"
        coordinator = self.directory / self.mode / "setup.json"
        if coordinator.exists() and "key" in read_bundle(coordinator):
            return self.save("connect")
        if not path.exists():
            self.say(f"\nIn the portal, open Agents, choose \"Connect an agent\", name it {self.agent_name()} "
                     "and sign. Paste the invitation JSON it shows here, then an empty line:")
            lines = []
            while True:
                line = self.ask("")
                if not line.strip() and lines:
                    break
                lines.append(line)
            try:
                invitation = json.loads("\n".join(lines))
            except ValueError:
                raise Stop("that wasn't the invitation's JSON; run this again and paste all of it") from None
            if not isinstance(invitation, dict) or not {"code", "certificate_sha256"} <= set(invitation):
                raise Stop("that JSON isn't an invitation (it needs code and certificate_sha256)")
            pin = self.admin("status").get("certificate_sha256")
            if invitation["certificate_sha256"] != pin:
                raise Stop("that invitation is for another gateway than this one")
            secret_file(path, invitation)
        self.save("connect", invitation=str(path))

    def setup(self):
        from . import signed
        from .lab import NOTES
        directory = self.directory / self.mode
        if (directory / "coordinator.json").exists():
            return self.save("setup", config=str(directory / "coordinator.json"))
        inputs = {}
        for name in ("input-a", "input-b"):
            source = self.directory / f"{name}.txt"
            if not source.exists():
                source.write_bytes(NOTES[name])
            inputs[name.replace("-", "_")] = source
        model = None
        if self.real and self.model:
            model = {"op": "gemini.generate", "origin": GEMINI_ORIGIN, "model": self.model,
                     "max_output_tokens": signed.MAX_OUTPUT_TOKENS}
        options = dict(person=self.person, recipient=self.inbox, invitation=self.directory /
                       f"invitation-{self.mode}.json", prefix=f"golden-{self.mode}",
                       grant_recipient=APPROVAL_REQUIRED, reports=REPORTS, model=model,
                       model_calls=self.model_calls if model else 1, wait=0,
                       accounts=[self.progress["done"][f"{self.mode}:mail"]["account"]])
        self.say("Bosun asks for its exact scope. Approve it on your phone (the portal's Waiting list).")
        config = self.poll("Waiting for your approval of Bosun's scope...",
                           lambda: _try_setup(signed, self.state, directory, options))
        self.save("setup", config=str(config))

    def report(self):
        outcome = self._report(self.mode)
        self.save("report", run=outcome["run"], directory=outcome["directory"])

    def _report(self, mode):
        from .schedule import tick
        config = Path(self.progress["done"][f"{mode}:setup"]["config"])
        runs = self.directory / mode / "runs"
        self.say("Running one report. Its email goes to your inbox only with your approval: approve it on "
                 "your phone when it appears. If Bosun's authority has ended, approve its renewal too.")
        outcome = {}

        from . import signed

        def renew(config_path, active_run=False):  # golden's own poll does the waiting, not tick's
            return signed.ensure_authority(config_path, active_run=active_run, wait=0, sleep=lambda s: None)

        def ready():
            outcome.update(tick(config, runs, schedule_name(mode), authority=renew))
            self.say(f"Report {outcome.get('run')}: {outcome['state']}")
            if outcome["state"] == "waiting_for_authority":
                self.say(f"Waiting for authority: {outcome.get('detail')}")
            return outcome["state"] == "complete"

        self.poll("Waiting for the report to finish (and for your approval of its email)...", ready, every=10.0)
        return outcome

    def evidence(self):
        """What happened, from the gateway's views and the mailbox, never from Bosun's own word."""
        from .golden_sink import messages
        report = self.progress["done"][f"{self.mode}:report"]
        effects = self.admin("effects").get("effects", [])
        roots = self.admin("root", "list").get("roots", [])
        mail = [e for e in effects if e.get("op") == "mail.send"]
        found = {
            "mode": self.mode, "run": report["run"],
            "check": self.admin("check", "--json", check=False),
            "roots": [{k: r.get(k) for k in ("grant", "holder", "status", "requested_by")} for r in roots],
            "mail_effects": [{k: e.get(k) for k in ("decision", "status", "approval", "mail", "receipt", "evidence")}
                             for e in mail],
            # The gateway records a typed Gemini call as an HTTP send to Gemini's origin, under this run's IDs.
            "model_calls": sum(1 for e in effects if e.get("status") == "accepted"
                               and str(e.get("idem") or "").startswith(f"{report['run']}:")
                               and str((e.get("http") or {}).get("url") or "").startswith(GEMINI_ORIGIN + "/")),
        }
        if not self.real:
            delivered = [m for m in messages(self.directory / "sink") if self.inbox in m["to"]]
            found["mailbox"] = [{k: m[k] for k in ("to", "subject", "message_id", "at")} for m in delivered]
        operator_roots = [r for r in roots if r.get("holder") != self.person]
        problems = []
        if operator_roots:
            problems.append("a root is held by someone other than the person")
        if not any(e.get("status") == "accepted" for e in mail):
            problems.append("no accepted mail effect")
        if self.real and self.model and not found["model_calls"]:
            problems.append("the real report made no accepted model call through Purser")
        if not self.real and len(found["mailbox"]) < 1:
            problems.append("the hermetic mailbox received nothing for the inbox")
        found["problems"] = problems
        path = self.directory / f"evidence-{self.mode}.json"
        secret_file(path, found)
        self.say(f"\nEvidence ({self.mode}): {path}")
        self.say(f"  roots held by the person only: {not operator_roots}")
        self.say(f"  accepted mail effects: {sum(e.get('status') == 'accepted' for e in mail)}")
        if not self.real:
            self.say(f"  messages for {self.inbox} in the hermetic mailbox: {len(found['mailbox'])}")
        else:
            self.say(f"  model calls through Purser: {found['model_calls']}; check {self.inbox} for the report")
        if problems:
            raise Stop("The run finished, but the evidence doesn't hold: " + "; ".join(problems))
        self.save("evidence", path=str(path))

    # ---- the upgrade guide's rehearsal (D34(8), D34-C1(9)) ----

    def upgrade(self):
        self.say(f"Upgrading Purser to {self.tag}: check, snapshot, stop, check out, start, check.")
        self.admin("upgrade", self.tag, interactive=True)
        found = self.admin("check", "--json", check=False) or {}
        failing = [i for i in found.get("checks", []) if i.get("status") == "fail"]
        if failing:
            raise Stop("After the upgrade, purser-admin check fails: " +
                       "; ".join(f"{i['check']}: {i['detail']}" for i in failing))
        self.save("rehearse:upgrade", tag=self.tag, schema=self.admin("status").get("schema"))

    def second_report(self):
        outcome = self._report("hermetic")
        self.save("rehearse:report-2", run=outcome["run"])

    def restore_drill(self):
        """Snapshot, stop, restore, start: every grant from before ends, and Bosun asks again."""
        roots = [r["grant"] for r in self.admin("root", "list").get("roots", []) if r.get("status") == "active"]
        snapshot = self.directory / "snapshots" / f"rehearsal-{int(time.time())}"
        snapshot.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.admin("snapshot", snapshot)
        self.say("Stopping the service for the restore...")
        self.service_control("stop")
        try:
            self.admin("restore", snapshot, "--json")
        finally:
            self.service_control("start")
        self.poll("Waiting for the service to start...", lambda: self.admin("status", check=False), every=2.0)
        self.save("rehearse:restore", snapshot=str(snapshot), roots_before=roots)

    def renewed_report(self):
        outcome = self._report("hermetic")
        self.save("rehearse:report-3", run=outcome["run"])

    def rehearsal_evidence(self):
        before = set(self.progress["done"]["rehearse:restore"]["roots_before"])
        roots = self.admin("root", "list").get("roots", [])
        revived = [r["grant"] for r in roots if r["grant"] in before and r.get("status") == "active"]
        fresh = [r["grant"] for r in roots if r["grant"] not in before and r.get("status") == "active"]
        mail = [e for e in self.admin("effects").get("effects", []) if e.get("op") == "mail.send"]
        found = {"upgrade": self.progress["done"].get("rehearse:upgrade"),
                 "roots_before_restore": sorted(before), "revived": revived, "fresh_roots": fresh,
                 "accepted_mail": sum(e.get("status") == "accepted" for e in mail),
                 "runs": [self.progress["done"][k]["run"] for k in ("hermetic:report", "rehearse:report-2",
                                                                    "rehearse:report-3")]}
        problems = []
        if revived:
            problems.append("a root from before the restore is active again")
        if not fresh:
            problems.append("no root approved after the restore")
        if found["accepted_mail"] < 3:
            problems.append(f"{found['accepted_mail']} accepted emails, not 3")
        found["problems"] = problems
        path = self.directory / "evidence-rehearsal.json"
        secret_file(path, found)
        self.say(f"\nRehearsal evidence: {path}")
        self.say(f"  roots from before the restore active again: {len(revived)}; approved since: {len(fresh)}")
        self.say(f"  accepted emails across the three reports: {found['accepted_mail']}")
        if problems:
            raise Stop("The rehearsal finished, but its evidence doesn't hold: " + "; ".join(problems))
        self.save("rehearse:evidence", path=str(path))

    def rehearse(self):
        if "hermetic:evidence" not in self.progress["done"]:
            raise Stop("Rehearse after the hermetic golden path, on the same install.")
        stages = ([("rehearse:upgrade", self.upgrade)] if self.tag else []) + [
            ("rehearse:report-2", self.second_report), ("rehearse:restore", self.restore_drill),
            ("rehearse:report-3", self.renewed_report), ("rehearse:evidence", self.rehearsal_evidence)]
        for name, stage in stages:
            if name in self.progress["done"]:
                continue
            self.say(f"\n== {name}")
            stage()
        self.say("\nThe upgrade rehearsal is complete.")

    # ---- the path ----

    def stages(self):
        out = [("preflight", self.preflight)]
        if not self.real:
            out.append(("sink", self.sink))
        out += [("install", self.install), ("person", self.first_person), ("mail", self.mail)]
        if self.real and self.model:
            out.append(("model-key", self.model_key))
        out += [("connect", self.connect), ("setup", self.setup), ("report", self.report),
                ("evidence", self.evidence)]
        return out

    def go(self):
        if self.real and "hermetic:evidence" not in self.progress["done"]:
            raise Stop("Run the hermetic golden path first (without --real); the real run uses the same install.")
        if self.real and not self.done("mail"):  # not in preflight: the hermetic run already did that stage
            self.mail_file()
        for name, stage in self.stages():
            if name == "install" and self.installed():
                continue
            if self.done(name):
                continue
            self.say(f"\n== {name}")
            stage()
        self.say(f"\nThe {self.mode} golden path is complete.")


MODE_STAGES = {"sink", "mail", "model-key", "connect", "setup", "report", "evidence"}


def _try_setup(signed, state, directory, options):
    try:
        return signed.setup(state, directory, **options)
    except signed.Waiting:
        return None


def _os_release() -> dict:
    try:
        text = Path("/etc/os-release").read_text()
    except OSError:
        return {}
    return {k: v.strip('"') for k, _, v in (line.partition("=") for line in text.splitlines()) if k}


def _openable(path) -> bool:
    try:
        os.close(os.open(path, os.O_RDWR))
        return True
    except OSError:
        return False


def _listening(port) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
        return True
    except OSError:
        return False


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--person", required=True, help="your name in Purser (lowercase)")
    parser.add_argument("--inbox", required=True, help="the address the report goes to (with your approval)")
    parser.add_argument("--real", action="store_true", help="your real mail account and Gemini, after the "
                        "hermetic run on the same install")
    parser.add_argument("--mail-config", type=Path, help="your mail configuration file (Purser reads it; "
                        "Bosun only passes its path)")
    parser.add_argument("--model", help="a Gemini model the analysts may call (typed gemini.generate); give "
                        "it on the first run too, so the install's envelope covers it")
    parser.add_argument("--model-calls", type=int, default=2)
    parser.add_argument("--lab", action="store_true", help="a rehearsal: file Locker and a lab portal, "
                        "no TPM or Tailscale needed")
    parser.add_argument("--wait", type=float, default=600.0, help="seconds to wait for each approval")
    parser.add_argument("--gateway", type=Path, default=GATEWAY,
                        help="the gateway folder of the checkout Purser is installed from (default: this "
                        "checkout's); the rehearsal installs an older tag there and upgrades it")
    parser.add_argument("--rehearse", metavar="TAG", nargs="?", const="",
                        help="after the hermetic run: upgrade to TAG (if given), a second report, a snapshot "
                        "and restore, and a report under renewed authority")
    args = parser.parse_args(argv)
    try:
        path = Golden(person=args.person, inbox=args.inbox, real=args.real, mail_config=args.mail_config,
                      model=args.model, model_calls=args.model_calls, lab=args.lab, wait=args.wait,
                      tag=args.rehearse or None, gateway=args.gateway.expanduser().resolve())
        path.rehearse() if args.rehearse is not None else path.go()
    except Stop as stop:
        print(f"\nStopped: {stop}")
        for command in stop.commands:
            print(f"    {command}")
        print("Then run the same command again; finished stages are skipped.")
        return 2
    except ValueError as exc:
        print(f"bosun golden: {exc}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
