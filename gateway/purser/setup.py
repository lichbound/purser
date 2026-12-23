"""`purser-admin setup`: a new gateway from a fresh machine to a signed-in phone (D36(1)-(3), step 64).

One command, run as the person hosting the gateway:

1. **System changes, on one yes.** It looks at the machine (read-only, as `init` does), lists every
   system change it needs (`show` prints the exact commands), and asks once. A yes runs those commands and
   no others; anything else runs nothing and leaves the list for the operator to run by hand.
2. **Three questions:** the person's name, whom their agents may email, and whether the
   recommended settings are right. Any setting can be changed there first. No cap is chosen silently.
3. **The service:** `init`'s own checks and writing, then the user unit, started and proven ready.
4. **The first phone:** `person add`'s link and QR code, again if it expires. The operator still
   compares the fingerprint (D20).
5. **Optionally** a first folder and a mail account, which the person approves on the phone.
6. **`check`**, so a finished setup is a checked one.

It can stop anywhere and be run again. What's done is read from the machine itself; the answers are kept
in `STATE/setup.json` (0600, no secret in it). It refuses a gateway it didn't start (D35(6): those are
upgraded). It needs a TPM (D35-C5, D35-C6) and never offers the lab file backend.
"""

from __future__ import annotations

import getpass
import grp
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import init, units
from .remote import PEER_NAME

VULNERABILITIES = frozenset({
    "setup_changes_without_yes",  # the system changes run whatever the answer
    "setup_file_without_tpm",     # without a TPM it quietly uses the lab file backend
    "setup_adopts_existing",      # a gateway it didn't start is taken over
    "setup_keeps_mail_file",      # the mail password's temporary file is left behind
    "clock_confirmed_without_yes",  # after a reboot the machine's time is confirmed whatever the answer
})

RELEASES = {"24.04": "noble", "26.04": "resolute"}
APPARMOR_LIMIT = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
APPARMOR_DIR = Path("/etc/apparmor.d")
BWRAP_PROFILE = Path("/usr/share/apparmor/extra-profiles/bwrap-userns-restrict")
TAILSCALE = "https://pkgs.tailscale.com/stable/ubuntu"
TAILSCALE_KEY = "/usr/share/keyrings/tailscale-archive-keyring.gpg"
TAILSCALE_LIST = "/etc/apt/sources.list.d/tailscale.list"
TAILSCALE_DNS = "https://console.tailscale.com/admin/dns"
AGAIN = "Then run setup again: it keeps your answers and skips what's done."
READY_SECONDS = 60.0
MAIL = {"icloud": {"host": "smtp.mail.me.com", "imap_host": "imap.mail.me.com"},
        "gmail": {"host": "smtp.gmail.com", "imap_host": "imap.gmail.com"}}
APPROVAL_SECONDS = 300


class SetupError(Exception):
    """Setup stopped where it can be run again. The message says what to do."""


@dataclass
class Change:
    """One system change: why, and its exact commands. `restart`: it takes effect after a restart."""
    name: str
    why: str
    commands: list = field(default_factory=list)
    restart: bool = False


def ubuntu(path: Path = Path("/etc/os-release")) -> str | None:
    """This Ubuntu's version, or None on anything else."""
    try:
        pairs = dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)
    except OSError:
        return None
    return pairs.get("VERSION_ID", "").strip('"') if pairs.get("ID", "").strip('"') == "ubuntu" else None


def in_tss(user: str) -> bool:
    """Whether the group file already puts this user in `tss` (a session from before doesn't know)."""
    try:
        return user in grp.getgrnam("tss").gr_mem
    except KeyError:
        return False


def bwrap_restricted() -> bool:
    """Ubuntu 24.04 stops programs without an AppArmor profile from making the sandbox."""
    try:
        limited = APPARMOR_LIMIT.read_text().strip() == "1"
    except OSError:
        return False
    return limited and not any(APPARMOR_DIR.glob("bwrap*"))


def connected(host: init.Host) -> str | None:
    """This machine's Tailscale name, when it is up and has one."""
    ts = host.tailscale
    name = ts["name"] if ts and ts["state"] == "Running" else None
    return name if name and units.SAFE_HOST.fullmatch(name) else None


def cert_command(name: str, home: Path) -> list[str]:
    portal = init.tailscale_portal(name, home)
    return ["tailscale", "cert", "--cert-file", portal["cert"], "--key-file", portal["key"], name]


def cert_ready(name: str, home: Path) -> bool:
    """Whether the phone page's certificate is there and good: its key, its name and its dates."""
    portal = init.tailscale_portal(name, home)
    if not Path(portal["cert"]).exists():
        return False
    try:
        from .check import _cert
        return all(i["status"] != "fail" for i in _cert("portal", portal["cert"], portal["key"], name))
    except ImportError:  # cryptography is on the list to install; `init`'s own check follows
        return True


def plan(host: init.Host, version: str, home: Path, tss: bool | None = None) -> list[Change]:
    """Every system change this machine still needs, in order. Reads only."""
    out, packages = [], []
    if host.cryptography < init.MIN_CRYPTOGRAPHY:
        packages.append("python3-cryptography")
    profile = host.bwrap != "ok" and bwrap_restricted()
    if host.bwrap == "missing":
        packages.append("bubblewrap")
    if profile and not BWRAP_PROFILE.exists():
        packages.append("apparmor-profiles")
    if host.platform == "linux" and host.linux_tpm != "absent" and host.tpm2_stack is False:
        packages.append("libtss2-rc0t64")
    if host.tailscale is None and shutil.which("curl") is None:
        packages.append("curl")
    if packages:
        out.append(Change("packages", "Install the Ubuntu packages Purser needs",
                          [["sudo", "apt-get", "update"], ["sudo", "apt-get", "install", "-y", *packages]]))
    if profile:
        target = str(APPARMOR_DIR / BWRAP_PROFILE.name)
        out.append(Change("sandbox", "Let the sandbox start, with Ubuntu's own AppArmor profile for it",
                          [["sudo", "install", "-m", "644", str(BWRAP_PROFILE), target],
                           ["sudo", "apparmor_parser", "-r", target]]))
    if host.platform == "linux" and host.linux_tpm == "present" and not (in_tss(host.user) if tss is None else tss):
        out.append(Change("tpm", "Let your user use this machine's TPM, which protects stored passwords",
                          [["sudo", "usermod", "-aG", "tss", host.user]], restart=True))
    if host.tailscale is None:
        code = RELEASES[version]
        out.append(Change("tailscale", "Install Tailscale from its own package repository; your phone reaches "
                                       "Purser through it",
                          [["sudo", "curl", "-fsSL", "-o", TAILSCALE_KEY, f"{TAILSCALE}/{code}.noarmor.gpg"],
                           ["sudo", "curl", "-fsSL", "-o", TAILSCALE_LIST,
                            f"{TAILSCALE}/{code}.tailscale-keyring.list"],
                           ["sudo", "apt-get", "update"], ["sudo", "apt-get", "install", "-y", "tailscale"]]))
    name = connected(host)
    if host.tailscale is None or host.tailscale["state"] != "Running":
        out.append(Change("sign-in", "Connect this machine to your Tailscale network; it prints a link to sign in with",
                          [["sudo", "tailscale", "up"]]))
    if name is None or not cert_ready(name, home):
        out.append(Change("certificate", "Get the phone page's certificate, and let your user renew it. This puts the "
                                         "machine's name in public certificate logs; nothing else becomes public",
                          [["sudo", "tailscale", "set", f"--operator={host.user}"],
                           cert_command(name or "MACHINE-NAME", home)]))
    if not host.linger:
        out.append(Change("linger", "Keep Purser running when you log out",
                          [["sudo", "loginctl", "enable-linger", host.user]]))
    return out


def refuse_machine(host: init.Host, version: str | None, vulns=()) -> None:
    """What no listed change can fix: say so before touching anything."""
    if version not in RELEASES:
        raise SetupError("Setup needs Ubuntu 24.04 or 26.04. For another system, see gateway/service/README.md.")
    if not host.systemd:
        raise SetupError("systemd isn't running. In WSL: add '[boot]' and 'systemd=true' to /etc/wsl.conf, run "
                         "'wsl --shutdown' from Windows, and open WSL again. " + AGAIN)
    if "setup_file_without_tpm" in vulns:
        return
    if host.platform == "wsl" and not host.tpm_helper:
        raise SetupError("In WSL, Purser reaches the PC's TPM through a small Windows helper, which isn't built yet: "
                         "see gateway/locker/README.md. " + AGAIN)
    if host.platform == "linux" and host.linux_tpm == "absent":
        raise SetupError("This machine has no TPM 2.0, which Purser needs to protect the passwords it holds. Turn it "
                         "on in the firmware settings, or for a virtual machine add a virtual TPM. " + AGAIN)


def manager_has_group(name: str = "tss") -> bool:
    """Whether the user's systemd manager, which starts the service, already has a group this session has."""
    try:
        gid = grp.getgrnam(name).gr_gid
    except KeyError:
        return True
    if gid not in os.getgroups():
        return True  # the TPM opens some other way
    out = subprocess.run(["systemctl", "show", f"user@{os.getuid()}.service", "--property=MainPID", "--value"],
                         capture_output=True, text=True)
    try:
        status = Path(f"/proc/{int(out.stdout)}/status").read_text()
    except (OSError, ValueError):
        return True  # can't tell; the running service's own check decides
    groups = next((line.split()[1:] for line in status.splitlines() if line.startswith("Groups:")), [])
    return str(gid) in groups


# ---- the settings screen ----

RECOMMENDED = {"ops": init.SUGGESTED["ops"], "days": init.SUGGESTED["max_seconds"] // 86400,
               "sends": init.SUGGESTED["budgets"]["send"], "elsewhere": True, "port": init.REMOTE_PORT}
WORDS = {"read": "read", "write": "write", "send": "send email", "http": "call web APIs", "derive": "delegate"}


def settings_screen(s: dict, locker: str, portal: str) -> list[str]:
    where = "this machine and others on your private networks" if s["elsewhere"] else "this machine only"
    return ["Recommended settings. You approve every grant yourself; these are the most any one can hold.",
            f"  1  Agents may           {', '.join(WORDS[o] for o in s['ops'])}  ({','.join(s['ops'])})",
            f"  2  A grant lasts        up to {s['days']:g} days",
            f"  3  Emails               up to {s['sends']} in one grant",
            f"  4  Agents connect from  {where}",
            f"  5  Port for agents      {s['port']}",
            f"     Passwords kept by    {locker}",
            f"     Phone page           {portal}",
            "     Networks             private ones and Tailscale only; the internet is refused"]


def change_setting(s: dict, number: str, ask) -> dict:
    """One setting, changed. ValueError: that isn't a value for it."""
    s = dict(s)
    if number == "1":
        ops = [o for o in ask("Operations, from read, write, send, http, derive",
                              ",".join(s["ops"])).replace(" ", "").split(",") if o]
        if not ops or set(ops) - set(WORDS):
            raise ValueError("choose from read, write, send, http, derive")
        s["ops"] = ops
    elif number == "2":
        s["days"] = float(ask("Days a grant may last, at most 7", f"{s['days']:g}"))
        if not 0 < s["days"] <= 7:
            raise ValueError("more than 0 and at most 7 days")
    elif number == "3":
        s["sends"] = int(ask("Emails in one grant", str(s["sends"])))
        if s["sends"] < 1:
            raise ValueError("at least 1; to allow none, leave send out of setting 1")
    elif number == "4":
        s["elsewhere"] = init._yes(ask("Will agents on other machines connect?", "yes"))
    elif number == "5":
        s["port"] = int(ask("Port for agents", str(s["port"])))
        if not 1024 <= s["port"] <= 65535:
            raise ValueError("a port from 1024 to 65535")
    else:
        raise ValueError("type y, or a number from 1 to 5")
    return s


def caps(settings: dict, person: str, recipients: list[str]) -> dict:
    budgets = {op: n for op, n in (("send", settings["sends"]), ("http", 20)) if op in settings["ops"]}
    return {"ops": settings["ops"], "max_seconds": int(settings["days"] * 86400), "budgets": budgets,
            "envelopes": {person: {"recipients": recipients, "endpoints": []}}}


# ---- setup itself ----

class Setup:
    """One run. `ask`, `secret` and `say` are the terminal; `lab` replaces what a test can't have."""

    def __init__(self, state: Path, ask, secret, say=print, vulns=(), lab: dict | None = None):
        unknown = set(vulns) - VULNERABILITIES
        if unknown:
            raise ValueError(f"unknown setup vulnerabilities: {sorted(unknown)}")
        self.state, self.ask, self.secret, self.say = Path(state), ask, secret, say
        self.vulns, self.lab, self.home = frozenset(vulns), lab or {}, Path.home()
        self.kept_path = self.state / "setup.json"
        self.approved: set[tuple] = set()

    # ---- what is kept between runs ----

    def kept(self) -> dict:
        try:
            kept = json.loads(self.kept_path.read_text())
        except FileNotFoundError:
            return {}
        except ValueError:
            raise SetupError(f"{self.kept_path} isn't readable; move it away and run setup again.") from None
        return kept if isinstance(kept, dict) else {}

    def keep(self, **values) -> dict:
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.state, 0o700)
        kept = {**self.kept(), **values}
        units.write_file(self.kept_path, json.dumps(kept, indent=1) + "\n", 0o600)
        return kept

    def refuse_existing(self) -> None:
        found = [n for n in ("service.json", "broker.db") if (self.state / n).exists()]
        if found and not self.kept_path.exists() and "setup_adopts_existing" not in self.vulns:
            raise SetupError(f"There is already a gateway at {self.state} that setup didn't start. Look at it with "
                             "`purser-admin check`; move it to a newer release with `purser-admin upgrade`.")

    # ---- 1. the machine ----

    def probe(self) -> init.Host:
        return init.probe()

    def run(self, command: list[str]) -> bool:
        """Run one approved command, on this terminal (sudo may ask for a password)."""
        if tuple(command) not in self.approved:
            raise SetupError(f"not run, because it wasn't on the approved list: {shlex.join(command)}")
        self.say(f"\n$ {shlex.join(command)}")
        try:
            return subprocess.run(command).returncode == 0
        except OSError as exc:
            self.say(str(exc))
            return False

    def machine(self) -> init.Host:
        host, version = self.probe(), self.lab.get("ubuntu") or ubuntu()
        refuse_machine(host, version, self.vulns)
        changes = plan(host, version, self.home)
        if changes:
            self.say("Setup needs to make these changes to this machine:\n")
            for n, c in enumerate(changes, 1):
                self.say(f"  {n}. {c.why}.")
            self.say("\nEverything else stays in your own account: Purser's service, its settings and its command.")
            if any(c.restart for c in changes):
                self.say("Afterwards this machine needs one restart, and then you run setup again.")
            while (answer := self.ask("Make these changes? Type yes, no, or show to see the exact commands", "no")
                   .strip().lower()) == "show":
                for n, c in enumerate(changes, 1):
                    self.say(f"\n  {n}. {c.why}.")
                    for command in c.commands:
                        self.say(f"       {shlex.join(command)}")
                if any("MACHINE-NAME" in command for c in changes for command in c.commands):
                    self.say("\n  MACHINE-NAME becomes this machine's Tailscale name, known once it is connected.")
            if not init._yes(answer) and "setup_changes_without_yes" not in self.vulns:
                raise SetupError("Nothing was changed. " + AGAIN)
            for change in changes:
                self.approved.update(tuple(command) for command in change.commands)
                for command in change.commands:
                    self.make(change, command)
            if any(c.restart for c in changes):
                raise SetupError("Now restart this machine (sudo reboot), so your user can use the TPM. " + AGAIN)
            host = self.probe()
        self.ready(host)
        return host

    def make(self, change: Change, command: list[str]) -> None:
        if change.name == "certificate" and command[:2] == ["tailscale", "cert"]:
            name = connected(self.probe())
            if name is None:
                raise SetupError(f"Tailscale gave this machine no name. Turn on MagicDNS at {TAILSCALE_DNS}. " + AGAIN)
            command = cert_command(name, self.home)  # the approved command, with the name it said it would fill in
            self.approved.add(tuple(command))
            Path(command[3]).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.say("\nGetting the certificate can take a minute, with nothing shown meanwhile.")
        if self.run(command):
            return
        if change.name == "certificate":
            raise SetupError("Tailscale gave no certificate. Turn on HTTPS Certificates (and MagicDNS) at "
                             f"{TAILSCALE_DNS}. " + AGAIN)
        raise SetupError(f"That command failed, so setup stopped: {shlex.join(command)}. " + AGAIN)

    def ready(self, host: init.Host) -> None:
        """After the changes, look again rather than trust them."""
        if host.platform == "linux" and host.linux_tpm == "present":
            raise SetupError("Your user is allowed to use the TPM, but this session started before that. Restart the "
                             "machine (sudo reboot). " + AGAIN)
        bad = [i for i in init.prerequisites(host) if i["status"] == "fail"
               or i["check"] == "locker" and i["status"] != "ok" and "setup_file_without_tpm" not in self.vulns]
        if bad:
            raise SetupError("This machine still isn't ready:\n" + "\n".join(
                f"  {i['check']}: {i['detail']}" + (f"\n    {i['fix']}" if i.get("fix") else "") for i in bad)
                + "\n" + AGAIN)
        if host.platform == "linux" and host.linux_tpm == "openable" and not manager_has_group():
            raise SetupError("Purser's service can't use the TPM until the machine restarts (sudo reboot). " + AGAIN)

    # ---- 2. three questions ----

    def questions(self, host: init.Host) -> dict:
        from .root_requests import limits
        kept = self.keep()
        if "person" not in kept:
            while not PEER_NAME.fullmatch(person := self.ask("\n1. Your name, as one word", "").strip().lower()):
                self.say("Letters, digits, dashes and underscores, please.")
            kept = self.keep(person=person)
        person = kept["person"]
        settings = {**RECOMMENDED, **kept.get("settings", {})}
        if "recipients" not in kept:
            while True:
                text = self.ask("\n2. Who may your agents email? Addresses, or @domain for everyone at one, with commas "
                                "between them (blank: no one yet)", "")
                recipients = [r for r in text.replace(" ", "").split(",") if r]
                try:
                    limits(caps(settings, person, recipients))
                    break
                except ValueError as exc:
                    self.say(str(exc))
            kept = self.keep(recipients=recipients)
        locker = {"tpm": "this PC's TPM", "linux-tpm": "this machine's TPM"}.get(self.locker(host), "a lab file")
        portal = self.portal(host)
        origin = portal.get("origin") or f"a lab page, {portal.get('lab')}"
        while not kept.get("confirmed"):
            self.say("\n3. " + "\n".join(settings_screen(settings, locker, origin)))
            answer = self.ask("Use these? (yes, or a number to change one)", "yes").strip().lower()
            if init._yes(answer):
                kept = self.keep(settings=settings, confirmed=True)
                break
            try:
                settings = change_setting(settings, answer, self.ask)
            except ValueError as exc:
                self.say(f"Not changed: {exc}.")
        settings = kept["settings"]
        return {"locker": self.locker(host), "remote_host": "0.0.0.0" if settings["elsewhere"] else "127.0.0.1",
                "remote_port": settings["port"], "root_request_caps": caps(settings, person, kept["recipients"]),
                "portal": portal, **self.lab.get("answers", {})}

    def locker(self, host: init.Host) -> str:
        if "setup_file_without_tpm" in self.vulns and not host.tpm_helper and host.linux_tpm not in init.TPM_USABLE:
            return "file"
        return self.lab.get("locker") or ("tpm" if host.platform == "wsl" else "linux-tpm")

    def portal(self, host: init.Host) -> dict:
        if "portal" in self.lab:
            return self.lab["portal"]
        name = connected(host)
        if name is None:
            raise SetupError(f"Tailscale gave this machine no name. Turn on MagicDNS at {TAILSCALE_DNS}. " + AGAIN)
        return init.tailscale_portal(name, self.home)

    # ---- 3. the service ----

    def configure(self, host: init.Host) -> None:
        if (self.state / "service.json").exists():
            return
        answers = self.questions(host)
        try:
            result = init.run(self.state, answers, host)
        except init.InitError as exc:
            self.keep(confirmed=False)  # show the settings again next time
            detail = [f"  {i['check']}: {i['detail']}" for i in exc.items if i["status"] == "fail"]
            raise SetupError("\n".join([f"Not configured: {exc}", *detail, AGAIN])) from None
        self.say(f"\nSettings written to {result['written']}.")

    def request(self, op: str, **args) -> dict:
        from .admin import request
        return request(self.state, op, **args)

    def running(self) -> dict | None:
        from .admin import AdminError
        try:
            return self.request("status")
        except (AdminError, OSError, EOFError):
            return None

    def systemctl(self, *args) -> None:
        r = subprocess.run(["systemctl", "--user", *args], capture_output=True, text=True)
        if r.returncode != 0:
            raise SetupError(f"systemctl --user {' '.join(args)}: {r.stderr.strip() or 'failed'}. If you switched to "
                             "this user with su or sudo, log in as them directly. " + AGAIN)

    def start(self) -> None:
        unit_dir = self.home / ".config" / "systemd" / "user"
        default = self.state == self.home / ".purser" / "service"
        try:
            units.write_service(unit_dir, self.home / ".local" / "bin",
                                *(() if default else (str(self.state),)))
        except ValueError as exc:
            raise SetupError(f"Can't install the service: {exc}.") from None
        self.systemctl("daemon-reload")
        if self.running() is None:
            self.say("Starting Purser...")
        self.systemctl("enable", "--now", "purser")
        deadline = time.monotonic() + READY_SECONDS
        while (status := self.running()) is None:
            if time.monotonic() > deadline:
                raise SetupError("Purser didn't start. Its log: journalctl --user -u purser -n 30. " + AGAIN)
            time.sleep(0.3)
        if not status["locker"]["available"]:
            raise SetupError("Purser started, but can't use the TPM. If you haven't restarted this machine since "
                             "setup changed it, do that first (sudo reboot). " + AGAIN)
        self.renew(unit_dir)
        self.say("Purser is running.")

    def renew(self, unit_dir: Path) -> None:
        """The certificate's daily renewal; a lab certificate has none."""
        portal = (json.loads((self.state / "service.json").read_text()).get("portal") or {})
        if "lab" in self.lab.get("portal", {}) or not portal:
            return
        host = portal["origin"].split("://", 1)[1].split(":", 1)[0]
        for name, text in units.cert_units({"portal": {**portal, "rp_id": host}}).items():
            units.write_file(unit_dir / name, text)
        self.systemctl("daemon-reload")
        self.systemctl("enable", "--now", "purser-cert.timer")

    def clock(self) -> None:
        """The machine restarted since Purser first ran: approvals wait for a look at its time (D7)."""
        from .admin import confirm_clock
        deadline = time.monotonic() + self.lab.get("clock_seconds", 5.0)  # network time usually settles it
        while not self.request("status")["clock"]["certain"] and time.monotonic() < deadline:
            time.sleep(0.3)
        if not confirm_clock(self.state, self.ask, self.say, self.vulns):
            raise SetupError("Correct the machine's time (see `timedatectl`). " + AGAIN)

    # ---- 4. the first phone ----

    def phone(self, person: str) -> None:
        from .admin import AdminError, enroll_person
        if any(d["person"] == person and d["status"] == "active" for d in self.request("view.devices")["devices"]):
            return
        self.say("\nNow sign in your phone. It needs the Tailscale app, signed in to the same network.\n")
        while True:
            try:
                result = enroll_person(self.state, person, sys.stdout, self.lab.get("poll", 1.0))
            except AdminError as exc:
                if "already_enrolled" in str(exc):
                    return
                raise
            if result["status"] == "active":
                return
            if not init._yes(self.ask("Show a new link? (yes/no)", "yes")):
                raise SetupError("Your phone isn't signed in yet. " + AGAIN)

    # ---- 5. optional: a folder, a mail account ----

    def folder(self, person: str) -> None:
        from .admin import AdminError
        if any(m["owner"] == person for m in self.request("mount.list")["mounts"]):
            return
        while True:
            text = self.ask("\nA folder your agents may work with, once you grant it (blank to skip)", "").strip()
            if not text:
                return
            path = Path(text).expanduser().resolve()
            try:
                shareable(path, self.home)
                name = re.sub(r"[^a-z0-9]+", "-", path.name.lower()).strip("-")[:32].strip("-") or "folder"
                got = self.request("mount.add", name=name, path=str(path), owner=person)
            except (AdminError, ValueError) as exc:
                self.say(f"Not added: {exc}")
                continue
            self.say(f"Added {path} as \"{name}\", {len(got['added'])} files. No agent sees it until you grant it.")
            return

    def mail(self, person: str) -> None:
        from .admin import AdminError
        if any(a["owner"] == person and a["kind"] == "mail" for a in self.request("account.list")["accounts"]):
            return
        while True:
            kind = self.ask("\nA mail account to send from: icloud, gmail, other (blank to skip)", "").strip().lower()
            if not kind:
                return
            if kind not in (*MAIL, "other"):
                self.say("Type icloud, gmail or other, or press Enter to skip.")
                continue
            servers = MAIL.get(kind) or {"host": self.ask("Its SMTP server (port 587)", "").strip(),
                                         "imap_host": self.ask("Its IMAP server", "").strip()}
            address = self.ask("The address to send from", "").strip()
            username = self.ask("The sign-in name", address).strip()
            password = self.secret("An app password made for Purser (not shown): ").strip()
            label = "mail" if kind == "other" else f"{kind}-mail"
            try:
                staged = self.stage_mail(person, label, {**servers, "port": 587, "username": username,
                                                         "password": password, "from": address})
            except (AdminError, ValueError, OSError) as exc:
                self.say(f"Not added: {exc}")
                continue
            self.approve_mail(f"{person}/{label}", staged)
            return

    def stage_mail(self, person: str, label: str, config: dict) -> dict:
        """The service reads the account from a private file, which is gone again at once."""
        fd, path = tempfile.mkstemp(prefix=".mail-", suffix=".json", dir=self.state)  # 0600, in a 0700 directory
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(config, f)
            return self.request("account.import-mail", path=path, owner=person, label=label)
        finally:
            if "setup_keeps_mail_file" not in self.vulns:
                os.unlink(path)

    def approve_mail(self, name: str, staged: dict) -> None:
        self.say(f"Now approve \"{name}\" on your phone, under Waiting. The password stays sealed until you do.")
        deadline = time.monotonic() + self.lab.get("approval_seconds", APPROVAL_SECONDS)
        while time.monotonic() < deadline:
            if any(a["name"] == name for a in self.request("account.list")["accounts"]):
                self.say("Approved. The mail account is connected.")
                return
            time.sleep(self.lab.get("poll", 1.0))
        self.say("It wasn't approved in time, so it isn't connected. Run setup again to try once more.")

    # ---- the whole ----

    def go(self) -> int:
        from . import check
        self.refuse_existing()
        host = self.machine()
        self.configure(host)
        self.start()
        self.clock()
        person = self.kept()["person"]
        self.phone(person)
        self.folder(person)
        if "send" in self.kept()["settings"]["ops"]:
            self.mail(person)
        report = self.request("check")
        self.say("")
        for line in check.lines({**report, "checks": [i for i in report["checks"] if i["status"] != "ok"]}):
            self.say(line)
        if report["summary"]["fail"]:
            self.say("Fix what failed above, then run `purser-admin check`.")
            return 1
        origin = (self.request("status")["portal"] or {}).get("origin")
        self.say(f"\nPurser is set up. Your page: {origin}\nNext, connect an agent from there.")
        if str(self.home / ".local" / "bin") not in os.environ.get("PATH", "").split(":"):
            self.say("Open a new terminal to use the purser-admin command.")
        return 0


def shareable(path: Path, home: Path) -> None:
    """A folder safe to offer as documents: never one holding this account's own files and keys."""
    if not path.is_dir():
        raise ValueError(f"{path} isn't a folder")
    if home.resolve().is_relative_to(path):
        raise ValueError("that holds your whole home folder; choose one inside it")
    if any(part.startswith(".") for part in path.parts):
        raise ValueError("hidden folders hold settings and keys; choose another")


def main(state: Path, vulns=(), lab: dict | None = None) -> int:
    def ask(prompt, default):
        return input(f"{prompt} [{default}]: " if default else f"{prompt}: ").strip() or default

    from .admin import AdminError
    if os.getuid() == 0 and not lab:
        print("Run setup as your own user, not as root: it asks for sudo when it needs it.", file=sys.stderr)
        return 1
    try:
        return Setup(state.absolute(), ask, getpass.getpass, vulns=vulns, lab=lab).go()
    except (SetupError, AdminError) as exc:
        print(f"\n{exc}", file=sys.stderr)
    except (EOFError, KeyboardInterrupt):
        print("\nStopped. Run setup again to go on: it keeps your answers.", file=sys.stderr)
    return 1
