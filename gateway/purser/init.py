"""`purser-admin init`: a guided first configuration for a new Purser service (D35(2), step 54).

It turns a fresh checkout into a configured gateway, ready to start in signed
mode (D35(4)):

1. It looks at the machine, read-only: Python and `cryptography`, bubblewrap
   actually confining, systemd and linger, the Locker's TPM, Tailscale, and
   whether the ports it will use are free. Each finding is ok, warn or fail,
   with the exact command that fixes it. It prints those commands and never
   runs them: system settings are the operator's to change.
2. It asks a few questions (or reads them from `--answers FILE`) and builds
   `service.json`. Root request caps are always explicit: it suggests values,
   the operator confirms each, and an answers file must spell them out.
3. It validates the result with the service's own code (`load_settings` and
   the offline `check`) on a staged copy, and writes it, mode 0600 in a 0700
   state directory, only if nothing fails.

It refuses a state directory that already has a `service.json` or a database:
existing services go through an upgrade (D35(6)), never through `init`. It
never opens a mail configuration or any other credential file; it checks only
that the file exists, is the operator's, and is private.
"""

from __future__ import annotations

import json
import os
import platform as platform_mod
import pwd
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from . import check as check_mod
from .locker import LinuxTpmBackend

VULNERABILITIES = frozenset({
    "init_overwrites_state",    # an existing service.json or database is replaced
    "init_loose_modes",         # the state directory and service.json are left readable by others
    "init_runs_fix_commands",   # the fixes it finds are run, not printed
    "init_reads_secret_files",  # the mail configuration is opened to look inside
    "init_skips_validation",    # a configuration the service would refuse is written anyway
})

# The only commands `init` runs. Each only reads.
READ_ONLY = (("loginctl", "show-user"), ("tailscale", "status", "--json"), ("systemd-analyze", "has-tpm2"),
             ("systemd-creds", "--version"))
TPM_USABLE = ("openable", "service")
MIN_PYTHON = (3, 10)
MIN_CRYPTOGRAPHY = (41,)
SUGGESTED = {"ops": ["derive", "read", "write", "send"], "max_seconds": 7 * 86400, "budgets": {"send": 50}}
REMOTE_PORT, PORTAL_PORT = 8753, 8755
ANSWER_KEYS = {"locker", "remote_host", "remote_port", "root_request_caps", "portal", "mail_import"}


class InitError(Exception):
    """Init stopped; nothing was written. `items` and `fixes` say why and what to run."""

    def __init__(self, message, items=(), fixes=()):
        super().__init__(message)
        self.items, self.fixes = list(items), list(fixes)


def _item(name, status, detail, fix=None) -> dict:
    out = {"check": name, "status": status, "detail": detail}
    if fix:
        out["fix"] = fix
    return out


# ---- the machine, read-only ----

@dataclass
class Host:
    platform: str                  # "wsl" or "linux"
    user: str
    systemd: bool
    linger: bool | None            # None: couldn't tell
    tpm_helper: bool               # WSL: Purser's Windows TPM helper and cmd.exe are there
    linux_tpm: str                 # "absent", "present" (not openable by this user), "openable", or
                                   # "service": systemd 256+ opens it for any user (D35-C6)
    tailscale: dict | None         # {"state", "name"} or None when not installed
    bwrap: str                     # "ok", "missing" or "fails: ..."
    python: tuple = field(default_factory=lambda: sys.version_info[:3])
    cryptography: tuple = ()
    ran: list = field(default_factory=list)  # every command it ran, for the record
    tpm2_stack: bool | None = None  # `systemd-analyze has-tpm2` says systemd can use it; None: not asked


def run_read_only(host_ran: list, argv: list[str], vulns=()) -> subprocess.CompletedProcess | None:
    """Run one of the READ_ONLY commands; anything else is refused before it starts."""
    if not any(tuple(argv[:len(p)]) == p for p in READ_ONLY) and "init_runs_fix_commands" not in vulns:
        raise InitError(f"init runs only read-only commands, not {argv[0]}")
    if shutil.which(argv[0]) is None:
        return None
    host_ran.append(argv)
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None


def _bwrap_confines() -> str:
    from .sandbox import bwrap_argv
    if shutil.which("bwrap") is None:
        return "missing"
    try:
        out = subprocess.run(bwrap_argv(["/usr/bin/true"], {}), capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"fails: {type(exc).__name__}"
    return "ok" if out.returncode == 0 else f"fails: {(out.stderr.strip() or 'exit ' + str(out.returncode))[:120]}"


def _is_wsl() -> bool:
    return "microsoft" in platform_mod.release().lower() or Path("/proc/sys/fs/binfmt_misc/WSLInterop").exists()


def probe(platform: str | None = None, vulns=()) -> Host:
    """Look at the machine. Nothing is changed; the only commands run are READ_ONLY."""
    ran: list = []
    user = pwd.getpwuid(os.getuid()).pw_name
    platform = platform or ("wsl" if _is_wsl() else "linux")
    try:
        systemd = Path("/proc/1/comm").read_text().strip() == "systemd"
    except OSError:
        systemd = False
    linger = None
    out = run_read_only(ran, ["loginctl", "show-user", user, "--property=Linger"], vulns)
    if out is not None and out.returncode == 0 and "=" in out.stdout:
        linger = out.stdout.strip().split("=", 1)[1] == "yes"
    helper = Path(__file__).resolve().parents[1] / "locker" / "purser-tpm.exe"
    tpm_helper = platform == "wsl" and helper.exists() and Path("/mnt/c/Windows/System32/cmd.exe").exists()
    dev = Path("/dev/tpmrm0")
    linux_tpm = ("absent" if not dev.exists() else
                 "openable" if os.access(dev, os.R_OK | os.W_OK) else "present")
    tpm2_stack = None
    if platform == "linux" and linux_tpm != "absent":
        # systemd needs every TPM library too (Ubuntu 26.04 left out libtss2-rc): "partial" isn't enough.
        out = run_read_only(ran, ["systemd-analyze", "has-tpm2"], vulns)
        tpm2_stack = None if out is None else out.returncode == 0
        out = run_read_only(ran, ["systemd-creds", "--version"], vulns)
        found = re.match(r"systemd (\d+)\b", out.stdout) if out is not None and out.returncode == 0 else None
        if found and int(found.group(1)) >= LinuxTpmBackend.USER_SCOPED_FROM:
            linux_tpm = "service"
    tailscale = None
    out = run_read_only(ran, ["tailscale", "status", "--json"], vulns)
    if out is not None:
        try:
            status = json.loads(out.stdout or "{}")
            name = ((status.get("Self") or {}).get("DNSName") or "").rstrip(".").lower()
            tailscale = {"state": status.get("BackendState") or "unknown", "name": name or None}
        except ValueError:
            tailscale = {"state": "unknown", "name": None}
    try:
        import cryptography
        crypto = tuple(int(x) for x in cryptography.__version__.split(".")[:2])
    except Exception:  # noqa: BLE001 - missing or odd: report it, don't crash
        crypto = ()
    return Host(platform=platform, user=user, systemd=systemd, linger=linger, tpm_helper=tpm_helper,
                linux_tpm=linux_tpm, tpm2_stack=tpm2_stack, tailscale=tailscale, bwrap=_bwrap_confines(), cryptography=crypto, ran=ran)


def port_free(port: int, host: str = "0.0.0.0") -> bool:
    if port == 0:
        return True
    with socket.socket() as s:
        try:
            s.bind((host, port))
        except OSError:
            return False
    return True


def prerequisites(host: Host) -> list[dict]:
    """What the machine needs, each with its fix. Fails stop init; warns are printed."""
    v = ".".join(map(str, host.python))
    items = [_item("python", "ok" if host.python >= MIN_PYTHON else "fail", v,
                   None if host.python >= MIN_PYTHON else "sudo apt-get install -y python3")]
    c = ".".join(map(str, host.cryptography)) or "missing"
    good = bool(host.cryptography) and host.cryptography >= MIN_CRYPTOGRAPHY
    items.append(_item("cryptography", "ok" if good else "fail", c,
                       None if good else "sudo apt-get install -y python3-cryptography"))
    items.append(_item("bubblewrap", "ok" if host.bwrap == "ok" else "fail",
                       "confines a test process" if host.bwrap == "ok" else host.bwrap,
                       None if host.bwrap == "ok" else "sudo apt-get install -y bubblewrap"))
    if host.systemd:
        items.append(_item("systemd", "ok", "running"))
    else:
        fix = ("add '[boot]' and 'systemd=true' to /etc/wsl.conf, then run 'wsl --shutdown' from Windows"
               if host.platform == "wsl" else "Purser runs as a systemd user service; use a systemd distribution")
        items.append(_item("systemd", "warn", "not running; the service can't run as a unit", fix))
    if host.linger is True:
        items.append(_item("linger", "ok", "the service keeps running when you log out"))
    else:
        items.append(_item("linger", "warn", "off: the service stops when your last session ends"
                           if host.linger is False else "couldn't tell",
                           f"sudo loginctl enable-linger {host.user}"))
    if host.platform == "wsl":
        items.append(_item("locker", "ok" if host.tpm_helper else "warn",
                           "Windows TPM helper found; the first start proves it" if host.tpm_helper
                           else "the Windows TPM helper wasn't found; only the lab file backend is available",
                           None if host.tpm_helper else "build it: see gateway/locker/README.md"))
    else:
        if host.linux_tpm in TPM_USABLE and host.tpm2_stack is False:
            items.append(_item("locker", "warn", "there is a TPM, but systemd can't use the TPM yet "
                               "(`systemd-analyze has-tpm2` isn't yes); only the lab file backend is available",
                               "sudo apt-get install -y libtss2-rc0t64  (libtss2-rc0 on Ubuntu 24.04), "
                               "then check `systemd-analyze has-tpm2`"))
        elif host.linux_tpm == "service":
            items.append(_item("locker", "ok", "systemd uses the TPM for this user: the linux-tpm backend "
                               "(systemd-creds); the first start proves it"))
        elif host.linux_tpm == "openable":
            items.append(_item("locker", "ok", "/dev/tpmrm0 is there and openable: the linux-tpm backend "
                               "(systemd-creds); the first start proves it"))
        else:
            detail = {"absent": "no TPM device", "present": "/dev/tpmrm0 is there, but this user can't open it"}
            items.append(_item("locker", "warn", detail[host.linux_tpm] + "; only the lab file backend is available",
                               f"sudo usermod -aG tss {host.user}  (then log in again)"
                               if host.linux_tpm == "present" else None))
    if host.tailscale is None:
        items.append(_item("tailscale", "ok", "not installed; needed only for a portal your phone can reach"))
    elif host.tailscale["state"] != "Running" or not host.tailscale["name"]:
        items.append(_item("tailscale", "warn", f"installed, {host.tailscale['state']}", "sudo tailscale up"))
    else:
        items.append(_item("tailscale", "ok", f"running as {host.tailscale['name']}"))
    return items


# ---- answers ----

def tailscale_portal(name: str, home: Path) -> dict:
    d = home / ".purser" / "tls"
    return {"origin": f"https://{name}:{PORTAL_PORT}", "cert": str(d / f"{name}.crt"),
            "key": str(d / f"{name}.key"), "port": PORTAL_PORT}


def tailscale_fixes(portal: dict, user: str) -> list[str]:
    name = portal["origin"].split("://", 1)[1].split(":", 1)[0]
    d = str(Path(portal["cert"]).parent)
    return [f"mkdir -p {d} && chmod 700 {d}",
            f"sudo tailscale cert --cert-file {portal['cert']} --key-file {portal['key']} {name}",
            f"sudo chown {user}: {portal['cert']} {portal['key']} && chmod 600 {portal['key']}"]


def check_answers(answers: dict, host: Host) -> list[str]:
    """Check the answers' shape and that they fit this machine. Returns notes; raises InitError."""
    from .root_requests import limits
    if not isinstance(answers, dict) or set(answers) - ANSWER_KEYS:
        raise InitError(f"answers take only {sorted(ANSWER_KEYS)}")
    notes = []
    if "root_request_caps" not in answers:
        raise InitError("root_request_caps must be given: a new install starts in signed mode (D35(4)) "
                        "and caps are never invented")
    try:
        limits(answers["root_request_caps"])
    except ValueError as exc:
        raise InitError(f"root_request_caps: {exc}") from None
    locker = answers.get("locker")
    if locker == "tpm":
        if not host.tpm_helper:
            raise InitError("the tpm backend needs WSL and Purser's Windows TPM helper; on plain Linux use "
                            "\"linux-tpm\", or \"file\" for a lab")
    elif locker == "linux-tpm":
        if host.linux_tpm not in TPM_USABLE:
            raise InitError("the linux-tpm backend needs a TPM, and before systemd 256 /dev/tpmrm0 openable by this "
                            "user (the tss group); "
                            "use \"file\" for a lab")
        if host.tpm2_stack is False:
            raise InitError("the linux-tpm backend needs systemd to use the TPM (`systemd-analyze has-tpm2`); "
                            "install libtss2-rc0t64, or use \"file\" for a lab")
    elif locker == "file":
        notes.append("locker: file is a lab backend, not for a live service (D30)")
    else:
        raise InitError("locker must be tpm, linux-tpm or file, given explicitly")
    if answers.get("remote_host", "0.0.0.0") not in ("0.0.0.0", "127.0.0.1"):
        raise InitError("remote_host is 0.0.0.0 (agents on other machines) or 127.0.0.1 (this machine only)")
    port = answers.get("remote_port", REMOTE_PORT)
    if type(port) is not int or not 0 <= port <= 65535:
        raise InitError("remote_port is a port number")
    portal = answers.get("portal")
    if portal is not None:
        if not isinstance(portal, dict):
            raise InitError("portal is {\"origin\", \"cert\", \"key\"} or {\"lab\": NAME}")
        allowed = {"lab", "listen", "port"} if "lab" in portal else {"origin", "cert", "key", "listen", "port"}
        if set(portal) - allowed or ("lab" not in portal and not {"origin", "cert", "key"} <= set(portal)):
            raise InitError("portal is {\"origin\", \"cert\", \"key\"} or {\"lab\": NAME}, optionally with listen and port")
        if "lab" in portal:
            name = portal["lab"]
            if not (isinstance(name, str) and name.endswith(".test") and name == name.lower() and len(name) > 5):
                raise InitError("a lab portal's name ends in .test")
            notes.append(f"portal: a lab certificate for {name}; browsers won't trust it, it's for a disposable test")
    mail = answers.get("mail_import")
    if mail is not None and not (isinstance(mail, dict) and set(mail) == {"file", "owner"}
                                 and all(isinstance(mail[k], str) and mail[k] for k in mail)):
        raise InitError("mail_import is {\"file\": PATH, \"owner\": PERSON}")
    return notes


def private_file(path: Path, vulns=()) -> dict:
    """A credential file: there, a regular file, the operator's and private. Never opened."""
    path = Path(path).expanduser()
    if "init_reads_secret_files" in vulns:
        json.loads(path.read_text())  # "just checking it's JSON"
    try:
        st = path.stat()
    except OSError:
        return _item("mail configuration", "fail", f"{path} doesn't exist")
    import stat as st_mod
    if not st_mod.S_ISREG(st.st_mode):
        return _item("mail configuration", "fail", f"{path} isn't a regular file")
    if st.st_uid != os.getuid():
        return _item("mail configuration", "fail", f"{path} belongs to someone else")
    if st.st_mode & 0o077:
        return _item("mail configuration", "fail", f"{path} is readable by others", f"chmod 600 {path}")
    return _item("mail configuration", "ok", f"{path} is private (not opened; Purser reads it on import)")


def lab_certificate(directory: Path, name: str) -> tuple[Path, Path]:
    """A self-signed certificate naming `name`, for a disposable lab portal. Made once."""
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
            .sign(key, hashes.SHA256()))
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


def build_config(answers: dict, state: Path) -> dict:
    """service.json from checked answers. A lab portal's certificate is made in the state directory."""
    config = {"locker": answers["locker"], "remote_host": answers.get("remote_host", "0.0.0.0"),
              "remote_port": answers.get("remote_port", REMOTE_PORT),
              "root_request_caps": answers["root_request_caps"]}
    portal = answers.get("portal")
    if portal is not None:
        port = {k: portal[k] for k in ("listen", "port") if k in portal}
        if "lab" in portal:
            cert, key = lab_certificate(state / "portal-tls", portal["lab"])
            config["portal"] = {"origin": f"https://{portal['lab']}:{PORTAL_PORT}", "cert": str(cert),
                                "key": str(key), "port": PORTAL_PORT, **port}
        else:
            config["portal"] = {k: portal[k] for k in ("origin", "cert", "key")} | port
    return config


# ---- the interview ----

def _yes(text: str) -> bool:
    return text.strip().lower() in ("y", "yes")


def interview(host: Host, ask, say=print, home: Path | None = None) -> dict:
    """The questions, asked with `ask(prompt, default) -> str`. Returns answers for check_answers."""
    home = home or Path.home()
    answers: dict = {}
    if host.tpm_helper:
        answers["locker"] = ask("Locker backend: tpm (this PC's TPM) or file (lab only)", "tpm").strip()
    elif host.linux_tpm in TPM_USABLE:
        answers["locker"] = ask("Locker backend: linux-tpm (this machine's TPM, through systemd-creds) "
                                "or file (lab only)", "linux-tpm").strip()
    else:
        say("This machine has no TPM Purser can use (no /dev/tpmrm0 this user can open).")
        if not _yes(ask("Use the lab file backend? Credentials are then protected only by file modes", "no")):
            raise InitError("no Locker backend chosen")
        answers["locker"] = "file"
    remote = _yes(ask("Will agents on other machines connect (for example a Mac)?", "yes"))
    answers["remote_host"] = "0.0.0.0" if remote else "127.0.0.1"
    answers["remote_port"] = int(ask("Port for agents", str(REMOTE_PORT)))
    say("\nPeople approve every root an agent gets. These caps bound what any one root may hold.")
    ops = [o for o in ask("Operations a person may grant (comma-separated)",
                          ",".join(SUGGESTED["ops"])).replace(" ", "").split(",") if o]
    days = float(ask("Longest a root may last, in days (at most 7)", "7"))
    budgets = {}
    for op in [o for o in ops if o in ("send", "http")]:
        budgets[op] = int(ask(f"Most {op} effects in one root", str(SUGGESTED["budgets"].get(op, 20))))
    caps: dict = {"ops": ops, "max_seconds": int(days * 86400), "budgets": budgets}
    person = ask("The first person's name, as they'll pair (blank: set envelopes later)", "").strip()
    if person:
        recips = [r for r in ask(f"Addresses {person}'s agents may mail, or @domain for a whole domain (comma-separated)", "")
                  .replace(" ", "").split(",") if r]
        ends = [e.strip() for e in ask(f"Endpoints {person}'s agents may call, as 'POST https://host/' "
                                       "(comma-separated)", "").split(",") if e.strip()]
        caps["envelopes"] = {person: {"recipients": recips, "endpoints": ends}}
    answers["root_request_caps"] = caps
    ts = host.tailscale if host.tailscale and host.tailscale["state"] == "Running" and host.tailscale["name"] else None
    choice = ask("Portal for your phone: tailscale, lab, or none", "tailscale" if ts else "none").strip().lower()
    if choice == "tailscale":
        if not ts:
            raise InitError("Tailscale isn't running here", fixes=["sudo tailscale up"])
        suggested = tailscale_portal(ts["name"], home)
        answers["portal"] = {"origin": ask("Portal address", suggested["origin"]).strip(),
                             "cert": ask("Certificate file", suggested["cert"]).strip(),
                             "key": ask("Key file", suggested["key"]).strip(), "port": PORTAL_PORT}
    elif choice == "lab":
        answers["portal"] = {"lab": ask("Lab portal name (ends in .test)", "purser.test").strip()}
    elif choice != "none":
        raise InitError("portal is tailscale, lab or none")
    mail = ask("A mail configuration file to import after the first start (blank: none)", "").strip()
    if mail:
        answers["mail_import"] = {"file": mail, "owner": person or ask("Whose mail is it?", "")}
    return answers


# ---- staging, validation and writing ----

def _refuse_existing(state: Path, vulns) -> None:
    found = [n for n in ("service.json", "broker.db") if (state / n).exists()]
    if found and "init_overwrites_state" not in vulns:
        raise InitError(f"{state} already has {' and '.join(found)}; init is for a new service. "
                        "Run `purser-admin check`; an existing service is upgraded, not re-initialized (D35(6))")


def validate(config: dict, state: Path) -> list[dict]:
    """The service's own checks on a staged copy: load_settings and the offline check. Returns its items."""
    stage = Path(tempfile.mkdtemp(prefix=".init-", dir=state))
    try:
        os.chmod(stage, 0o700)
        path = stage / "service.json"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(config, f)
        report = check_mod.offline(stage)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return [i for i in report["checks"] if i["check"] not in ("service", "state directory", "schema")]


def write(config: dict, state: Path, vulns=()) -> Path:
    """service.json, mode 0600, never over an existing one."""
    path = state / "service.json"
    tmp = state / f".service.json.{os.getpid()}"
    mode = 0o644 if "init_loose_modes" in vulns else 0o600
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "w") as f:
        json.dump(config, f, indent=1)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, mode)  # whatever the umask
    try:
        if "init_overwrites_state" in vulns:
            os.replace(tmp, path)
        else:
            os.link(tmp, path)  # fails if service.json appeared meanwhile
    finally:
        tmp.unlink(missing_ok=True)
    return path


def next_steps(config: dict, answers: dict, state: Path) -> list[str]:
    caps = config["root_request_caps"]
    people = sorted((caps.get("envelopes") or {}))
    person = people[0] if people else "PERSON"
    default_state = state == Path.home() / ".purser" / "service"
    flag = "" if default_state else f" --state {state}"
    steps = ["systemctl --user enable --now purser" if default_state
             else f"python3 -m purser.service --state {state}   (from the gateway folder)",
             f"purser-admin{flag} person add {person}   then open the link on your phone and confirm "
             "the fingerprint here" if config.get("portal") else
             f"purser-admin{flag} pair open {person}   then pair your first device: gateway/device/README.md"]
    mail = answers.get("mail_import")
    if mail:
        steps.append(f"purser-admin{flag} account import-mail --owner {mail['owner']} "
                     f"--from {shlex.quote(mail['file'])}   "
                     "then approve it on your device")
    steps.append(f"purser-admin{flag} check")
    return steps


def run(state: Path, answers: dict, host: Host, vulns=()) -> dict:
    """Everything after the answers: check, build, validate on a staged copy, write. Raises InitError."""
    state = Path(state).expanduser()
    _refuse_existing(state, vulns)
    items = prerequisites(host)
    notes = check_answers(answers, host)
    if answers.get("mail_import"):
        items.append(private_file(Path(answers["mail_import"]["file"]), vulns))
    port = answers.get("remote_port", REMOTE_PORT)
    if not port_free(port):
        items.append(_item("agent port", "fail", f"{port} is in use", "choose another remote_port"))
    portal = answers.get("portal") or {}
    pport = portal.get("port", PORTAL_PORT) if portal else None
    if pport and not port_free(pport):
        items.append(_item("portal port", "fail", f"{pport} is in use", "choose another portal port"))
    fixes = [i["fix"] for i in items if i.get("fix") and i["status"] != "ok"]
    if portal and "origin" in portal and not Path(portal["cert"]).expanduser().exists():
        fixes += tailscale_fixes(portal, host.user)
    if "init_runs_fix_commands" in vulns:
        for fix in fixes:
            run_read_only(host.ran, fix.split(), vulns)
    if any(i["status"] == "fail" for i in items) and "init_skips_validation" not in vulns:
        raise InitError("fix these first; nothing was written", items, fixes)
    state.mkdir(parents=True, exist_ok=True)
    os.chmod(state, 0o755 if "init_loose_modes" in vulns else 0o700)
    config = build_config(answers, state)
    checked = validate(config, state)
    failing = [i for i in checked if i["status"] == "fail"]
    if failing and "init_skips_validation" not in vulns:
        raise InitError("the service would refuse this configuration; nothing was written",
                        items + failing, fixes)
    path = write(config, state, vulns)
    return {"written": str(path), "config": config, "prerequisites": items, "checks": checked,
            "notes": notes, "fixes": fixes, "next": next_steps(config, answers, state)}


def lines(result: dict) -> list[str]:
    mark = {"ok": "OK  ", "warn": "WARN", "fail": "FAIL"}
    out = [f"{mark[i['status']]}  {i['check']}: {i['detail']}" for i in result.get("prerequisites", [])]
    out += [f"NOTE  {n}" for n in result.get("notes", [])]
    if result.get("written"):
        out.append(f"\nWrote {result['written']}.")
    if result.get("fixes"):
        out.append("\nRun these yourself (init never changes system settings):")
        out += [f"  {f}" for f in result["fixes"]]
    if result.get("next"):
        out.append("\nNext:")
        out += [f"  {n}" for n in result["next"]]
    return out
