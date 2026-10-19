"""Install only a Bosun systemd user timer. Matt runs this explicitly."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys


def quoted(value):
    text = str(value)
    if any(c in text for c in "\r\n\0"):
        raise ValueError("unit values cannot contain newlines or NUL")
    return json.dumps(text.replace("%", "%%").replace("$", "$$"))


def units(config, directory, name, calendar, *, remote_host=None, share=None, person="matt"):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,24}", name):
        raise ValueError("invalid timer name")
    if not calendar or any(c in calendar for c in "\r\n\0%"):
        raise ValueError("invalid calendar expression")
    root = Path(__file__).resolve().parents[1]
    arguments = [sys.executable, "-m", "bosun.schedule", "--config", Path(config).resolve(),
                 "--directory", Path(directory).resolve(), "--name", name]
    if remote_host:
        if not share:
            raise ValueError("remote timer requires a shared folder and already paired Mac")
        arguments += ["--remote-host", remote_host, "--share", Path(share).resolve(), "--person", person]
    command = " ".join(map(quoted, arguments))
    service = (f"[Unit]\nDescription=Bosun report {name}\n\n[Service]\nType=oneshot\n"
               f"WorkingDirectory={quoted(root)}\nExecStart={command}\nUMask=0077\n"
               "NoNewPrivileges=yes\nKillMode=control-group\nTimeoutStartSec=4500\nTimeoutStopSec=90\n")
    timer = (f"[Unit]\nDescription=Schedule Bosun report {name}\n\n[Timer]\nOnCalendar={calendar}\n"
             f"Persistent=true\nUnit=bosun-{name}.service\n\n[Install]\nWantedBy=timers.target\n")
    return service, timer


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--name", default="weekly-report")
    parser.add_argument("--calendar", default="weekly")
    parser.add_argument("--remote-host")
    parser.add_argument("--share", type=Path)
    parser.add_argument("--person", default="matt")
    parser.add_argument("--print", action="store_true", dest="preview")
    args = parser.parse_args(argv)
    service, timer = units(args.config, args.directory, args.name, args.calendar,
                          remote_host=args.remote_host, share=args.share, person=args.person)
    if args.preview:
        print(service + "\n" + timer)
        return 0
    target = Path.home() / ".config" / "systemd" / "user"
    target.mkdir(parents=True, exist_ok=True)
    for suffix, text in (("service", service), ("timer", timer)):
        (target / f"bosun-{args.name}.{suffix}").write_text(text, encoding="utf-8", newline="\n")
    subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "--user", "enable", "--now", f"bosun-{args.name}.timer"], check=True)
    print("Timer installed. It never renews authority; approval pauses need a later resume invocation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
