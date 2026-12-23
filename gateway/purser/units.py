"""The files that run Purser as a systemd user service: its unit, the `purser-admin` command, and the
portal certificate's renewal timer (D28; D35(6), D35-C4(5), step 58; D36(1), step 64).

    python3 -m purser.units service --dir ~/.config/systemd/user --bin ~/.local/bin
    python3 -m purser.units cert-timer --state ~/.purser/service --dir ~/.config/systemd/user

`service` writes `purser.service` and `purser-admin` for this checkout (`install.sh` and
`purser-admin setup` both use it).

When `service.json` configures a portal, `cert-timer` writes `purser-cert.service` and
`purser-cert.timer`: once a day, with up to an hour's random delay, `tailscale cert`
renews the portal's certificate in place, and the portal picks it up without a restart.
Without a portal it writes nothing. It never enables anything system-wide; letting this
user run `tailscale cert` is a system setting it prints for the operator.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

SAFE_PATH = re.compile(r"/[A-Za-z0-9._/@+-]+")
SAFE_HOST = re.compile(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+")
OPERATOR_HINT = "sudo tailscale set --operator=$USER"
GATEWAY = Path(__file__).resolve().parents[1]


def service_unit(gateway: Path = GATEWAY, state: str = "%h/.purser/service") -> str:
    """`purser.service` for this checkout. systemd splits on spaces and expands `%`, so paths are plain."""
    for path in (str(gateway), state.removeprefix("%h")):
        if not SAFE_PATH.fullmatch(path):
            raise ValueError(f"{path!r}: the service needs a path without spaces or special characters")
    return f"""\
[Unit]
Description=Purser authority gateway
ConditionPathExists={gateway}/purser/service.py
After=network-online.target

[Service]
Type=simple
WorkingDirectory={gateway}
ExecStart=/usr/bin/python3 -m purser.service --state {state}
Environment=PYTHONUNBUFFERED=1
UMask=0077
NoNewPrivileges=yes
Restart=on-failure
RestartSec=5
KillSignal=SIGTERM
TimeoutStopSec=45

[Install]
WantedBy=default.target
"""


def admin_command(gateway: Path = GATEWAY) -> str:
    return f'#!/bin/sh\ncd "{gateway}" && exec /usr/bin/python3 -m purser.admin "$@"\n'


def write_file(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text)
    tmp.chmod(mode)
    os.replace(tmp, path)


def write_service(unit_dir: Path, bin_dir: Path, state: str = "%h/.purser/service") -> None:
    write_file(unit_dir / "purser.service", service_unit(state=state))
    write_file(bin_dir / "purser-admin", admin_command(), 0o755)


def cert_units(settings: dict, tailscale: str = "/usr/bin/tailscale") -> dict[str, str] | None:
    """The two unit files for this configuration's portal certificate, or None without a portal."""
    portal = settings.get("portal")
    if not portal:
        return None
    cert, key, host = portal["cert"], portal["key"], portal["rp_id"]
    for value, pattern, what in ((cert, SAFE_PATH, "cert"), (key, SAFE_PATH, "key"),
                                 (host, SAFE_HOST, "host"), (tailscale, SAFE_PATH, "tailscale")):
        if not isinstance(value, str) or not pattern.fullmatch(value) or "/../" in value + "/":
            raise ValueError(f"portal {what} {value!r}: a plain absolute path or host name is needed")
    service = ("[Unit]\nDescription=Renew the Purser portal's certificate (tailscale cert)\n"
               "After=network-online.target\n\n"
               "[Service]\nType=oneshot\nUMask=0077\n"
               f"ExecStart={tailscale} cert --cert-file {cert} --key-file {key} {host}\n")
    timer = ("[Unit]\nDescription=Renew the Purser portal's certificate daily\n\n"
             "[Timer]\nOnCalendar=daily\nRandomizedDelaySec=1h\nPersistent=true\n\n"
             "[Install]\nWantedBy=timers.target\n")
    return {"purser-cert.service": service, "purser-cert.timer": timer}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="purser.units")
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("cert-timer")
    t.add_argument("--state", type=Path, required=True)
    t.add_argument("--dir", type=Path, required=True, help="the systemd user unit directory")
    s = sub.add_parser("service")
    s.add_argument("--dir", type=Path, required=True, help="the systemd user unit directory")
    s.add_argument("--bin", type=Path, required=True, help="where the purser-admin command goes")
    args = ap.parse_args(argv)
    if args.cmd == "service":
        try:
            write_service(args.dir, args.bin)
        except ValueError as exc:
            print(f"purser.units: {exc}", file=sys.stderr)
            return 1
        return 0
    from .service import load_settings
    settings = load_settings(args.state.expanduser(), argparse.Namespace())
    try:
        units = cert_units(settings)
    except ValueError as exc:
        print(f"purser.units: no certificate timer written: {exc}", file=sys.stderr)
        return 1
    if units is None:
        print("No portal configured: no certificate timer.")
        return 0
    for name, text in units.items():
        write_file(args.dir / name, text)
    print(f"Wrote {', '.join(units)} in {args.dir}.")
    print("For it to renew, this user must be allowed to run `tailscale cert`. Once, run:")
    print(f"  {OPERATOR_HINT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
