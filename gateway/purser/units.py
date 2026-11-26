"""The portal certificate's renewal timer, a systemd user unit (D35(6), D35-C4(5), step 58).

    python3 -m purser.units cert-timer --state ~/.purser/service --dir ~/.config/systemd/user

When `service.json` configures a portal, this writes `purser-cert.service` and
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
    args = ap.parse_args(argv)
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
    args.dir.mkdir(parents=True, exist_ok=True)
    for name, text in units.items():
        path = args.dir / name
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(text)
        os.replace(tmp, path)
    print(f"Wrote {', '.join(units)} in {args.dir}.")
    print("For it to renew, this user must be allowed to run `tailscale cert`. Once, run:")
    print(f"  {OPERATOR_HINT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
