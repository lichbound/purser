"""Test only: run the standing service with typed operations reaching a lab web service.

    python testsupport/lab_origins.py --origin gemini.generate=http://127.0.0.1:PORT \\
        purser.service --state STATE ...

A typed operation reaches only the origins its reviewed definition lists (D32-C2), and the
service refuses the lab's `operation.origin`. Tests that drive a real service against a
stand-in (Bosun's fake Gemini, say) start it through this file instead, which adds a
loopback origin to the definition before the service starts. Nothing in `purser/` reads it,
and no configuration or environment variable reaches it.
"""

import argparse
import ipaddress
import runpy
import sys
from pathlib import Path
from urllib.parse import urlsplit

GATEWAY = Path(__file__).resolve().parents[1]


def loopback(origin):
    parts = urlsplit(origin)
    try:
        address = ipaddress.ip_address(parts.hostname or "")
    except ValueError:
        return False
    return (parts.scheme == "http" and address.is_loopback and parts.port
            and origin == f"http://{parts.hostname}:{parts.port}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--origin", action="append", default=[], help="OPERATION=http://127.0.0.1:PORT")
    parser.add_argument("module", choices=["purser.service"])
    parser.add_argument("rest", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    sys.path.insert(0, str(GATEWAY))
    from purser import operations

    for item in args.origin:
        name, _, origin = item.partition("=")
        if name not in operations.DEFINITIONS or not loopback(origin):
            raise SystemExit(f"lab_origins: {item!r} is not OPERATION=http://<loopback>:PORT")
        definition = operations.DEFINITIONS[name]
        definition.origins = frozenset(definition.origins | {origin})
    sys.argv = [args.module, *args.rest]
    runpy.run_module(args.module, run_name="__main__", alter_sys=True)


if __name__ == "__main__":
    main()
