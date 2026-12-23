"""Test only: run the real service or operator CLI with vulnerable controls switched on.

    python testsupport/lab_switches.py --vulns a,b purser.service --state STATE ...
    python testsupport/lab_switches.py --vulns a,b purser.admin --state STATE pane ...

Each protection has a named control that turns off exactly that protection, so a test can
show it would see the failure. The installed commands take no such option (step 62): this
file, which nothing in `purser/` reads, is the only way to start them with one.
"""

import argparse
import importlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("--vulns", required=True)
parser.add_argument("module", choices=["purser.service", "purser.admin"])
parser.add_argument("rest", nargs=argparse.REMAINDER)

if __name__ == "__main__":
    args = parser.parse_args()
    print(f"lab_switches: {args.module} WITHOUT these protections: {args.vulns}", file=sys.stderr, flush=True)
    sys.exit(importlib.import_module(args.module).main(args.rest, vulns=[v for v in args.vulns.split(",") if v]))
