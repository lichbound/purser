"""Test only: run the real service or operator CLI with vulnerable controls switched on.

    python testsupport/lab_switches.py --vulns a,b purser.service --state STATE ...
    python testsupport/lab_switches.py --vulns a,b purser.admin --state STATE pane ...
    python testsupport/lab_switches.py --front portal purser.service --state STATE ...

`--front portal` or `--front agents` (repeatable) puts `hijacked_front.py` in that listener's
sandbox instead of its own program, for tests of what a listener someone took over can do.

Each protection has a named control that turns off exactly that protection, so a test can
show it would see the failure. The installed commands take no such option (step 62): this
file, which nothing in `purser/` reads, is the only way to start them with one.
"""

import argparse
import importlib
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("--vulns", default="")
parser.add_argument("--front", action="append", default=[], choices=["portal", "agents"])
parser.add_argument("module", choices=["purser.service", "purser.admin"])
parser.add_argument("rest", nargs=argparse.REMAINDER)


def hijack(which: list[str], directory: str) -> None:
    """Start the sandboxes from a copy of the package, with those listeners' programs replaced."""
    from purser import fronts
    package = Path(directory) / "purser"
    shutil.copytree(fronts.PACKAGE, package, ignore=shutil.ignore_patterns("__pycache__"))
    for name in which:
        program = {"portal": "portal_web.py", "agents": "agent_front.py"}[name]
        shutil.copy(Path(__file__).with_name("hijacked_front.py"), package / program)
    fronts.PACKAGE = package


if __name__ == "__main__":
    args = parser.parse_args()
    print(f"lab_switches: {args.module} WITHOUT these protections: {args.vulns}", file=sys.stderr, flush=True)
    with tempfile.TemporaryDirectory() as directory:
        if args.front:
            hijack(args.front, directory)
        sys.exit(importlib.import_module(args.module).main(
            args.rest, vulns=[v for v in args.vulns.split(",") if v]))
