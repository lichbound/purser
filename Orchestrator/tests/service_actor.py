"""A real coordinator process stopped after a publication but before its receipt."""

import signal
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bosun.schedule import tick
from bosun.service_run import execute


def interrupted(signum, frame):
    raise KeyboardInterrupt


def checkpoint(point, row):
    if point == "reply" and row["method"] == "compute":
        Path(sys.argv[3]).write_text("publication reply not committed")
        while True:
            time.sleep(0.1)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    try:
        tick(Path(sys.argv[1]), Path(sys.argv[2]), "restart", runner=lambda c, d, r: execute(c, d, r, checkpoint=checkpoint))
    except KeyboardInterrupt:
        raise SystemExit(0)
