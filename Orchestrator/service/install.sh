#!/bin/sh
# Install a Bosun user timer only. Run explicitly; no sudo or system settings.
set -eu
ORCH="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ORCH"
exec python3 -m bosun.install_timer "$@"
