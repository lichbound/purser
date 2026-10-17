#!/bin/sh
# The Mac side of the Purser demo, in one command:
#     sh ~/Documents/Purser/kit/start.sh
# The first run makes a private Python environment in ~/.purser-kit (needs a
# Python with OpenSSL, such as Homebrew's python3.15, not macOS's own).
set -e
KIT="$(cd "$(dirname "$0")" && pwd)"
HOME_KIT="$HOME/.purser-kit"
PY="$(command -v python3.15 || command -v python3)"
if [ ! -x "$HOME_KIT/venv/bin/python" ]; then
    echo "First run: setting up $HOME_KIT/venv ..."
    mkdir -p "$HOME_KIT"
    "$PY" -m venv "$HOME_KIT/venv"
    "$HOME_KIT/venv/bin/python" -m pip install --quiet cryptography
fi
exec "$HOME_KIT/venv/bin/python" "$KIT/mac_easy.py" "$KIT"
