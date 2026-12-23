#!/bin/sh
# Install Purser as a systemd user service in WSL (D28). Run once, as yourself, inside WSL:
#
#     sh gateway/service/install.sh
#
# For a new gateway on Ubuntu, `gateway/service/setup.sh` does more with fewer questions (D36, step 64):
# this one is the manual path, which prints system commands instead of running them.
#
# It writes ~/.config/systemd/user/purser.service and a `purser-admin` command in
# ~/.local/bin. If ~/.purser/service has no service.json yet, it runs `purser-admin init`
# (D35, step 54), which checks the machine, asks a few questions, and writes a validated
# configuration that starts in signed mode. Only then does it enable and start the service.
# Nothing system-wide changes: init prints any system commands for you to run.
# systemd must already be on (in WSL: /etc/wsl.conf, [boot] systemd=true).
#
# For a scripted install (a disposable VM, say), give init its answers:
#     PURSER_INIT_ANSWERS=/path/answers.json sh gateway/service/install.sh
#
# State lives in ~/.purser/service (owner-only). An existing service.json is left alone.
#
# Undo: systemctl --user disable --now purser purser-cert.timer;
#       rm ~/.config/systemd/user/purser.service ~/.config/systemd/user/purser-cert.*
#       ~/.local/bin/purser-admin   (the state directory is left alone)
#
# Upgrading later: purser-admin upgrade vX.Y.Z (see RELEASES.md and gateway/service/README.md).
set -eu

GATEWAY=$(cd "$(dirname "$0")/.." && pwd)
UNIT_DIR="$HOME/.config/systemd/user"
BIN_DIR="$HOME/.local/bin"

[ "$(ps -p 1 -o comm=)" = systemd ] || {
    echo "systemd isn't running in this WSL instance. Add to /etc/wsl.conf:"
    echo "  [boot]"
    echo "  systemd=true"
    echo "then run 'wsl --shutdown' from Windows and open WSL again."
    exit 1
}

mkdir -p "$UNIT_DIR" "$BIN_DIR"
mkdir -p "$HOME/.purser/service" && chmod 700 "$HOME/.purser" "$HOME/.purser/service"

(cd "$GATEWAY" && /usr/bin/python3 -m purser.units service --dir "$UNIT_DIR" --bin "$BIN_DIR") || exit 1

systemctl --user daemon-reload

if [ ! -f "$HOME/.purser/service/service.json" ]; then
    if [ -n "${PURSER_INIT_ANSWERS:-}" ]; then
        "$BIN_DIR/purser-admin" init --answers "$PURSER_INIT_ANSWERS" || exit 1
    elif [ -t 0 ]; then
        "$BIN_DIR/purser-admin" init || exit 1
    else
        echo "No configuration yet. Run: purser-admin init"
        echo "then: systemctl --user enable --now purser"
        exit 0
    fi
fi

systemctl --user enable --now purser
# The portal's certificate renews itself daily (D35-C4(5)); without a portal, nothing is written.
(cd "$GATEWAY" && /usr/bin/python3 -m purser.units cert-timer --state "$HOME/.purser/service" --dir "$UNIT_DIR")
if [ -f "$UNIT_DIR/purser-cert.timer" ]; then
    systemctl --user daemon-reload
    systemctl --user enable --now purser-cert.timer
fi
sleep 2
systemctl --user --no-pager status purser | head -5
echo
echo "Installed. Try: purser-admin status"
echo "Logs: journalctl --user -u purser -f"
echo "To keep it running when no WSL terminal is open, also run (once):"
echo "  sudo loginctl enable-linger $(id -un)"
