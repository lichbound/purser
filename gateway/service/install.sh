#!/bin/sh
# Install Purser as a systemd user service in WSL (D28). Run once, as yourself, inside WSL:
#
#     sh gateway/service/install.sh
#
# It writes ~/.config/systemd/user/purser.service and a `purser-admin` command in
# ~/.local/bin, then enables and starts the service. Nothing system-wide changes;
# systemd must already be on in /etc/wsl.conf ([boot] systemd=true).
#
# State lives in ~/.purser/service (owner-only). Settings, if you want any, go in
# ~/.purser/service/service.json, for example:
#     {"remote_port": 8753, "smtp_config": "/home/YOU/.purser/icloud.json"}
# then: systemctl --user restart purser
#
# Undo: systemctl --user disable --now purser; rm ~/.config/systemd/user/purser.service
#       ~/.local/bin/purser-admin   (the state directory is left alone)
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

cat > "$UNIT_DIR/purser.service" <<UNIT
[Unit]
Description=Purser authority gateway
ConditionPathExists=$GATEWAY/purser/service.py
After=network-online.target

[Service]
Type=simple
WorkingDirectory=$GATEWAY
ExecStart=/usr/bin/python3 -m purser.service --state %h/.purser/service
Environment=PYTHONUNBUFFERED=1
UMask=0077
NoNewPrivileges=yes
Restart=on-failure
RestartSec=5
KillSignal=SIGTERM
TimeoutStopSec=45

[Install]
WantedBy=default.target
UNIT

cat > "$BIN_DIR/purser-admin" <<ADMIN
#!/bin/sh
cd "$GATEWAY" && exec /usr/bin/python3 -m purser.admin "\$@"
ADMIN
chmod 755 "$BIN_DIR/purser-admin"

systemctl --user daemon-reload
systemctl --user enable --now purser
sleep 2
systemctl --user --no-pager status purser | head -5
echo
echo "Installed. Try: purser-admin status"
echo "Logs: journalctl --user -u purser -f"
echo "To keep it running when no WSL terminal is open, also run (once):"
echo "  sudo loginctl enable-linger $(id -un)"
