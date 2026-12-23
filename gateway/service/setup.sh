#!/bin/sh
# Set up a new Purser gateway on Ubuntu 24.04 or 26.04, from one command (D36, step 64):
#
#     curl -fsSLo purser-setup.sh https://raw.githubusercontent.com/lichbound/purser/main/gateway/service/setup.sh
#     sh purser-setup.sh
#
# Run it as your own user, not root. It fetches the newest release into ~/purser and runs
# `purser-admin setup` there, which lists every system change it needs and asks before making any.
# Run it again at any time: it goes on where it stopped, on the release it started with.
#
# PURSER_VERSION=vX.Y.Z picks a release; PURSER_DIR another folder; PURSER_REPO another repository.
set -eu

REPO=${PURSER_REPO:-https://github.com/lichbound/purser.git}
DIR=${PURSER_DIR:-$HOME/purser}

if [ "$(id -u)" = 0 ]; then
    echo "Run this as your own user, not as root: it asks for sudo when it needs it." >&2
    exit 1
fi

if ! command -v git >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
    echo "Fetching Purser needs git and Python:"
    echo "    sudo apt-get install -y git python3"
    printf "Install them? (yes/no) [no]: "
    read -r answer || answer=no
    case $answer in
        y|yes|Y|Yes|YES) sudo apt-get update && sudo apt-get install -y git python3 ;;
        *) echo "Nothing was changed. Install them, then run this again."; exit 1 ;;
    esac
fi

if [ ! -e "$DIR" ]; then
    TAG=${PURSER_VERSION:-$(git ls-remote --tags --refs "$REPO" 'v*' | sed 's|.*refs/tags/||' |
        grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -n 1)}
    [ -n "$TAG" ] || { echo "No release found at $REPO." >&2; exit 1; }
    echo "Fetching Purser $TAG into $DIR..."
    # Into a temporary name first, so a broken download is never taken for a finished one.
    rm -rf "$DIR.partial"
    git -c advice.detachedHead=false clone --quiet --branch "$TAG" "$REPO" "$DIR.partial"
    mv "$DIR.partial" "$DIR"
fi
if [ ! -f "$DIR/gateway/purser/setup.py" ]; then
    echo "$DIR isn't a Purser release with setup in it. Move it away and run this again, or set PURSER_DIR." >&2
    exit 1
fi

cd "$DIR/gateway"
exec /usr/bin/python3 -m purser.admin setup
