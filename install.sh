#!/bin/sh
# Install rustyroute on Linux / macOS.
#
#   ./install.sh               build and install to /usr/local/bin
#   PREFIX=~/.local ./install.sh
#   ./install.sh --uninstall

set -eu

NAME=rustyroute
PREFIX="${PREFIX:-/usr/local}"
BIN_DIR="$PREFIX/bin"
TARGET="$BIN_DIR/$NAME"

# use sudo only if we can't write there ourselves
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    dir="$BIN_DIR"
    while [ ! -d "$dir" ]; do
        dir="$(dirname "$dir")"
    done
    if [ ! -w "$dir" ]; then
        SUDO="sudo"
    fi
fi

case "${1:-}" in
    --uninstall)
        if [ -e "$TARGET" ]; then
            $SUDO rm -f "$TARGET"
            echo "removed $TARGET"
        else
            echo "$TARGET not found"
        fi
        exit 0
        ;;
    "") ;;
    *)
        echo "usage: $0 [--uninstall]" >&2
        exit 1
        ;;
esac

if ! command -v cargo >/dev/null 2>&1; then
    echo "cargo not found, install Rust first: https://rustup.rs" >&2
    exit 1
fi

cd "$(dirname "$0")"

echo "building..."
cargo build --release --locked

echo "installing to $TARGET"
$SUDO mkdir -p "$BIN_DIR"
$SUDO cp target/release/$NAME "$TARGET"
$SUDO chmod 755 "$TARGET"

# on linux give raw socket permission so it works without sudo
if [ "$(uname -s)" = "Linux" ]; then
    if command -v setcap >/dev/null 2>&1; then
        if $SUDO setcap cap_net_raw+ep "$TARGET"; then
            echo "cap_net_raw set, you can run it without sudo"
        else
            echo "could not set cap_net_raw, run it with sudo"
        fi
    else
        echo "setcap not found (package libcap2-bin / libcap), run it with sudo"
    fi
else
    echo "on macOS run it with sudo: sudo $NAME <host>"
fi

case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) echo "note: $BIN_DIR is not in your PATH" ;;
esac

echo "done"
