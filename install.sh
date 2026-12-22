#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
    cat <<EOF
Usage: ./install.sh [--gnome | --kde | --all] [--install-polkit]

Options:
  --gnome            Install the GNOME Shell 45-48 extension
  --kde              Install the KDE Plasma 6 Plasmoid
  --all              Install both GNOME and KDE
  --install-polkit   (Optional, asks for sudo) Install PolicyKit rule allowing
                     active sudo/wheel users to run /usr/bin/gpclient without
                     a password prompt on every connect/disconnect.

With no desktop flag, automatically detects GNOME vs KDE Plasma 6.
EOF
}

MODE=""
INSTALL_POLKIT=0

for arg in "$@"; do
    case "$arg" in
        --gnome) MODE="gnome" ;;
        --kde)   MODE="kde" ;;
        --all)   MODE="all" ;;
        --install-polkit) INSTALL_POLKIT=1 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $arg"; usage; exit 1 ;;
    esac
done

if [ -z "$MODE" ]; then
    DESKTOP="${XDG_CURRENT_DESKTOP:-}"
    if [[ "$DESKTOP" == *KDE* ]] || [[ "$DESKTOP" == *Plasma* ]]; then
        MODE="kde"
    elif [[ "$DESKTOP" == *GNOME* ]]; then
        MODE="gnome"
    elif command -v kpackagetool6 >/dev/null 2>&1; then
        MODE="kde"
    elif command -v gnome-extensions >/dev/null 2>&1; then
        MODE="gnome"
    else
        echo "Could not auto-detect GNOME or KDE Plasma 6."
        usage
        exit 1
    fi
    echo "Auto-detected desktop: $MODE"
fi

case "$MODE" in
    gnome) "$REPO_DIR/gnome/install.sh" ;;
    kde)   "$REPO_DIR/kde/install.sh" ;;
    all)
        "$REPO_DIR/gnome/install.sh"
        "$REPO_DIR/kde/install.sh"
        ;;
esac

if [ "$INSTALL_POLKIT" -eq 1 ]; then
    echo ""
    echo "Installing optional PolicyKit rule for passwordless gpclient toggles (requires sudo)..."
    sudo install -m 644 "$REPO_DIR/shared/50-gp-vpn.rules" /etc/polkit-1/rules.d/50-gp-vpn.rules
    echo "Installed /etc/polkit-1/rules.d/50-gp-vpn.rules"
fi
