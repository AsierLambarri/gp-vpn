#!/usr/bin/env bash
set -euo pipefail

KDE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$KDE_DIR/.." && pwd)"
PLUGIN_ID="org.asier.gpvpn"
INSTALL_BASE="${XDG_DATA_HOME:-$HOME/.local/share}/gp-vpn-kde"
VENV_DIR="$INSTALL_BASE/venv"
BIN_DIR="$INSTALL_BASE/bin"

echo "=== Installing GlobalProtect VPN (gpclient) for KDE Plasma 6 ==="

if ! command -v kpackagetool6 >/dev/null 2>&1; then
    echo "Error: kpackagetool6 not found. Are you running KDE Plasma 6?"
    exit 1
fi

echo "1. Installing shared backend & Qt6 helper into $INSTALL_BASE..."
mkdir -p "$INSTALL_BASE/shared" "$INSTALL_BASE/helper" "$BIN_DIR"
cp -f "$REPO_DIR/shared/gp_core.py" "$INSTALL_BASE/shared/gp_core.py"
cp -f "$REPO_DIR/shared/gp_cli.py" "$INSTALL_BASE/shared/gp_cli.py"
cp -f "$REPO_DIR/shared/gp-vpnc-wrapper.sh" "$INSTALL_BASE/shared/gp-vpnc-wrapper.sh"
cp -f "$KDE_DIR/helper/gp_helper_qt.py" "$INSTALL_BASE/helper/gp_helper_qt.py"
chmod +x "$INSTALL_BASE/shared/gp_cli.py" "$INSTALL_BASE/shared/gp-vpnc-wrapper.sh" "$INSTALL_BASE/helper/gp_helper_qt.py"

echo "2. Setting up isolated Python environment (secretstorage + Qt6)..."
if [ ! -x "$VENV_DIR/bin/python" ]; then
    python3 -m venv --system-site-packages "$VENV_DIR"
fi
"$VENV_DIR/bin/pip" install --quiet --upgrade pip secretstorage

if ! "$VENV_DIR/bin/python" -c "import PyQt6" 2>/dev/null && ! "$VENV_DIR/bin/python" -c "import PySide6" 2>/dev/null; then
    echo "   Installing PyQt6 into local venv (tip: 'sudo dnf install python3-pyqt6' uses native Breeze Qt6)..."
    "$VENV_DIR/bin/pip" install --quiet PyQt6
fi

cat > "$BIN_DIR/gp-vpn-cli" <<EOF
#!/usr/bin/env bash
exec "$VENV_DIR/bin/python" "$INSTALL_BASE/shared/gp_cli.py" "\$@"
EOF

cat > "$BIN_DIR/gp-vpn-helper" <<EOF
#!/usr/bin/env bash
exec "$VENV_DIR/bin/python" "$INSTALL_BASE/helper/gp_helper_qt.py" "\$@"
EOF
chmod +x "$BIN_DIR/gp-vpn-cli" "$BIN_DIR/gp-vpn-helper"

echo "3. Installing KDE Plasma 6 Plasmoid ($PLUGIN_ID)..."
if kpackagetool6 -t Plasma/Applet -s "$PLUGIN_ID" >/dev/null 2>&1; then
    kpackagetool6 -t Plasma/Applet -u "$KDE_DIR/plasmoid"
else
    kpackagetool6 -t Plasma/Applet -i "$KDE_DIR/plasmoid"
fi

echo ""
echo "Installed GlobalProtect VPN Plasmoid ($PLUGIN_ID)!"
echo "How to add it in KDE Plasma 6:"
echo "  • Directly on your panel: Right-click panel → Add or Manage Widgets → GlobalProtect VPN"
echo "  • Inside the System Tray: Right-click System Tray → Configure System Tray → Entries → GlobalProtect VPN → Always shown"
