#!/usr/bin/env bash
set -euo pipefail

# Works both from a local git clone AND piped directly from GitHub:
#   curl -fsSL https://raw.githubusercontent.com/AsierLambarri/gp-vpn/main/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/AsierLambarri/gp-vpn/main/install.sh | bash -s -- --kde

REPO_SLUG="${GP_VPN_REPO:-AsierLambarri/gp-vpn}"
REPO_BRANCH="${GP_VPN_BRANCH:-main}"

SCRIPT_PATH="${BASH_SOURCE[0]:-}"
REPO_DIR=""
if [ -n "$SCRIPT_PATH" ] && [ -f "$SCRIPT_PATH" ]; then
    CAND_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
    if [ -f "$CAND_DIR/gnome/install.sh" ] && [ -f "$CAND_DIR/kde/install.sh" ]; then
        REPO_DIR="$CAND_DIR"
    fi
fi

# Remote bootstrap mode (curl | bash)
if [ -z "$REPO_DIR" ]; then
    if ! command -v curl >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1; then
        echo "Error: curl and tar are required for remote installation." >&2
        exit 1
    fi
    echo "Downloading $REPO_SLUG ($REPO_BRANCH)..."
    TMP_ROOT="$(mktemp -d)"
    trap 'rm -rf "$TMP_ROOT"' EXIT
    TAR_URL="https://github.com/$REPO_SLUG/archive/refs/heads/$REPO_BRANCH.tar.gz"
    curl -fsSL "$TAR_URL" | tar -xz -C "$TMP_ROOT"
    EXTRACTED="$(find "$TMP_ROOT" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
    if [ -z "$EXTRACTED" ] || [ ! -f "$EXTRACTED/install.sh" ]; then
        echo "Error: Failed to extract archive from $TAR_URL" >&2
        exit 1
    fi
    bash "$EXTRACTED/install.sh" "$@"
    exit $?
fi

usage() {
    cat <<EOF
Usage: ./install.sh [--gnome | --kde | --all] [--skip-deps] [--no-polkit] [--uninstall]

Options:
  --gnome            Install/uninstall the GNOME Shell 45-48 extension
  --kde              Install/uninstall the KDE Plasma 6 Plasmoid
  --all              Target both GNOME and KDE
  --skip-deps        Do not automatically install globalprotect-openconnect (gpclient/gpauth)
  --no-polkit        Do not install the passwordless PolicyKit rule (/etc/polkit-1/rules.d/50-gp-vpn.rules)
  --install-polkit   Explicitly install the PolicyKit rule (now enabled by default)
  --uninstall        Remove the installed extension/Plasmoid (keeps profiles & keyring)

With no desktop flag, automatically detects GNOME vs KDE Plasma 6.
EOF
}

MODE=""
INSTALL_DEPS=1
INSTALL_POLKIT=1
UNINSTALL=0

for arg in "$@"; do
    case "$arg" in
        --gnome) MODE="gnome" ;;
        --kde)   MODE="kde" ;;
        --all)   MODE="all" ;;
        --skip-deps) INSTALL_DEPS=0 ;;
        --no-polkit) INSTALL_POLKIT=0 ;;
        --install-polkit) INSTALL_POLKIT=1 ;;
        --uninstall) UNINSTALL=1 ;;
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

# Run a command with sudo, supporting both interactive terminals and `curl | bash` via /dev/tty.
can_sudo() {
    if [ "${EUID:-$(id -u)}" -eq 0 ]; then
        return 0
    fi
    command -v sudo >/dev/null 2>&1 || return 1
    if sudo -n true 2>/dev/null; then
        return 0
    fi
    if [ -t 0 ] || (exec 3<>/dev/tty) 2>/dev/null; then
        return 0
    fi
    return 1
}

run_sudo() {
    if [ "${EUID:-$(id -u)}" -eq 0 ]; then
        "$@"
    elif [ -t 0 ] || sudo -n true 2>/dev/null; then
        sudo "$@"
    else
        sudo "$@" </dev/tty
    fi
}

install_gpclient_github_fallback() {
    local pkg_kind="$1" # rpm | deb
    local arch suffix
    arch="$(uname -m)"
    if [ "$pkg_kind" = "rpm" ]; then
        case "$arch" in
            x86_64|aarch64) suffix=".${arch}.rpm" ;;
            *) return 1 ;;
        esac
    else
        case "$arch" in
            x86_64)  suffix="_amd64.deb" ;;
            aarch64) suffix="_arm64.deb" ;;
            *) return 1 ;;
        esac
    fi

    local url
    url="$(curl -fsSL "https://api.github.com/repos/yuezk/GlobalProtect-openconnect/releases/latest" \
        | python3 -c "import sys,json; r=json.load(sys.stdin); s=sys.argv[1]; print(next((a['browser_download_url'] for a in r.get('assets',[]) if a['name'].startswith('globalprotect-openconnect') and a['name'].endswith(s)), ''))" "$suffix" 2>/dev/null || true)"
    [ -n "$url" ] || return 1

    local tmp_dir pkg_file
    tmp_dir="$(mktemp -d)"
    pkg_file="$tmp_dir/$(basename "$url")"
    echo "   Downloading $(basename "$url") from GitHub Releases..."
    if ! curl -fsSL "$url" -o "$pkg_file"; then
        rm -rf "$tmp_dir"
        return 1
    fi

    local rc=0
    if [ "$pkg_kind" = "rpm" ]; then
        run_sudo dnf install -y "$pkg_file" || rc=$?
    else
        run_sudo apt-get install -y "$pkg_file" || rc=$?
    fi
    rm -rf "$tmp_dir"
    return "$rc"
}

install_system_deps() {
    if command -v gpclient >/dev/null 2>&1 && command -v gpauth >/dev/null 2>&1; then
        echo "0. System dependency globalprotect-openconnect already installed ($(command -v gpclient))."
        return 0
    fi

    echo "0. Installing system dependency: yuezk/GlobalProtect-openconnect (gpclient + gpauth)..."
    if ! can_sudo; then
        echo "   Warning: sudo is unavailable in this non-interactive session; skipping globalprotect-openconnect install." >&2
        echo "   Install it manually with:" >&2
        echo "     Fedora: sudo dnf copr enable -y yuezk/globalprotect-openconnect && sudo dnf install -y globalprotect-openconnect" >&2
        echo "     Ubuntu: sudo add-apt-repository -y ppa:yuezk/globalprotect-openconnect && sudo apt install -y globalprotect-openconnect" >&2
        return 0
    fi

    if command -v dnf >/dev/null 2>&1; then
        if ! (run_sudo dnf copr enable -y yuezk/globalprotect-openconnect && run_sudo dnf install -y globalprotect-openconnect); then
            echo "   COPR install did not succeed; trying official GitHub Release RPM..."
            install_gpclient_github_fallback rpm || {
                echo "   Warning: Could not install globalprotect-openconnect automatically." >&2
            }
        fi
    elif command -v apt-get >/dev/null 2>&1; then
        local distro_id=""
        [ -r /etc/os-release ] && distro_id="$(. /etc/os-release && echo "${ID:-}")"
        if [ "$distro_id" = "ubuntu" ] && command -v add-apt-repository >/dev/null 2>&1; then
            if ! (run_sudo add-apt-repository -y ppa:yuezk/globalprotect-openconnect && run_sudo apt-get update && run_sudo apt-get install -y globalprotect-openconnect); then
                install_gpclient_github_fallback deb || {
                    echo "   Warning: Could not install globalprotect-openconnect automatically." >&2
                }
            fi
        else
            install_gpclient_github_fallback deb || {
                echo "   Warning: Could not install globalprotect-openconnect automatically." >&2
            }
        fi
    elif command -v pacman >/dev/null 2>&1; then
        run_sudo pacman -S --needed --noconfirm globalprotect-openconnect || {
            echo "   Warning: Could not install globalprotect-openconnect via pacman." >&2
        }
    else
        echo "   Warning: Unsupported package manager. Install globalprotect-openconnect from:" >&2
        echo "   https://github.com/yuezk/GlobalProtect-openconnect" >&2
    fi
}

install_polkit_rule() {
    local src="$REPO_DIR/shared/50-gp-vpn.rules"
    local dst="/etc/polkit-1/rules.d/50-gp-vpn.rules"
    if [ -r "$dst" ] && cmp -s "$src" "$dst"; then
        echo "PolicyKit rule already up to date ($dst)."
        return 0
    fi
    local gpbin
    gpbin="$(command -v gpclient 2>/dev/null || true)"
    if [ -n "$gpbin" ] && command -v pkexec >/dev/null 2>&1 && \
       timeout 2 pkexec --disable-internal-agent "$gpbin" --version >/dev/null 2>&1; then
        echo "PolicyKit rule already active for $gpbin."
        return 0
    fi

    echo ""
    echo "Installing PolicyKit rule for 1-click passwordless gpclient toggles ($dst)..."
    if ! can_sudo; then
        echo "   Warning: sudo is unavailable in this non-interactive session; skipping PolicyKit rule." >&2
        echo "   Install manually with: sudo install -m 644 \"$src\" \"$dst\"" >&2
        return 0
    fi

    if run_sudo install -m 644 "$src" "$dst"; then
        echo "Installed $dst"
    else
        echo "   Warning: Could not install $dst (pkexec will prompt for password on connect/disconnect)." >&2
    fi
}

uninstall_gnome() {
    local uuid="gp-vpn@asier"
    gnome-extensions disable "$uuid" 2>/dev/null || true
    gnome-extensions uninstall "$uuid" 2>/dev/null || rm -rf "$HOME/.local/share/gnome-shell/extensions/$uuid"
    echo "Uninstalled GNOME extension $uuid (saved profiles & keyring passwords kept)."
}

uninstall_kde() {
    local plugin="org.asier.gpvpn"
    if command -v kpackagetool6 >/dev/null 2>&1; then
        kpackagetool6 -t Plasma/Applet -r "$plugin" 2>/dev/null || true
    fi
    rm -rf "${XDG_DATA_HOME:-$HOME/.local/share}/gp-vpn-kde"
    echo "Uninstalled KDE Plasmoid $plugin (saved profiles & KWallet passwords kept)."
}

if [ "$UNINSTALL" -eq 1 ]; then
    case "$MODE" in
        gnome) uninstall_gnome ;;
        kde)   uninstall_kde ;;
        all)   uninstall_gnome; uninstall_kde ;;
    esac
    exit 0
fi

if [ "$INSTALL_DEPS" -eq 1 ]; then
    install_system_deps
fi

case "$MODE" in
    gnome) bash "$REPO_DIR/gnome/install.sh" ;;
    kde)   bash "$REPO_DIR/kde/install.sh" ;;
    all)
        bash "$REPO_DIR/gnome/install.sh"
        bash "$REPO_DIR/kde/install.sh"
        ;;
esac

if [ "$INSTALL_POLKIT" -eq 1 ]; then
    install_polkit_rule
fi
