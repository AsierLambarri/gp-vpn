# GlobalProtect VPN Panel GUI for GNOME Shell & KDE Plasma 6

A free, open-source top-bar & System Tray / Quick Settings GUI built on top of the open-source **`gpclient`** CLI from [yuezk/GlobalProtect-openconnect](https://github.com/yuezk/GlobalProtect-openconnect), with automatic **2FA integration with [`google-auth`](https://github.com/AsierLambarri/google-auth)** and **split-tunnel / clean disconnect** support so your Wi-Fi and active non-VPN connections stay uninterrupted.

## Features

- **1-Click Panel & System Menu UI (GNOME Shell 45–48 & KDE Plasma 6):**
  - Live connection status icon (Disconnected / Connecting / Connected), assigned VPN IP, interface, uptime, and profile switcher.
  - **GNOME Shell:** Choose **Top Bar** or **Quick Settings** live from the menu or Preferences.
  - **KDE Plasma 6:** Native Breeze/Kirigami Plasmoid (`org.asier.gpvpn`)—works directly on the panel or inside the **System Tray**, adapting automatically to Breeze Dark, Breeze Light, and your KDE accent color.
  - **Zero persistent background Python processes:** Only `gpclient` itself runs while connected.
- **Hands-Free 2FA via `google-auth`:**
  - Automatically detects accounts in your encrypted [`google-auth`](https://github.com/AsierLambarri/google-auth) Secret Service vault (GNOME Keyring / KWallet 6).
  - Link any `google-auth` account to a VPN profile: when you click **Connect**, your saved password + a fresh 6/8-digit TOTP code are fed automatically to `gpclient` (with a fresh-window timing guard so a code never expires mid-handshake).
  - Supports **separate 2FA CLI prompts**, **password+OTP append mode** (with optional separator), and **Browser SAML/SSO** (auto-copies the fresh 2FA code to clipboard + supports `--cookie-cache`).
- **Keep Non-VPN Connections Alive on Connect & Disconnect:**
  - **Split-Tunnel Mode (`gp-vpnc-wrapper.sh`):** Route only your specified VPN CIDR subnets (e.g. `10.0.0.0/8`, `172.16.0.0/12`) and optional corporate DNS domains through `tun0`—leaving your default Wi-Fi/LAN route completely untouched so browser tabs, video calls, and SSH never reset when toggling the VPN.
  - **Clean DNS Teardown:** Explicitly reverts tunnel DNS and flushes `systemd-resolved` caches on disconnect so DNS never stalls.
- **Encrypted Credentials:** VPN passwords are stored in **GNOME Keyring** / **KWallet 6** (`org.freedesktop.secrets`), never in plaintext files, and connection logs automatically mask passwords and 2FA codes.

---

## Prerequisites

Install the free, open-source `gpclient` CLI from [yuezk/GlobalProtect-openconnect](https://github.com/yuezk/GlobalProtect-openconnect):
- **Ubuntu:** `sudo add-apt-repository ppa:yuezk/globalprotect-openconnect && sudo apt install globalprotect-openconnect`
- **Fedora:** Enable the COPR repo (`sudo dnf copr enable yuezk/globalprotect-openconnect && sudo dnf install globalprotect-openconnect`)

## Installation

### One-Line Install (Auto-detects GNOME vs KDE Plasma 6)

```bash
curl -fsSL https://raw.githubusercontent.com/AsierLambarri/gp-vpn/main/install.sh | bash
```

Pass flags to target a specific desktop, enable passwordless Polkit, or uninstall:
```bash
# Force KDE Plasma 6 or GNOME:
curl -fsSL https://raw.githubusercontent.com/AsierLambarri/gp-vpn/main/install.sh | bash -s -- --kde
curl -fsSL https://raw.githubusercontent.com/AsierLambarri/gp-vpn/main/install.sh | bash -s -- --gnome

# Install with optional 1-click passwordless PolicyKit rule (prompts for sudo):
curl -fsSL https://raw.githubusercontent.com/AsierLambarri/gp-vpn/main/install.sh | bash -s -- --install-polkit

# Uninstall (keeps saved profiles & keyring passwords intact):
curl -fsSL https://raw.githubusercontent.com/AsierLambarri/gp-vpn/main/install.sh | bash -s -- --uninstall
```

Or install from a local git clone:
```bash
git clone https://github.com/AsierLambarri/gp-vpn.git
cd gp-vpn
./install.sh
```

### Optional: Passwordless 1-Click Connect/Disconnect (PolicyKit)
By default, `pkexec` shows your native GNOME/KDE administrator password prompt when starting or stopping `gpclient`. If you want true 1-click toggling without entering your root password every time, pass `--install-polkit`:
```bash
./install.sh --install-polkit
```
This installs [shared/50-gp-vpn.rules](shared/50-gp-vpn.rules) into `/etc/polkit-1/rules.d/` allowing active local `sudo`/`wheel` users to invoke `/usr/bin/gpclient` via `pkexec`.

---

## Preventing Connection Drops When Disconnecting

1. Open the GlobalProtect VPN popup → **Profiles** → Edit your profile.
2. Enable **Split-Tunneling** and add the internal IP ranges you actually access over VPN (click the quick presets `+ 10.0.0.0/8` / `+ 172.16.0.0/12`, or add your specific corporate subnets).
3. Optionally add your internal **Split DNS Domains** (e.g. `corp.local company.com`).
4. Keep **Clean DNS Teardown on Disconnect** enabled.

Now your Wi-Fi default route is never replaced, so disconnecting the VPN won't interrupt any non-VPN connections.

## Running Tests

```bash
python3 tests/test_gp_core.py
```

## License

[MIT](LICENSE)
