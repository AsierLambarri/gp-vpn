# GlobalProtect VPN Panel GUI for GNOME Shell & KDE Plasma 6

A free, open-source top-bar & System Tray / Quick Settings GUI built on top of the open-source **`gpclient` / `gpauth`** CLI from [yuezk/GlobalProtect-openconnect](https://github.com/yuezk/GlobalProtect-openconnect), with **1-click SAML/SSO + [`google-auth`](https://github.com/AsierLambarri/google-auth) automatic 2FA**, **SSH keep-alive policy routing**, and **split-tunnel / clean disconnect** support so your Wi-Fi and active SSH terminals stay uninterrupted.

## Features

- **1-Click Panel & System Menu UI (GNOME Shell 45–48 & KDE Plasma 6):**
  - Live connection status icon (Disconnected / Connecting / Connected), assigned VPN IP, interface, uptime, and profile switcher.
  - **GNOME Shell:** Choose **Top Bar** or **Quick Settings** live from the menu or Preferences.
  - **KDE Plasma 6:** Native Breeze/Kirigami Plasmoid (`org.asier.gpvpn`)—works directly on the panel or inside the **System Tray**, adapting automatically to Breeze Dark, Breeze Light, and your KDE accent color.
  - **Zero persistent background Python processes:** Only `gpclient` itself runs while connected.
- **Seamless 1-Click SAML / SSO & CLI Login via `google-auth`:**
  - Automatically detects accounts in your encrypted [`google-auth`](https://github.com/AsierLambarri/google-auth) Secret Service vault (GNOME Keyring / KWallet 6).
  - **Auto-SAML (`saml_auto`):** Authenticates against standard HTML SAML2 portals (adAS SSO, Shibboleth, SimpleSAMLphp, etc.) with your saved username, encrypted password, and a live `google-auth` TOTP code (with fresh-window timing guard), piping the SAML cookie straight into `gpclient connect --cookie-on-stdin` — zero terminal windows, zero browser tabs, and zero confirmation dialogs.
  - **Interactive Browser SAML (`saml` & automatic fallback):** Runs unprivileged `gpauth --browser default` in your desktop session (pre-copying the fresh 2FA code to clipboard) and pipes the result to `gpclient --cookie-on-stdin`.
  - **CLI Password + 2FA (`cli`):** Supports separate 2FA prompts, password+OTP append mode, and clipboard mode.
- **Keep SSH Terminals & Connections Alive on Connect & Disconnect:**
  - **Full-Tunnel SSH Keep-Alive (enabled by default):** Uses Linux source-IP policy routing in `gp-vpnc-wrapper.sh` so already-open SSH/TCP connections remain on your Wi-Fi/LAN interface across both VPN connect and disconnect, while new connections route through the VPN tunnel.
  - **Split-Tunnel Mode:** Route only your specified VPN CIDR subnets (e.g. `10.0.0.0/8`, `172.16.0.0/12`) and routing-only split DNS domains (`~domain` via `systemd-resolved`) through `tun0`—leaving your default Wi-Fi/LAN route completely untouched so even non-VPN SSH sessions opened *while* connected never disconnect.
  - **Fast Clean Disconnect:** Explicitly reverts tunnel DNS and flushes `systemd-resolved` caches on disconnect so DNS never stalls.
- **Encrypted Credentials:** VPN passwords are stored in **GNOME Keyring** / **KWallet 6** (`org.freedesktop.secrets`), never in plaintext files, and connection logs automatically mask passwords, 2FA codes, and SAML cookies.

---

## Installation

### One-Line Install (Installs `globalprotect-openconnect`, Polkit rule, and GNOME/KDE UI)

```bash
curl -fsSL https://raw.githubusercontent.com/AsierLambarri/gp-vpn/main/install.sh | bash
```

By default, `install.sh` automatically:
1. Installs **`globalprotect-openconnect`** (`gpclient` + `gpauth`) via Fedora COPR, Ubuntu PPA, Arch `pacman`, or GitHub Releases RPM/DEB fallback if not already installed.
2. Installs the GNOME Shell extension or KDE Plasma 6 Plasmoid (auto-detected).
3. Installs [shared/50-gp-vpn.rules](shared/50-gp-vpn.rules) into `/etc/polkit-1/rules.d/` so active local `sudo`/`wheel` users can toggle `gpclient` in 1 click without repeated password prompts.

Useful flags:
```bash
# Force KDE Plasma 6 or GNOME:
./install.sh --kde
./install.sh --gnome

# Rootless install (skip system package install and/or Polkit rule):
./install.sh --skip-deps --no-polkit

# Uninstall (keeps saved profiles & keyring passwords intact):
./install.sh --uninstall
```

Or install from a local git clone:
```bash
git clone https://github.com/AsierLambarri/gp-vpn.git
cd gp-vpn
./install.sh
```

---

## Preventing Connection Drops When Toggling VPN

- **Full-Tunnel (default):** Keep **Keep existing SSH/TCP connections alive** enabled in your profile so SSH terminals open before connecting never drop on VPN ON or OFF.
- **Split-Tunnel (for zero drops on all non-VPN traffic even when opened during VPN):**
  1. Open the GlobalProtect VPN popup → **Profiles** → Edit your profile.
  2. Enable **Split-Tunneling** and add the internal IP ranges you actually access over VPN (e.g. `+ 10.0.0.0/8`, `+ 172.16.0.0/12`, or your university/company CIDR).
  3. Optionally add your internal **Split DNS Domains** (e.g. `corp.local company.com`).
  4. Keep **Clean DNS Teardown on Disconnect** enabled.

## Running Tests

```bash
python3 tests/test_gp_core.py
```

## License & Third-Party Attribution

- **`gp-vpn`:** [MIT License](LICENSE).
- **Third-party dependencies:** `gp-vpn` does not bundle or redistribute upstream source code or binaries—it invokes the free, open-source **[`yuezk/GlobalProtect-openconnect`](https://github.com/yuezk/GlobalProtect-openconnect)** CLI (`gpclient` and `gpauth`, licensed under **GPL-3.0**) and the system **`vpnc-script`** (**GPL-2.0-or-later**) as external processes. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the full dependency manifest, upstream license links, and trademark notice.
