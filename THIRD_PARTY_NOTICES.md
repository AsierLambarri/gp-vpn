# Third-Party Notices & Dependency Manifest

`gp-vpn` itself is original code licensed under the [MIT License](LICENSE).

This repository does **not** bundle, copy, or redistribute any source code or binaries from the projects listed below. At runtime, `gp-vpn` invokes externally installed command-line tools as separate processes, and `install.sh` installs system packages directly from their official upstream repositories.

## External Runtime Dependencies

| Component | Author / Maintainer | License | Repository / Source | How `gp-vpn` Uses It |
| --- | --- | --- | --- | --- |
| **GlobalProtect-openconnect** (`gpclient`, `gpauth`) | Yue (`yuezk`) and contributors | [GPL-3.0](https://github.com/yuezk/GlobalProtect-openconnect/blob/main/LICENSE) ([`gpclient`](https://github.com/yuezk/GlobalProtect-openconnect/blob/main/apps/gpclient/LICENSE), [`gpauth`](https://github.com/yuezk/GlobalProtect-openconnect/blob/main/apps/gpauth/LICENSE)) | https://github.com/yuezk/GlobalProtect-openconnect | Invoked as external CLI binaries (`gpclient connect`/`disconnect` and `gpauth`) for GlobalProtect tunnel management and optional interactive browser SAML authentication. |
| **OpenConnect** *(bundled inside `gpclient`)* | OpenConnect contributors | [LGPL-2.1](https://www.gnu.org/licenses/old-licenses/lgpl-2.1.html) | https://www.infradead.org/openconnect/ | Underlying VPN transport library used by `gpclient`. |
| **vpnc-scripts** (`vpnc-script`) | Maurice Massar, David Woodhouse, Daniel Lenski, and contributors | [GPL-2.0-or-later](https://gitlab.com/openconnect/vpnc-scripts/-/blob/master/vpnc-script) | https://gitlab.com/openconnect/vpnc-scripts | System routing/DNS script invoked by `shared/gp-vpnc-wrapper.sh` via `gpclient --script`. |
| **SecretStorage** (`secretstorage`) | Dmitry Shachnev | [BSD-3-Clause](https://github.com/mitya57/secretstorage/blob/master/LICENSE) | https://github.com/mitya57/secretstorage | Python D-Bus FreeDesktop Secret Service client (KWallet / GNOME Keyring) installed into the local KDE venv. |
| **PyQt6** / **PySide6** | Riverbank Computing / The Qt Company | [GPL-3.0](https://www.gnu.org/licenses/gpl-3.0.html) (PyQt6) / [LGPL-3.0](https://www.gnu.org/licenses/lgpl-3.0.html) (PySide6) | https://www.riverbankcomputing.com/software/pyqt/ · https://wiki.qt.io/Qt_for_Python | Qt6 bindings used by the optional KDE companion profile manager (`kde/helper/gp_helper_qt.py`). |

## Independence & Trademark Notice

- `gp-vpn` is an independent, community-built GUI wrapper and is **not** affiliated with, endorsed by, or sponsored by `yuezk/GlobalProtect-openconnect` or Palo Alto Networks, Inc.
- "GlobalProtect" is a trademark of Palo Alto Networks, Inc.
- `gp-vpn` uses only the free, open-source GPL-3.0 CLI components (`gpclient` and `gpauth`) from `yuezk/GlobalProtect-openconnect`; it does not interact with or include any commercial GP Connect GUI components.
