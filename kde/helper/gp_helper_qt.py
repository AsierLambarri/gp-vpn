#!/usr/bin/env python3
"""Native Qt6 (PyQt6/PySide6) Profile Manager & Log Viewer for GlobalProtect VPN (KDE Plasma 6)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_HELPER_DIR = Path(__file__).resolve().parent
_SHARED_DIR = _HELPER_DIR.parent / 'shared'
_REPO_SHARED = _HELPER_DIR.parent.parent / 'shared'
for _p in (_HELPER_DIR, _SHARED_DIR, _REPO_SHARED):
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import gp_core  # noqa: E402

try:
    from PyQt6 import QtCore, QtWidgets
except ImportError:
    from PySide6 import QtCore, QtWidgets

AUTH_MODES = ['saml_auto', 'saml', 'cli']
AUTH_MODE_LABELS = [
    'SAML / SSO Auto-Login (1-Click w/ google-auth)',
    'Browser SAML / SSO (Interactive)',
    'CLI Auto-fill (Username + Password + 2FA)',
]
OTP_MODES = ['prompt', 'append', 'clipboard']
OTP_MODE_LABELS = [
    'Auto-fill separate 2FA prompt',
    'Append 2FA code to password (password+code)',
    'Copy 2FA code to clipboard only',
]
OS_TYPES = ['Linux', 'Windows', 'Mac']


class GpQtWindow(QtWidgets.QMainWindow):
    def __init__(self, initial_tab: str = 'profiles'):
        super().__init__()
        self.setWindowTitle('GlobalProtect VPN Manager')
        self.resize(700, 680)

        self._config = gp_core.load_config()
        self._gauth_accounts = gp_core.list_google_auth_accounts(include_secrets=False)
        self._editing_id: str | None = None

        self._build_ui()
        if initial_tab == 'logs':
            self._tabs.setCurrentWidget(self._tab_logs)
            self._refresh_logs()
        elif not self._config['profiles']:
            self._open_editor(None)

    def _build_ui(self) -> None:
        self._tabs = QtWidgets.QTabWidget()
        self.setCentralWidget(self._tabs)

        self._tab_profiles = self._build_profiles_tab()
        self._tab_logs = self._build_logs_tab()

        self._tabs.addTab(self._tab_profiles, 'VPN Profiles')
        self._tabs.addTab(self._tab_logs, 'Connection Log')
        self._tabs.currentChanged.connect(lambda idx: self._refresh_logs() if self._tabs.widget(idx) is self._tab_logs else None)

    def _build_profiles_tab(self) -> QtWidgets.QWidget:
        self._stack = QtWidgets.QStackedWidget()

        # Page 0: Profile List
        list_w = QtWidgets.QWidget()
        list_lay = QtWidgets.QVBoxLayout(list_w)
        list_lay.setSpacing(10)

        banner = QtWidgets.QLabel(
            '<b>GlobalProtect VPN Profiles</b><br>'
            'Passwords are stored encrypted in KWallet / Secret Service. Link a google-auth account for automatic 1-click 2FA.'
        )
        banner.setWordWrap(True)
        banner.setStyleSheet('padding: 10px; border-radius: 8px; background: palette(alternate-base); border: 1px solid palette(mid);')
        list_lay.addWidget(banner)

        self._prof_list = QtWidgets.QListWidget()
        list_lay.addWidget(self._prof_list, 1)

        row_btns = QtWidgets.QHBoxLayout()
        add_btn = QtWidgets.QPushButton('Add Profile')
        add_btn.clicked.connect(lambda: self._open_editor(None))
        edit_btn = QtWidgets.QPushButton('Edit')
        edit_btn.clicked.connect(self._edit_selected)
        del_btn = QtWidgets.QPushButton('Delete')
        del_btn.clicked.connect(self._delete_selected)
        row_btns.addWidget(add_btn)
        row_btns.addWidget(edit_btn)
        row_btns.addWidget(del_btn)
        row_btns.addStretch(1)
        list_lay.addLayout(row_btns)

        # Page 1: Profile Editor (scrollable)
        ed_scroll = QtWidgets.QScrollArea()
        ed_scroll.setWidgetResizable(True)
        ed_w = QtWidgets.QWidget()
        ed_lay = QtWidgets.QVBoxLayout(ed_w)
        ed_lay.setSpacing(12)

        # Portal & Credentials
        g1 = QtWidgets.QGroupBox('Portal & Credentials')
        f1 = QtWidgets.QFormLayout(g1)
        self._f_name = QtWidgets.QLineEdit()
        self._f_name.setPlaceholderText('e.g. Work VPN')
        self._f_server = QtWidgets.QLineEdit()
        self._f_server.setPlaceholderText('e.g. vpn.company.com')
        self._f_user = QtWidgets.QLineEdit()
        self._f_pass = QtWidgets.QLineEdit()
        self._f_pass.setEchoMode(QtWidgets.QLineEdit.EchoMode.Password)
        self._f_pass.setPlaceholderText('Stored encrypted in KWallet / Secret Service')
        self._f_auth = QtWidgets.QComboBox()
        self._f_auth.addItems(AUTH_MODE_LABELS)
        f1.addRow('Profile Name:', self._f_name)
        f1.addRow('Portal Server:', self._f_server)
        f1.addRow('Username:', self._f_user)
        f1.addRow('Password:', self._f_pass)
        f1.addRow('Auth Method:', self._f_auth)
        ed_lay.addWidget(g1)

        # google-auth 2FA Integration
        g2 = QtWidgets.QGroupBox('Automatic 2FA (google-auth Integration)')
        f2 = QtWidgets.QFormLayout(g2)
        self._gauth_ids = [''] + [a['id'] for a in self._gauth_accounts]
        self._f_gauth = QtWidgets.QComboBox()
        self._f_gauth.addItems(['None (no automatic 2FA)'] + [a['label'] for a in self._gauth_accounts])
        self._f_otp_mode = QtWidgets.QComboBox()
        self._f_otp_mode.addItems(OTP_MODE_LABELS)
        self._f_otp_sep = QtWidgets.QLineEdit()
        self._f_otp_sep.setPlaceholderText('Optional separator for append mode (e.g. ,)')
        f2.addRow('google-auth Account:', self._f_gauth)
        f2.addRow('2FA Delivery Mode:', self._f_otp_mode)
        f2.addRow('Append Separator:', self._f_otp_sep)
        ed_lay.addWidget(g2)

        # Split-Tunnel & Clean Disconnect
        g3 = QtWidgets.QGroupBox('Keep Connections Alive (SSH Keep-Alive, Split-Tunnel & DNS)')
        f3 = QtWidgets.QFormLayout(g3)
        self._f_keep_existing = QtWidgets.QCheckBox(
            'Keep existing SSH/TCP connections alive in Full-Tunnel mode (source-IP policy routing)'
        )
        self._f_split = QtWidgets.QCheckBox('Enable Split-Tunneling (route only selected subnets through VPN)')
        self._f_subnets = QtWidgets.QLineEdit()
        self._f_subnets.setPlaceholderText('e.g. 10.0.0.0/8, 172.16.0.0/12')

        presets = QtWidgets.QHBoxLayout()
        for cidr in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'):
            b = QtWidgets.QPushButton(f'+ {cidr}')
            b.clicked.connect(lambda _c=False, net=cidr: self._append_subnet(net))
            presets.addWidget(b)
        presets.addStretch(1)

        self._f_domains = QtWidgets.QLineEdit()
        self._f_domains.setPlaceholderText('Optional split DNS domains (e.g. corp.local company.com)')
        self._f_clean_dns = QtWidgets.QCheckBox('Clean DNS teardown on disconnect (revert tunnel DNS + flush cache)')
        f3.addRow(self._f_keep_existing)
        f3.addRow(self._f_split)
        f3.addRow('VPN Subnets (CIDR):', self._f_subnets)
        f3.addRow('Presets:', presets)
        f3.addRow('Split DNS Domains:', self._f_domains)
        f3.addRow(self._f_clean_dns)
        ed_lay.addWidget(g3)

        # Advanced
        g4 = QtWidgets.QGroupBox('Advanced gpclient Options')
        f4 = QtWidgets.QFormLayout(g4)
        self._f_gateway = QtWidgets.QLineEdit()
        self._f_gateway.setPlaceholderText('Leave blank for automatic gateway')
        self._f_auto_gw = QtWidgets.QCheckBox('Auto-select gateway (--auto-gateway)')
        self._f_cookie = QtWidgets.QCheckBox('Cache portal cookie (--cookie-cache)')
        self._f_hip = QtWidgets.QCheckBox('Enable HIP report (--hip)')
        self._f_nodtls = QtWidgets.QCheckBox('Disable DTLS/ESP (--no-dtls)')
        self._f_tls = QtWidgets.QCheckBox('Ignore TLS errors (--ignore-tls-errors)')
        self._f_os = QtWidgets.QComboBox()
        self._f_os.addItems(OS_TYPES)
        f4.addRow('Gateway:', self._f_gateway)
        f4.addRow(self._f_auto_gw)
        f4.addRow(self._f_cookie)
        f4.addRow(self._f_hip)
        f4.addRow(self._f_nodtls)
        f4.addRow(self._f_tls)
        f4.addRow('Reported OS:', self._f_os)
        ed_lay.addWidget(g4)

        ed_btns = QtWidgets.QHBoxLayout()
        ed_btns.addStretch(1)
        cancel_btn = QtWidgets.QPushButton('Cancel')
        cancel_btn.clicked.connect(lambda: self._stack.setCurrentIndex(0))
        save_btn = QtWidgets.QPushButton('Save Profile')
        save_btn.clicked.connect(self._on_save_profile)
        ed_btns.addWidget(cancel_btn)
        ed_btns.addWidget(save_btn)
        ed_lay.addLayout(ed_btns)
        ed_scroll.setWidget(ed_w)

        self._stack.addWidget(list_w)
        self._stack.addWidget(ed_scroll)
        self._refresh_list()
        return self._stack

    def _append_subnet(self, cidr: str) -> None:
        cur = self._f_subnets.text().strip()
        items = [x.strip() for x in cur.split(',') if x.strip()]
        if cidr not in items:
            items.append(cidr)
            self._f_subnets.setText(', '.join(items))
        self._f_split.setChecked(True)

    def _refresh_list(self) -> None:
        self._config = gp_core.load_config()
        self._prof_list.clear()
        gauth_map = {a['id']: a['label'] for a in self._gauth_accounts}
        for prof in self._config['profiles']:
            parts = [prof['server']]
            if prof.get('splitTunnel') and prof.get('splitSubnets'):
                parts.append(f"Split-Tunnel ({len(prof['splitSubnets'])})")
            if prof.get('googleAuthAccountId') in gauth_map:
                parts.append(f"2FA: {gauth_map[prof['googleAuthAccountId']]}")
            self._prof_list.addItem(f"{prof['name']}  —  {' · '.join(parts)}")

    def _edit_selected(self) -> None:
        idx = self._prof_list.currentRow()
        if 0 <= idx < len(self._config['profiles']):
            self._open_editor(self._config['profiles'][idx])

    def _delete_selected(self) -> None:
        idx = self._prof_list.currentRow()
        if not (0 <= idx < len(self._config['profiles'])):
            return
        prof = self._config['profiles'][idx]
        res = QtWidgets.QMessageBox.question(
            self,
            f"Delete '{prof['name']}'?",
            'This removes the VPN profile and its saved password from KWallet / Secret Service.',
        )
        if res == QtWidgets.QMessageBox.StandardButton.Yes:
            cfg = gp_core.load_config()
            cfg['profiles'] = [p for p in cfg['profiles'] if p['id'] != prof['id']]
            gp_core.delete_profile_password(prof['id'])
            gp_core.save_config(cfg, touch=True)
            self._refresh_list()
            self.statusBar().showMessage(f"Deleted '{prof['name']}'", 3500)

    def _open_editor(self, profile: dict | None) -> None:
        self._editing_id = profile['id'] if profile else None
        p = profile or {}
        self._f_name.setText(p.get('name', ''))
        self._f_server.setText(p.get('server', ''))
        self._f_user.setText(p.get('username', ''))
        self._f_pass.setText(gp_core.get_profile_password(p['id']) if profile else '')

        self._f_auth.setCurrentIndex(AUTH_MODES.index(p.get('authMode', 'saml_auto')) if p.get('authMode') in AUTH_MODES else 0)
        gid = p.get('googleAuthAccountId', '')
        self._f_gauth.setCurrentIndex(self._gauth_ids.index(gid) if gid in self._gauth_ids else 0)
        om = p.get('otpMode', 'prompt')
        self._f_otp_mode.setCurrentIndex(OTP_MODES.index(om) if om in OTP_MODES else 0)
        self._f_otp_sep.setText(p.get('otpSeparator', ''))

        self._f_keep_existing.setChecked(bool(p.get('keepExistingConnections', True)))
        self._f_split.setChecked(bool(p.get('splitTunnel', False)))
        self._f_subnets.setText(', '.join(p.get('splitSubnets', [])))
        self._f_domains.setText(' '.join(p.get('splitDomains', [])))
        self._f_clean_dns.setChecked(bool(p.get('cleanDnsTeardown', True)))

        self._f_gateway.setText(p.get('gateway', ''))
        self._f_auto_gw.setChecked(bool(p.get('autoGateway', True)))
        self._f_cookie.setChecked(bool(p.get('cookieCache', True)))
        self._f_hip.setChecked(bool(p.get('hip', False)))
        self._f_nodtls.setChecked(bool(p.get('noDtls', False)))
        self._f_tls.setChecked(bool(p.get('ignoreTlsErrors', False)))
        os_t = p.get('osType', 'Linux')
        self._f_os.setCurrentIndex(OS_TYPES.index(os_t) if os_t in OS_TYPES else 0)

        self._stack.setCurrentIndex(1)

    def _on_save_profile(self) -> None:
        raw = {
            'id': self._editing_id,
            'name': self._f_name.text(),
            'server': self._f_server.text(),
            'username': self._f_user.text(),
            'authMode': AUTH_MODES[self._f_auth.currentIndex()],
            'googleAuthAccountId': self._gauth_ids[self._f_gauth.currentIndex()],
            'otpMode': OTP_MODES[self._f_otp_mode.currentIndex()],
            'otpSeparator': self._f_otp_sep.text(),
            'keepExistingConnections': self._f_keep_existing.isChecked(),
            'splitTunnel': self._f_split.isChecked(),
            'splitSubnets': self._f_subnets.text(),
            'splitDomains': self._f_domains.text(),
            'cleanDnsTeardown': self._f_clean_dns.isChecked(),
            'gateway': self._f_gateway.text(),
            'autoGateway': self._f_auto_gw.isChecked(),
            'cookieCache': self._f_cookie.isChecked(),
            'hip': self._f_hip.isChecked(),
            'noDtls': self._f_nodtls.isChecked(),
            'ignoreTlsErrors': self._f_tls.isChecked(),
            'osType': OS_TYPES[self._f_os.currentIndex()],
        }
        try:
            prof = gp_core.normalize_profile(raw)
        except Exception as exc:
            QtWidgets.QMessageBox.warning(self, 'Invalid Profile', str(exc))
            return

        cfg = gp_core.load_config()
        if self._editing_id:
            cfg['profiles'] = [prof if p['id'] == self._editing_id else p for p in cfg['profiles']]
        else:
            cfg['profiles'].append(prof)
            if not cfg.get('activeProfileId'):
                cfg['activeProfileId'] = prof['id']

        try:
            gp_core.set_profile_password(prof['id'], prof['name'], self._f_pass.text())
            gp_core.save_config(cfg, touch=True)
            self._refresh_list()
            self._stack.setCurrentIndex(0)
            self.statusBar().showMessage(f"Saved profile '{prof['name']}'", 4000)
        except Exception as exc:
            QtWidgets.QMessageBox.critical(self, 'Secret Service Error', str(exc))

    def _build_logs_tab(self) -> QtWidgets.QWidget:
        w = QtWidgets.QWidget()
        lay = QtWidgets.QVBoxLayout(w)
        top = QtWidgets.QHBoxLayout()
        top.addWidget(QtWidgets.QLabel('Sanitized output from last gpclient connection (passwords & 2FA codes masked):'), 1)
        ref = QtWidgets.QPushButton('Refresh')
        ref.clicked.connect(self._refresh_logs)
        top.addWidget(ref)
        lay.addLayout(top)

        self._log_view = QtWidgets.QPlainTextEdit()
        self._log_view.setReadOnly(True)
        lay.addWidget(self._log_view, 1)
        return w

    def _refresh_logs(self) -> None:
        self._log_view.setPlainText(gp_core.read_last_log() or '(No connection logs yet.)')


def main() -> int:
    parser = argparse.ArgumentParser(description='GlobalProtect VPN KDE Manager')
    parser.add_argument('--tab', choices=['profiles', 'logs'], default='profiles')
    args, qt_args = parser.parse_known_args()

    app = QtWidgets.QApplication([sys.argv[0], *qt_args])
    app.setApplicationName('GlobalProtect VPN Manager')
    win = GpQtWindow(initial_tab=args.tab)
    win.show()
    return app.exec()


if __name__ == '__main__':
    raise SystemExit(main())
