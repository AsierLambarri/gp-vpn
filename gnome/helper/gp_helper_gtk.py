#!/usr/bin/env python3
"""Native GTK4 + Libadwaita Profile Manager & Log Viewer for GlobalProtect VPN (GNOME)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import gi

gi.require_version('Gtk', '4.0')
gi.require_version('Adw', '1')

from gi.repository import Adw, Gio, GLib, Gtk

_HELPER_DIR = Path(__file__).resolve().parent
_REPO_SHARED = _HELPER_DIR.parent.parent / 'shared'
for _p in (_HELPER_DIR, _REPO_SHARED):
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import gp_core  # noqa: E402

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


class GpHelperWindow(Adw.ApplicationWindow):
    def __init__(self, app: Adw.Application, initial_tab: str = 'profiles'):
        super().__init__(application=app, title='GlobalProtect VPN Manager')
        self.set_default_size(680, 680)

        self._config = gp_core.load_config()
        self._gauth_accounts = gp_core.list_google_auth_accounts(include_secrets=False)
        self._editing_id: str | None = None

        self._build_ui()
        if initial_tab == 'logs':
            self._stack.set_visible_child_name('logs')
            self._refresh_logs()
        elif not self._config['profiles']:
            self._open_editor(None)

    def _build_ui(self) -> None:
        self._toast_overlay = Adw.ToastOverlay()
        self.set_content(self._toast_overlay)

        toolbar = Adw.ToolbarView()
        self._toast_overlay.set_child(toolbar)

        header = Adw.HeaderBar()
        self._stack = Adw.ViewStack()
        switcher = Adw.ViewSwitcher(stack=self._stack, policy=Adw.ViewSwitcherPolicy.WIDE)
        header.set_title_widget(switcher)
        toolbar.add_top_bar(header)

        self._profiles_page = self._build_profiles_page()
        self._logs_page = self._build_logs_page()

        self._stack.add_titled_with_icon(self._profiles_page, 'profiles', 'VPN Profiles', 'network-vpn-symbolic')
        self._stack.add_titled_with_icon(self._logs_page, 'logs', 'Connection Log', 'utilities-terminal-symbolic')
        self._stack.connect('notify::visible-child-name', self._on_tab_changed)

        toolbar.set_content(self._stack)

    def _toast(self, msg: str) -> None:
        self._toast_overlay.add_toast(Adw.Toast(title=msg, timeout=4))

    def _on_tab_changed(self, stack, _pspec) -> None:
        if stack.get_visible_child_name() == 'logs':
            self._refresh_logs()

    # ------------------------------------------------------------------
    # Profiles List & Editor
    # ------------------------------------------------------------------

    def _build_profiles_page(self) -> Gtk.Widget:
        self._prof_stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.SLIDE_LEFT_RIGHT)

        # View A: Profile List
        list_scroll = Gtk.ScrolledWindow(vexpand=True, hexpand=True)
        list_clamp = Adw.Clamp(maximum_size=620, margin_top=14, margin_bottom=16, margin_start=16, margin_end=16)
        list_scroll.set_child(list_clamp)
        list_root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        list_clamp.set_child(list_root)

        group = Adw.PreferencesGroup(
            title='GlobalProtect VPN Profiles',
            description='Passwords are stored encrypted in GNOME Keyring. Link a google-auth account for automatic 1-click 2FA.',
        )
        add_btn = Gtk.Button(label='Add Profile', valign=Gtk.Align.CENTER)
        add_btn.add_css_class('suggested-action')
        add_btn.connect('clicked', lambda _b: self._open_editor(None))
        group.set_header_suffix(add_btn)

        self._prof_list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        self._prof_list.add_css_class('boxed-list')
        group.add(self._prof_list)
        list_root.append(group)

        self._empty_lbl = Gtk.Label(label='No VPN profiles yet. Click "Add Profile" to set up your portal.', visible=False)
        self._empty_lbl.add_css_class('dim-label')
        list_root.append(self._empty_lbl)

        # View B: Profile Editor
        ed_scroll = Gtk.ScrolledWindow(vexpand=True, hexpand=True)
        ed_clamp = Adw.Clamp(maximum_size=620, margin_top=14, margin_bottom=18, margin_start=16, margin_end=16)
        ed_scroll.set_child(ed_clamp)
        ed_root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        ed_clamp.set_child(ed_root)

        # Connection group
        conn_grp = Adw.PreferencesGroup(title='Portal &amp; Credentials')
        self._f_name = Adw.EntryRow(title='Profile Name (e.g. Work VPN)')
        self._f_server = Adw.EntryRow(title='Portal Server (e.g. vpn.company.com)')
        self._f_user = Adw.EntryRow(title='Username')
        self._f_pass = Adw.PasswordEntryRow(title='Password (stored encrypted in Keyring)')
        self._f_auth = Adw.ComboRow(title='Authentication Method', model=Gtk.StringList.new(AUTH_MODE_LABELS))
        for r in (self._f_name, self._f_server, self._f_user, self._f_pass, self._f_auth):
            conn_grp.add(r)
        ed_root.append(conn_grp)

        # google-auth 2FA group
        gauth_grp = Adw.PreferencesGroup(
            title='Automatic 2FA (google-auth Integration)',
            description=(
                'Detected accounts from your google-auth extension vault.'
                if self._gauth_accounts
                else 'No accounts found in google-auth vault yet — add your VPN 2FA to google-auth to enable automatic codes.'
            ),
        )
        gauth_labels = ['None (no automatic 2FA)'] + [a['label'] for a in self._gauth_accounts]
        self._gauth_ids = [''] + [a['id'] for a in self._gauth_accounts]
        self._f_gauth = Adw.ComboRow(title='google-auth Account', model=Gtk.StringList.new(gauth_labels))
        self._f_otp_mode = Adw.ComboRow(title='2FA Delivery Mode', model=Gtk.StringList.new(OTP_MODE_LABELS))
        self._f_otp_sep = Adw.EntryRow(title='Append Separator (optional, e.g. "," or leave blank)')
        gauth_grp.add(self._f_gauth)
        gauth_grp.add(self._f_otp_mode)
        gauth_grp.add(self._f_otp_sep)
        ed_root.append(gauth_grp)

        # Split-Tunnel & Clean Disconnect group
        net_grp = Adw.PreferencesGroup(
            title='Keep Connections Alive (SSH Keep-Alive, Split-Tunnel &amp; DNS)',
            description='Keep existing SSH/TCP sessions alive in Full-Tunnel mode, or enable Split-Tunnel so non-VPN connections never touch the tunnel.',
        )
        self._f_keep_existing = Adw.SwitchRow(
            title='Keep Existing Connections Alive (Full-Tunnel)',
            subtitle='Preserve already-open SSH/TCP sockets across VPN connect & disconnect via policy routing',
        )
        self._f_split = Adw.SwitchRow(
            title='Enable Split-Tunneling',
            subtitle='Keep your default Wi-Fi/LAN route untouched (route only listed subnets)',
        )
        self._f_subnets = Adw.EntryRow(title='VPN Subnets (CIDR, comma-separated, e.g. 10.0.0.0/8)')

        presets_row = Adw.ActionRow(title='Quick Subnet Presets', subtitle='Add common corporate private IP ranges')
        presets_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6, valign=Gtk.Align.CENTER)
        for cidr in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'):
            btn = Gtk.Button(label=f'+ {cidr}')
            btn.connect('clicked', lambda _b, c=cidr: self._append_subnet(c))
            presets_box.append(btn)
        presets_row.add_suffix(presets_box)

        self._f_domains = Adw.EntryRow(title='Split DNS Domains (optional, e.g. corp.local company.com)')
        self._f_clean_dns = Adw.SwitchRow(
            title='Clean DNS Teardown on Disconnect',
            subtitle='Immediately revert tunnel DNS and flush systemd-resolved cache',
        )
        for r in (self._f_keep_existing, self._f_split, self._f_subnets, presets_row, self._f_domains, self._f_clean_dns):
            net_grp.add(r)
        ed_root.append(net_grp)

        # Advanced group
        adv_grp = Adw.PreferencesGroup()
        adv_exp = Adw.ExpanderRow(title='Advanced gpclient Options')
        self._f_gateway = Adw.EntryRow(title='Specific Gateway (leave blank for auto)')
        self._f_auto_gw = Adw.SwitchRow(title='Auto-select Gateway (--auto-gateway)')
        self._f_cookie = Adw.SwitchRow(title='Cache Portal Cookie (--cookie-cache)')
        self._f_hip = Adw.SwitchRow(title='Enable HIP Report (--hip)')
        self._f_nodtls = Adw.SwitchRow(title='Disable DTLS/ESP (--no-dtls)')
        self._f_tls = Adw.SwitchRow(title='Ignore TLS Errors (--ignore-tls-errors)')
        self._f_os = Adw.ComboRow(title='Reported OS (--os)', model=Gtk.StringList.new(OS_TYPES))
        for r in (self._f_gateway, self._f_auto_gw, self._f_cookie, self._f_hip, self._f_nodtls, self._f_tls, self._f_os):
            adv_exp.add_row(r)
        adv_grp.add(adv_exp)
        ed_root.append(adv_grp)

        btn_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8, halign=Gtk.Align.END)
        cancel_btn = Gtk.Button(label='Cancel')
        cancel_btn.connect('clicked', lambda _b: self._prof_stack.set_visible_child_name('list'))
        save_btn = Gtk.Button(label='Save Profile')
        save_btn.add_css_class('suggested-action')
        save_btn.add_css_class('pill')
        save_btn.connect('clicked', self._on_save_profile)
        btn_row.append(cancel_btn)
        btn_row.append(save_btn)
        ed_root.append(btn_row)

        self._prof_stack.add_named(list_scroll, 'list')
        self._prof_stack.add_named(ed_scroll, 'edit')
        self._refresh_profile_list()
        return self._prof_stack

    def _append_subnet(self, cidr: str) -> None:
        cur = self._f_subnets.get_text().strip()
        existing = [x.strip() for x in cur.split(',') if x.strip()]
        if cidr not in existing:
            existing.append(cidr)
            self._f_subnets.set_text(', '.join(existing))
        self._f_split.set_active(True)

    def _refresh_profile_list(self) -> None:
        self._config = gp_core.load_config()
        while True:
            row = self._prof_list.get_first_child()
            if row is None:
                break
            self._prof_list.remove(row)

        profiles = self._config['profiles']
        self._prof_list.set_visible(len(profiles) > 0)
        self._empty_lbl.set_visible(len(profiles) == 0)

        gauth_map = {a['id']: a['label'] for a in self._gauth_accounts}
        for prof in profiles:
            parts = [prof['server']]
            if prof.get('splitTunnel') and prof.get('splitSubnets'):
                parts.append(f"Split-Tunnel ({len(prof['splitSubnets'])})")
            if prof.get('googleAuthAccountId') in gauth_map:
                parts.append(f"2FA: {gauth_map[prof['googleAuthAccountId']]}")
            row = Adw.ActionRow(title=prof['name'], subtitle=' · '.join(parts))

            controls = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4, valign=Gtk.Align.CENTER)
            edit_btn = Gtk.Button(icon_name='document-edit-symbolic', tooltip_text='Edit')
            edit_btn.add_css_class('flat')
            edit_btn.connect('clicked', lambda _b, p=prof: self._open_editor(p))

            del_btn = Gtk.Button(icon_name='user-trash-symbolic', tooltip_text='Delete')
            del_btn.add_css_class('flat')
            del_btn.add_css_class('destructive-action')
            del_btn.connect('clicked', lambda _b, p=prof: self._delete_profile(p))

            controls.append(edit_btn)
            controls.append(del_btn)
            row.add_suffix(controls)
            self._prof_list.append(row)

    def _open_editor(self, profile: dict | None) -> None:
        self._editing_id = profile['id'] if profile else None
        p = profile or {}
        self._f_name.set_text(p.get('name', ''))
        self._f_server.set_text(p.get('server', ''))
        self._f_user.set_text(p.get('username', ''))
        self._f_pass.set_text(gp_core.get_profile_password(p['id']) if profile else '')

        self._f_auth.set_selected(AUTH_MODES.index(p.get('authMode', 'saml_auto')) if p.get('authMode') in AUTH_MODES else 0)
        gid = p.get('googleAuthAccountId', '')
        self._f_gauth.set_selected(self._gauth_ids.index(gid) if gid in self._gauth_ids else 0)
        om = p.get('otpMode', 'prompt')
        self._f_otp_mode.set_selected(OTP_MODES.index(om) if om in OTP_MODES else 0)
        self._f_otp_sep.set_text(p.get('otpSeparator', ''))

        self._f_keep_existing.set_active(bool(p.get('keepExistingConnections', True)))
        self._f_split.set_active(bool(p.get('splitTunnel', False)))
        self._f_subnets.set_text(', '.join(p.get('splitSubnets', [])))
        self._f_domains.set_text(' '.join(p.get('splitDomains', [])))
        self._f_clean_dns.set_active(bool(p.get('cleanDnsTeardown', True)))

        self._f_gateway.set_text(p.get('gateway', ''))
        self._f_auto_gw.set_active(bool(p.get('autoGateway', True)))
        self._f_cookie.set_active(bool(p.get('cookieCache', True)))
        self._f_hip.set_active(bool(p.get('hip', False)))
        self._f_nodtls.set_active(bool(p.get('noDtls', False)))
        self._f_tls.set_active(bool(p.get('ignoreTlsErrors', False)))
        os_t = p.get('osType', 'Linux')
        self._f_os.set_selected(OS_TYPES.index(os_t) if os_t in OS_TYPES else 0)

        self._prof_stack.set_visible_child_name('edit')

    def _on_save_profile(self, _btn) -> None:
        raw = {
            'id': self._editing_id,
            'name': self._f_name.get_text(),
            'server': self._f_server.get_text(),
            'username': self._f_user.get_text(),
            'authMode': AUTH_MODES[self._f_auth.get_selected()],
            'googleAuthAccountId': self._gauth_ids[self._f_gauth.get_selected()],
            'otpMode': OTP_MODES[self._f_otp_mode.get_selected()],
            'otpSeparator': self._f_otp_sep.get_text(),
            'keepExistingConnections': self._f_keep_existing.get_active(),
            'splitTunnel': self._f_split.get_active(),
            'splitSubnets': self._f_subnets.get_text(),
            'splitDomains': self._f_domains.get_text(),
            'cleanDnsTeardown': self._f_clean_dns.get_active(),
            'gateway': self._f_gateway.get_text(),
            'autoGateway': self._f_auto_gw.get_active(),
            'cookieCache': self._f_cookie.get_active(),
            'hip': self._f_hip.get_active(),
            'noDtls': self._f_nodtls.get_active(),
            'ignoreTlsErrors': self._f_tls.get_active(),
            'osType': OS_TYPES[self._f_os.get_selected()],
        }
        try:
            prof = gp_core.normalize_profile(raw)
        except Exception as exc:
            self._toast(str(exc))
            return

        cfg = gp_core.load_config()
        if self._editing_id:
            cfg['profiles'] = [prof if p['id'] == self._editing_id else p for p in cfg['profiles']]
        else:
            cfg['profiles'].append(prof)
            if not cfg.get('activeProfileId'):
                cfg['activeProfileId'] = prof['id']

        try:
            gp_core.set_profile_password(prof['id'], prof['name'], self._f_pass.get_text())
            gp_core.save_config(cfg, touch=True)
            self._refresh_profile_list()
            self._prof_stack.set_visible_child_name('list')
            self._toast(f"Saved profile '{prof['name']}'")
        except Exception as exc:
            self._toast(f'Failed to save: {exc}')

    def _delete_profile(self, prof: dict) -> None:
        dlg = Adw.MessageDialog(
            transient_for=self,
            heading=f"Delete '{prof['name']}'?",
            body='This removes the VPN profile and its saved password from GNOME Keyring.',
        )
        dlg.add_response('cancel', 'Cancel')
        dlg.add_response('delete', 'Delete')
        dlg.set_response_appearance('delete', Adw.ResponseAppearance.DESTRUCTIVE)

        def on_resp(_d, resp):
            if resp == 'delete':
                cfg = gp_core.load_config()
                cfg['profiles'] = [p for p in cfg['profiles'] if p['id'] != prof['id']]
                gp_core.delete_profile_password(prof['id'])
                gp_core.save_config(cfg, touch=True)
                self._refresh_profile_list()
                self._toast(f"Deleted '{prof['name']}'")

        dlg.connect('response', on_resp)
        dlg.present()

    # ------------------------------------------------------------------
    # Logs Tab
    # ------------------------------------------------------------------

    def _build_logs_page(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin_top=12, margin_bottom=12, margin_start=14, margin_end=14)
        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        top.append(Gtk.Label(label='Sanitized output from last gpclient connection (passwords & 2FA codes masked):', xalign=0, hexpand=True))
        ref = Gtk.Button(label='Refresh')
        ref.connect('clicked', lambda _b: self._refresh_logs())
        top.append(ref)
        box.append(top)

        scroll = Gtk.ScrolledWindow(vexpand=True, hexpand=True)
        self._log_view = Gtk.TextView(editable=False, monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR)
        scroll.set_child(self._log_view)
        box.append(scroll)
        return box

    def _refresh_logs(self) -> None:
        text = gp_core.read_last_log() or '(No connection logs yet.)'
        self._log_view.get_buffer().set_text(text)


class GpHelperApp(Adw.Application):
    def __init__(self, initial_tab: str):
        super().__init__(
            application_id='org.asier.gpvpn.helper',
            flags=Gio.ApplicationFlags.NON_UNIQUE,
        )
        self._tab = initial_tab

    def do_activate(self) -> None:
        win = self.props.active_window
        if not win:
            win = GpHelperWindow(self, initial_tab=self._tab)
        win.present()


def main() -> int:
    parser = argparse.ArgumentParser(description='GlobalProtect VPN GNOME Manager')
    parser.add_argument('--tab', choices=['profiles', 'logs'], default='profiles')
    args, unknown = parser.parse_known_args()
    return GpHelperApp(args.tab).run([sys.argv[0], *unknown])


if __name__ == '__main__':
    raise SystemExit(main())
