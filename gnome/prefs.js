import Adw from 'gi://Adw';
import Gio from 'gi://Gio';
import Gtk from 'gi://Gtk';

import { ExtensionPreferences } from 'resource:///org/gnome/Shell/Extensions/js/extensions/prefs.js';

const DISPLAY_MODES = ['panel', 'quick-settings'];
const DISPLAY_MODE_LABELS = ['Top Bar', 'Quick Settings'];
const POSITIONS = ['left', 'center', 'right'];
const POSITION_LABELS = ['Left', 'Center', 'Right'];

export default class GpVpnPreferences extends ExtensionPreferences {
    fillPreferencesWindow(window) {
        const settings = this.getSettings();
        window.set_default_size(560, 460);

        const page = new Adw.PreferencesPage({
            title: 'General',
            icon_name: 'network-vpn-symbolic',
        });
        window.add(page);

        const uiGroup = new Adw.PreferencesGroup({
            title: 'Display Location',
            description: 'Choose whether GlobalProtect VPN sits on the top bar or inside Quick Settings.',
        });
        page.add(uiGroup);

        const modeRow = new Adw.ComboRow({
            title: 'Display Location',
            subtitle: 'Top bar icon (1-click) or Quick Settings toggle (shows icon only when connected)',
            model: Gtk.StringList.new(DISPLAY_MODE_LABELS),
        });
        const curMode = settings.get_string('display-mode') || 'panel';
        modeRow.selected = Math.max(0, DISPLAY_MODES.indexOf(curMode));
        uiGroup.add(modeRow);

        const posRow = new Adw.ComboRow({
            title: 'Top Bar Position',
            model: Gtk.StringList.new(POSITION_LABELS),
        });
        const curPos = settings.get_string('panel-position') || 'right';
        posRow.selected = Math.max(0, POSITIONS.indexOf(curPos));
        posRow.sensitive = curMode !== 'quick-settings';
        posRow.connect('notify::selected', row => {
            settings.set_string('panel-position', POSITIONS[row.selected] || 'right');
        });
        modeRow.connect('notify::selected', row => {
            const val = DISPLAY_MODES[row.selected] || 'panel';
            settings.set_string('display-mode', val);
            posRow.sensitive = val === 'panel';
        });
        uiGroup.add(posRow);

        const manageGroup = new Adw.PreferencesGroup({
            title: 'VPN Profiles, google-auth 2FA &amp; Split-Tunnel',
            description: 'Configure your GlobalProtect portal, saved password, automatic google-auth 2FA account, and split-tunnel subnets.',
        });
        page.add(manageGroup);

        const profRow = new Adw.ActionRow({
            title: 'Manage VPN Profiles',
            subtitle: 'Add/edit servers, link google-auth 2FA, and configure split-tunneling',
        });
        const openBtn = new Gtk.Button({ label: 'Open Manager', valign: Gtk.Align.CENTER });
        openBtn.add_css_class('suggested-action');
        openBtn.connect('clicked', () => this._launchHelper('profiles'));
        profRow.add_suffix(openBtn);
        profRow.activatable_widget = openBtn;
        manageGroup.add(profRow);

        const logRow = new Adw.ActionRow({
            title: 'Connection Logs',
            subtitle: 'Inspect sanitized gpclient output from your last connection attempt',
        });
        const logBtn = new Gtk.Button({ label: 'View Logs', valign: Gtk.Align.CENTER });
        logBtn.connect('clicked', () => this._launchHelper('logs'));
        logRow.add_suffix(logBtn);
        logRow.activatable_widget = logBtn;
        manageGroup.add(logRow);
    }

    _launchHelper(tab) {
        try {
            Gio.Subprocess.new(
                ['/usr/bin/python3', `${this.path}/helper/gp_helper_gtk.py`, '--tab', tab],
                Gio.SubprocessFlags.NONE
            );
        } catch (err) {
            console.error('[GpVpn] Failed to launch helper:', err);
        }
    }
}
