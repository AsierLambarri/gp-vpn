import GObject from 'gi://GObject';
import St from 'gi://St';
import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

import * as Main from 'resource:///org/gnome/shell/ui/main.js';

const STATE_DIR = GLib.build_filenamev([GLib.get_user_data_dir(), 'gp-vpn']);

function formatUptime(connectedAtSec) {
    if (!connectedAtSec)
        return '';
    const diff = Math.max(0, Math.floor(Date.now() / 1000) - connectedAtSec);
    const hrs = Math.floor(diff / 3600);
    const mins = Math.floor((diff % 3600) / 60);
    const secs = diff % 60;
    if (hrs > 0)
        return `${hrs}h ${String(mins).padStart(2, '0')}m`;
    if (mins > 0)
        return `${mins}m ${String(secs).padStart(2, '0')}s`;
    return `${secs}s`;
}

export const VpnView = GObject.registerClass(
class VpnView extends St.BoxLayout {
    _init({ extension, settings, compactMode = false, onCloseMenu, onStatusChanged }) {
        super._init({
            vertical: true,
            style_class: compactMode ? 'gpvpn-container gpvpn-container-qs' : 'gpvpn-container',
            x_expand: true,
        });

        this._extension = extension;
        this._settings = settings;
        this._compactMode = compactMode;
        this._onCloseMenu = onCloseMenu;
        this._onStatusChanged = onStatusChanged;

        this._destroyed = false;
        this._isOpen = false;
        this._busy = false;
        this._statusData = {
            status: 'disconnected',
            profiles: [],
            activeProfileId: '',
            gpclientInstalled: true,
        };
        this._uptimeTimerId = 0;
        this._debounceId = 0;
        this._switchIdleId = 0;
        this._monitor = null;

        this._buildUI();
        this._watchRevision();
        this.refreshStatus();
    }

    _cliScriptPath() {
        return `${this._extension.path}/helper/gp_cli.py`;
    }

    _helperScriptPath() {
        return `${this._extension.path}/helper/gp_helper_gtk.py`;
    }

    _runCliAsync(args, callback) {
        try {
            const proc = Gio.Subprocess.new(
                ['/usr/bin/python3', this._cliScriptPath(), ...args],
                Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE
            );
            proc.communicate_utf8_async(null, null, (_p, res) => {
                if (this._destroyed)
                    return;
                try {
                    const [, stdout, stderr] = proc.communicate_utf8_finish(res);
                    const raw = (stdout || '').trim();
                    if (!raw) {
                        callback({ ok: false, error: (stderr || 'No response from gp_cli').trim() });
                        return;
                    }
                    callback(JSON.parse(raw));
                } catch (err) {
                    callback({ ok: false, error: err?.message || 'CLI error' });
                }
            });
        } catch (err) {
            callback({ ok: false, error: err?.message || 'Failed to spawn gp_cli' });
        }
    }

    _buildUI() {
        // Header
        const header = new St.BoxLayout({
            style_class: 'gpvpn-header',
            x_expand: true,
            y_align: Clutter.ActorAlign.CENTER,
        });

        this._headerIcon = new St.Icon({
            gicon: Gio.icon_new_for_string(`${this._extension.path}/icons/gp-disconnected-symbolic.svg`),
            icon_size: 18,
            style_class: 'gpvpn-header-icon',
        });
        header.add_child(this._headerIcon);

        const titleCol = new St.BoxLayout({ vertical: true, x_expand: true });
        titleCol.add_child(new St.Label({
            text: 'GlobalProtect VPN',
            style_class: 'gpvpn-title',
        }));
        this._statusSubtitle = new St.Label({
            text: 'Disconnected',
            style_class: 'gpvpn-subtitle',
        });
        titleCol.add_child(this._statusSubtitle);
        header.add_child(titleCol);

        const refreshBtn = new St.Button({
            style_class: 'gpvpn-icon-btn',
            can_focus: true,
            child: new St.Icon({ icon_name: 'view-refresh-symbolic', icon_size: 14 }),
        });
        refreshBtn.connect('clicked', () => this.refreshStatus());
        header.add_child(refreshBtn);

        const manageBtn = new St.Button({
            style_class: 'gpvpn-icon-btn',
            can_focus: true,
            child: new St.Icon({ icon_name: 'emblem-system-symbolic', icon_size: 14 }),
        });
        manageBtn.connect('clicked', () => this._launchHelper('profiles'));
        header.add_child(manageBtn);

        this.add_child(header);

        // Status Card (Active profile, VPN IP, Split-tunnel & google-auth badges, Connect/Disconnect CTA)
        this._statusCard = new St.BoxLayout({
            vertical: true,
            style_class: 'gpvpn-status-card',
            x_expand: true,
        });

        this._activeProfileLabel = new St.Label({
            text: 'No VPN profile configured',
            style_class: 'gpvpn-active-name',
        });
        this._statusCard.add_child(this._activeProfileLabel);

        this._activeDetailsLabel = new St.Label({
            text: '',
            style_class: 'gpvpn-active-details',
            visible: false,
        });
        this._statusCard.add_child(this._activeDetailsLabel);

        this._badgesRow = new St.BoxLayout({
            style_class: 'gpvpn-badges-row',
            x_expand: true,
            visible: false,
        });
        this._statusCard.add_child(this._badgesRow);

        this._primaryBtn = new St.Button({
            label: 'Connect',
            style_class: 'gpvpn-primary-btn',
            x_expand: true,
            can_focus: true,
        });
        this._primaryBtn.connect('clicked', () => this._onPrimaryClick());
        this._statusCard.add_child(this._primaryBtn);

        this.add_child(this._statusCard);

        // Error banner (hidden unless needed)
        this._errorBox = new St.BoxLayout({
            vertical: true,
            style_class: 'gpvpn-error-box',
            x_expand: true,
            visible: false,
        });
        this._errorLabel = new St.Label({
            text: '',
            style_class: 'gpvpn-error-label',
        });
        this._errorLabel.clutter_text.set_line_wrap(true);
        this._errorBox.add_child(this._errorLabel);
        this.add_child(this._errorBox);

        // Profiles list
        this._profilesSection = new St.BoxLayout({
            vertical: true,
            style_class: 'gpvpn-profiles-section',
            x_expand: true,
        });
        this._profilesHeader = new St.Label({
            text: 'PROFILES',
            style_class: 'gpvpn-section-title',
        });
        this._profilesSection.add_child(this._profilesHeader);

        this._profilesList = new St.BoxLayout({
            vertical: true,
            style_class: 'gpvpn-profiles-list',
            x_expand: true,
        });
        this._profilesSection.add_child(this._profilesList);
        this.add_child(this._profilesSection);

        // Footer actions
        const footer = new St.BoxLayout({
            style_class: 'gpvpn-footer',
            x_expand: true,
            y_align: Clutter.ActorAlign.CENTER,
        });

        const addEditBtn = new St.Button({
            label: 'Profiles',
            style_class: 'gpvpn-footer-btn',
            can_focus: true,
        });
        addEditBtn.connect('clicked', () => this._launchHelper('profiles'));
        footer.add_child(addEditBtn);

        const logsBtn = new St.Button({
            label: 'Logs',
            style_class: 'gpvpn-footer-btn',
            can_focus: true,
        });
        logsBtn.connect('clicked', () => this._launchHelper('logs'));
        footer.add_child(logsBtn);

        footer.add_child(new St.Widget({ x_expand: true }));

        const nextMode = this._compactMode ? 'panel' : 'quick-settings';
        const switchBtn = new St.Button({
            label: this._compactMode ? 'Top Bar' : 'Quick Settings',
            style_class: 'gpvpn-footer-btn',
            can_focus: true,
        });
        switchBtn.connect('clicked', () => {
            this._onCloseMenu?.();
            if (this._switchIdleId)
                GLib.source_remove(this._switchIdleId);
            const settings = this._settings;
            this._switchIdleId = GLib.idle_add(GLib.PRIORITY_DEFAULT, () => {
                this._switchIdleId = 0;
                settings.set_string('display-mode', nextMode);
                return GLib.SOURCE_REMOVE;
            });
        });
        footer.add_child(switchBtn);

        this.add_child(footer);
    }

    _watchRevision() {
        try {
            GLib.mkdir_with_parents(STATE_DIR, 0o700);
            const dir = Gio.File.new_for_path(STATE_DIR);
            this._monitor = dir.monitor_directory(Gio.FileMonitorFlags.NONE, null);
            this._monitor.connect('changed', (_m, file, _other, eventType) => {
                if (this._destroyed || !file || file.get_basename() !== 'revision')
                    return;
                if (
                    eventType !== Gio.FileMonitorEvent.CHANGED &&
                    eventType !== Gio.FileMonitorEvent.CREATED &&
                    eventType !== Gio.FileMonitorEvent.CHANGES_DONE_HINT
                )
                    return;
                if (this._debounceId)
                    GLib.source_remove(this._debounceId);
                this._debounceId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 150, () => {
                    this._debounceId = 0;
                    this.refreshStatus();
                    return GLib.SOURCE_REMOVE;
                });
            });
        } catch (err) {
            console.error('[GpVpn] Failed to watch state dir:', err);
        }
    }

    onMenuOpen() {
        this._isOpen = true;
        this.refreshStatus();
        this._startUptimeTimer();
    }

    onMenuClose() {
        this._isOpen = false;
        this._stopUptimeTimer();
    }

    _startUptimeTimer() {
        if (this._uptimeTimerId)
            return;
        this._uptimeTimerId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 1000, () => {
            if (!this._isOpen || this._destroyed) {
                this._uptimeTimerId = 0;
                return GLib.SOURCE_REMOVE;
            }
            if (this._statusData.status === 'connected')
                this._updateDetailsText();
            return GLib.SOURCE_CONTINUE;
        });
    }

    _stopUptimeTimer() {
        if (this._uptimeTimerId) {
            GLib.source_remove(this._uptimeTimerId);
            this._uptimeTimerId = 0;
        }
    }

    refreshStatus() {
        if (this._destroyed)
            return;
        this._runCliAsync(['status'], data => {
            if (this._destroyed || !data?.ok)
                return;
            this._statusData = data;
            this._render();
            this._onStatusChanged?.(data);
        });
    }

    toggleConnection() {
        this._onPrimaryClick();
    }

    _onPrimaryClick() {
        if (this._busy)
            return;
        const d = this._statusData;
        if (!d.profiles || d.profiles.length === 0) {
            this._launchHelper('profiles');
            return;
        }
        if (d.status === 'connected' || d.status === 'connecting') {
            this._disconnect();
        } else {
            this._connect(d.activeProfileId || d.profiles[0].id);
        }
    }

    _connect(profileId) {
        this._busy = true;
        this._statusData = { ...this._statusData, status: 'connecting', lastError: '' };
        this._render();
        this._onStatusChanged?.(this._statusData);

        this._runCliAsync(['connect', profileId], res => {
            this._busy = false;
            if (this._destroyed)
                return;
            if (!res?.ok && res?.error) {
                this._statusData = {
                    ...this._statusData,
                    status: 'disconnected',
                    lastError: res.error,
                };
                this._render();
                this._onStatusChanged?.(this._statusData);
            }
            this.refreshStatus();
        });
    }

    _disconnect() {
        this._busy = true;
        this._primaryBtn.label = 'Disconnecting…';
        this._primaryBtn.reactive = false;

        this._runCliAsync(['disconnect'], () => {
            this._busy = false;
            if (!this._destroyed)
                this.refreshStatus();
        });
    }

    _selectProfile(profileId) {
        this._runCliAsync(['select', profileId], res => {
            if (this._destroyed)
                return;
            if (res?.ok) {
                this._statusData = res;
                this._render();
                this._onStatusChanged?.(res);
            }
        });
    }

    _launchHelper(tab = 'profiles') {
        this._onCloseMenu?.();
        try {
            Gio.Subprocess.new(
                ['/usr/bin/python3', this._helperScriptPath(), '--tab', tab],
                Gio.SubprocessFlags.NONE
            );
        } catch (err) {
            Main.notifyError('GlobalProtect VPN', `Could not open profile manager: ${err.message}`);
        }
    }

    _updateDetailsText() {
        const d = this._statusData;
        if (d.status === 'connected') {
            const parts = [];
            if (d.server) parts.push(d.server);
            if (d.vpnIp) parts.push(`${d.vpnIp} (${d.interface || 'tun'})`);
            const up = formatUptime(d.connectedAt);
            if (up) parts.push(up);
            this._activeDetailsLabel.text = parts.join('  ·  ');
            this._activeDetailsLabel.visible = parts.length > 0;
        } else if (d.server) {
            this._activeDetailsLabel.text = d.server;
            this._activeDetailsLabel.visible = true;
        } else {
            this._activeDetailsLabel.visible = false;
        }
    }

    _render() {
        if (this._destroyed)
            return;
        const d = this._statusData;
        const status = d.status || 'disconnected';
        const profiles = d.profiles || [];

        // Header icon & subtitle
        const iconFile = status === 'connected'
            ? 'gp-connected-symbolic.svg'
            : (status === 'connecting' ? 'gp-connecting-symbolic.svg' : 'gp-disconnected-symbolic.svg');
        this._headerIcon.gicon = Gio.icon_new_for_string(`${this._extension.path}/icons/${iconFile}`);

        this._headerIcon.remove_style_class_name('gpvpn-icon-connected');
        this._headerIcon.remove_style_class_name('gpvpn-icon-connecting');
        if (status === 'connected') {
            this._headerIcon.add_style_class_name('gpvpn-icon-connected');
            this._statusSubtitle.text = d.vpnIp ? `Connected · ${d.vpnIp}` : 'Connected';
        } else if (status === 'connecting') {
            this._headerIcon.add_style_class_name('gpvpn-icon-connecting');
            this._statusSubtitle.text = 'Connecting…';
        } else {
            this._statusSubtitle.text = 'Disconnected';
        }

        // Active profile name & details
        if (profiles.length === 0) {
            this._activeProfileLabel.text = 'No VPN profile configured';
        } else {
            this._activeProfileLabel.text = d.profileName || profiles[0].name;
        }
        this._updateDetailsText();

        // Badges (Split-Tunnel + Auto google-auth 2FA)
        this._badgesRow.destroy_all_children();
        const activeProf = profiles.find(p => p.id === (d.profileId || d.activeProfileId)) || profiles[0];
        if (activeProf) {
            if (activeProf.splitTunnel && activeProf.splitSubnets?.length > 0) {
                this._badgesRow.add_child(new St.Label({
                    text: `Split-Tunnel (${activeProf.splitSubnets.length})`,
                    style_class: 'gpvpn-badge gpvpn-badge-split',
                }));
            }
            if (d.linkedGoogleAuth) {
                this._badgesRow.add_child(new St.Label({
                    text: `2FA Auto: ${d.linkedGoogleAuth.label}`,
                    style_class: 'gpvpn-badge gpvpn-badge-auth',
                }));
            }
        }
        this._badgesRow.visible = this._badgesRow.get_n_children() > 0;

        // Primary CTA button
        this._primaryBtn.remove_style_class_name('gpvpn-btn-disconnect');
        this._primaryBtn.remove_style_class_name('gpvpn-btn-busy');
        this._primaryBtn.reactive = !this._busy;

        if (!d.gpclientInstalled) {
            this._primaryBtn.label = 'gpclient not installed';
            this._primaryBtn.reactive = false;
        } else if (profiles.length === 0) {
            this._primaryBtn.label = 'Add VPN Profile…';
        } else if (status === 'connected') {
            this._primaryBtn.label = 'Disconnect';
            this._primaryBtn.add_style_class_name('gpvpn-btn-disconnect');
        } else if (status === 'connecting') {
            this._primaryBtn.label = 'Connecting… (Click to Cancel)';
            this._primaryBtn.add_style_class_name('gpvpn-btn-busy');
        } else {
            this._primaryBtn.label = `Connect to ${d.profileName || profiles[0].name}`;
        }

        // Error box
        if (!d.gpclientInstalled) {
            this._errorLabel.text = 'Install yuezk/GlobalProtect-openconnect (gpclient) to connect.';
            this._errorBox.visible = true;
        } else if (d.lastError) {
            this._errorLabel.text = d.lastError;
            this._errorBox.visible = true;
        } else {
            this._errorBox.visible = false;
        }

        // Profile list (show when 2+ profiles exist)
        this._profilesList.destroy_all_children();
        this._profilesSection.visible = profiles.length > 1;
        if (profiles.length > 1) {
            const activeId = d.profileId || d.activeProfileId;
            for (const prof of profiles) {
                const isSelected = prof.id === activeId;
                const row = new St.BoxLayout({
                    x_expand: true,
                    y_align: Clutter.ActorAlign.CENTER,
                    style_class: 'gpvpn-profile-row-inner',
                });
                row.add_child(new St.Icon({
                    icon_name: isSelected ? 'object-select-symbolic' : 'network-vpn-symbolic',
                    icon_size: 13,
                    style_class: isSelected ? 'gpvpn-profile-selected-icon' : 'gpvpn-profile-icon',
                }));
                const col = new St.BoxLayout({ vertical: true, x_expand: true });
                col.add_child(new St.Label({ text: prof.name, style_class: 'gpvpn-profile-name' }));
                col.add_child(new St.Label({ text: prof.server, style_class: 'gpvpn-profile-server' }));
                row.add_child(col);

                const btn = new St.Button({
                    style_class: isSelected ? 'gpvpn-profile-btn gpvpn-profile-btn-active' : 'gpvpn-profile-btn',
                    x_expand: true,
                    can_focus: true,
                    child: row,
                });
                btn.connect('clicked', () => {
                    if (status === 'disconnected')
                        this._selectProfile(prof.id);
                    else if (!isSelected)
                        this._connect(prof.id);
                });
                this._profilesList.add_child(btn);
            }
        }
    }

    vfunc_destroy() {
        this._destroyed = true;
        this._stopUptimeTimer();
        if (this._debounceId) {
            GLib.source_remove(this._debounceId);
            this._debounceId = 0;
        }
        if (this._switchIdleId) {
            GLib.source_remove(this._switchIdleId);
            this._switchIdleId = 0;
        }
        if (this._monitor) {
            this._monitor.cancel();
            this._monitor = null;
        }
        super.vfunc_destroy();
    }
});
