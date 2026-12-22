import GObject from 'gi://GObject';
import St from 'gi://St';
import Gio from 'gi://Gio';

import { Extension } from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import * as QuickSettings from 'resource:///org/gnome/shell/ui/quickSettings.js';

import { VpnView } from './ui/vpnView.js';

function iconPathForStatus(extPath, status) {
    if (status === 'connected')
        return `${extPath}/icons/gp-connected-symbolic.svg`;
    if (status === 'connecting')
        return `${extPath}/icons/gp-connecting-symbolic.svg`;
    return `${extPath}/icons/gp-disconnected-symbolic.svg`;
}

const GpVpnPanelIndicator = GObject.registerClass(
class GpVpnPanelIndicator extends PanelMenu.Button {
    _init(extension, settings) {
        super._init(0.5, 'GlobalProtect VPN', false);
        this._extPath = extension.path;

        this._panelIcon = new St.Icon({
            gicon: Gio.icon_new_for_string(iconPathForStatus(this._extPath, 'disconnected')),
            style_class: 'system-status-icon gpvpn-panel-icon',
        });
        this.add_child(this._panelIcon);

        const rootItem = new PopupMenu.PopupBaseMenuItem({
            reactive: false,
            can_focus: false,
            style_class: 'gpvpn-root-menu-item',
        });

        this._view = new VpnView({
            extension,
            settings,
            compactMode: false,
            onCloseMenu: () => this.menu.close(),
            onStatusChanged: data => this._updatePanelIcon(data.status),
        });
        rootItem.add_child(this._view);
        this.menu.addMenuItem(rootItem);

        this._openStateId = this.menu.connect('open-state-changed', (_menu, isOpen) => {
            if (isOpen)
                this._view.onMenuOpen();
            else
                this._view.onMenuClose();
        });
    }

    _updatePanelIcon(status) {
        this._panelIcon.gicon = Gio.icon_new_for_string(iconPathForStatus(this._extPath, status));
        this._panelIcon.remove_style_class_name('gpvpn-panel-connected');
        this._panelIcon.remove_style_class_name('gpvpn-panel-connecting');
        if (status === 'connected')
            this._panelIcon.add_style_class_name('gpvpn-panel-connected');
        else if (status === 'connecting')
            this._panelIcon.add_style_class_name('gpvpn-panel-connecting');
    }

    destroy() {
        if (this._openStateId) {
            this.menu.disconnect(this._openStateId);
            this._openStateId = 0;
        }
        this._view = null;
        super.destroy();
    }
});

const GpVpnQuickToggle = GObject.registerClass(
class GpVpnQuickToggle extends QuickSettings.QuickMenuToggle {
    _init(extension, settings) {
        super._init({
            title: 'GlobalProtect',
            subtitle: 'Disconnected',
            gicon: Gio.icon_new_for_string(iconPathForStatus(extension.path, 'disconnected')),
            toggleMode: false,
        });

        this._extPath = extension.path;
        this._destroyed = false;

        const rootItem = new PopupMenu.PopupBaseMenuItem({
            reactive: false,
            can_focus: false,
            style_class: 'gpvpn-root-menu-item',
        });

        this._view = new VpnView({
            extension,
            settings,
            compactMode: true,
            onCloseMenu: () => {
                this.menu.close();
                Main.panel.statusArea.quickSettings?.menu?.close();
            },
            onStatusChanged: data => this._onStatusChanged(data),
        });
        rootItem.add_child(this._view);
        this.menu.addMenuItem(rootItem);

        this._clickedId = this.connect('clicked', () => {
            this._view?.toggleConnection();
        });

        this._openStateId = this.menu.connect('open-state-changed', (_m, isOpen) => {
            if (isOpen)
                this._view?.onMenuOpen();
            else
                this._view?.onMenuClose();
        });

        const qsMenu = Main.panel.statusArea.quickSettings?.menu;
        this._qsMenu = qsMenu || null;
        this._qsOpenId = qsMenu
            ? qsMenu.connect('open-state-changed', (_m, isOpen) => {
                if (!isOpen)
                    this._view?.onMenuClose();
            })
            : 0;
    }

    _onStatusChanged(data) {
        if (this._destroyed)
            return;
        const st = data.status || 'disconnected';
        this.checked = st === 'connected';
        this.gicon = Gio.icon_new_for_string(iconPathForStatus(this._extPath, st));
        if (st === 'connected')
            this.subtitle = data.profileName || data.vpnIp || 'Connected';
        else if (st === 'connecting')
            this.subtitle = 'Connecting…';
        else
            this.subtitle = data.profileName || 'Disconnected';
    }

    vfunc_destroy() {
        this._destroyed = true;
        if (this._clickedId) {
            this.disconnect(this._clickedId);
            this._clickedId = 0;
        }
        if (this._openStateId) {
            this.menu.disconnect(this._openStateId);
            this._openStateId = 0;
        }
        if (this._qsMenu && this._qsOpenId) {
            this._qsMenu.disconnect(this._qsOpenId);
            this._qsOpenId = 0;
        }
        this._qsMenu = null;
        this._view = null;
        super.vfunc_destroy();
    }
});

const GpVpnQuickIndicator = GObject.registerClass(
class GpVpnQuickIndicator extends QuickSettings.SystemIndicator {
    _init(extension, settings) {
        super._init();
        this._indicator = this._addIndicator();
        this._indicator.gicon = Gio.icon_new_for_string(iconPathForStatus(extension.path, 'connected'));
        this._indicator.visible = false;

        this._toggle = new GpVpnQuickToggle(extension, settings);
        this._toggle.connect('notify::checked', () => {
            if (this._indicator)
                this._indicator.visible = this._toggle.checked;
        });
        this.quickSettingsItems.push(this._toggle);
    }

    vfunc_destroy() {
        this.quickSettingsItems.forEach(item => item.destroy());
        this.quickSettingsItems = [];
        this._toggle = null;
        this._indicator = null;
        super.vfunc_destroy();
    }
});

export default class GpVpnExtension extends Extension {
    enable() {
        this._settings = this.getSettings();
        this._panelIndicator = null;
        this._quickIndicator = null;

        this._modeSignalId = this._settings.connect('changed::display-mode', () => this._mountHost());
        this._posSignalId = this._settings.connect('changed::panel-position', () => {
            if ((this._settings.get_string('display-mode') || 'panel') === 'panel')
                this._mountHost();
        });

        this._mountHost();
    }

    _unmountHost() {
        if (this._panelIndicator) {
            this._panelIndicator.destroy();
            this._panelIndicator = null;
        }
        if (this._quickIndicator) {
            this._quickIndicator.destroy();
            this._quickIndicator = null;
        }
    }

    _mountHost() {
        this._unmountHost();
        const mode = this._settings.get_string('display-mode') || 'panel';
        if (mode === 'quick-settings') {
            this._quickIndicator = new GpVpnQuickIndicator(this, this._settings);
            Main.panel.statusArea.quickSettings.addExternalIndicator(this._quickIndicator);
        } else {
            this._panelIndicator = new GpVpnPanelIndicator(this, this._settings);
            const pos = this._settings.get_string('panel-position') || 'right';
            const boxName = ['left', 'center', 'right'].includes(pos) ? pos : 'right';
            Main.panel.addToStatusArea(this.uuid, this._panelIndicator, 1, boxName);
        }
    }

    disable() {
        if (this._modeSignalId) {
            this._settings.disconnect(this._modeSignalId);
            this._modeSignalId = 0;
        }
        if (this._posSignalId) {
            this._settings.disconnect(this._posSignalId);
            this._posSignalId = 0;
        }
        this._unmountHost();
        this._settings = null;
    }
}
