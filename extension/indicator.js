import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';
import St from 'gi://St';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';

import {PairDialog} from './pairDialog.js';

const HIGHLIGHT_SECONDS = 5;

export const Indicator = GObject.registerClass(
class ClipshareIndicator extends PanelMenu.Button {
    constructor(proxy, homepage) {
        super(0.5, 'Clipshare');
        this._proxy = proxy;
        this._homepage = homepage;

        this._icon = new St.Icon({
            icon_name: 'edit-paste-symbolic',
            style_class: 'system-status-icon',
        });
        this.add_child(this._icon);

        this._status = new PopupMenu.PopupMenuItem('', {reactive: false});
        this.menu.addMenuItem(this._status);
        this._start = this.menu.addAction('Start Clipshare', () => this._startServer());

        this._running = new PopupMenu.PopupMenuSection();
        this._running.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        this._devices = new PopupMenu.PopupMenuSection();
        this._running.addMenuItem(this._devices);
        this._running.addAction('Pair a Device…', () => this._pair());
        this.menu.addMenuItem(this._running);

        this._signals = [
            proxy.connectSignal('Received', (_proxy, _sender, [device, characters]) =>
                this._onReceived(device, characters)),
            proxy.connectSignal('Paired', () => this._dialog?.close()),
        ];
        this._ownerId = proxy.connect('notify::g-name-owner', () => this._sync());
        this.menu.connect('open-state-changed', (_menu, open) => {
            if (open)
                this._loadDevices();
        });
        this._sync();
    }

    _sync() {
        const running = this._proxy.g_name_owner !== null;
        this._status.label.text = running ? 'Ready to receive' : 'Clipshare isn’t running';
        this._start.visible = !running;
        this._running.actor.visible = running;
        this._icon.opacity = running ? 255 : 128;
        if (!running)
            this._dialog?.close();
    }

    _onReceived(device, characters) {
        const time = GLib.DateTime.new_now_local().format('%H:%M');
        const unit = characters === 1 ? 'character' : 'characters';
        this._status.label.text = `${characters} ${unit} from ${device} at ${time}`;

        this._icon.add_style_class_name('clipshare-received');
        this._clearHighlightTimeout();
        this._highlightId = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, HIGHLIGHT_SECONDS, () => {
            this._icon.remove_style_class_name('clipshare-received');
            this._highlightId = null;
            return GLib.SOURCE_REMOVE;
        });
    }

    _clearHighlightTimeout() {
        if (this._highlightId)
            GLib.source_remove(this._highlightId);
        this._highlightId = null;
    }

    async _loadDevices() {
        if (this._proxy.g_name_owner === null)
            return;
        try {
            const [devices] = await this._proxy.ListDevicesAsync();
            if (this._destroyed)
                return;
            this._devices.removeAll();
            for (const [id, name] of devices) {
                const item = new PopupMenu.PopupSubMenuMenuItem(name);
                item.menu.addAction('Remove Access', () => this._revoke(id, name));
                this._devices.addMenuItem(item);
            }
        } catch (e) {
            this._fail('Couldn’t list devices', e);
        }
    }

    async _revoke(id, name) {
        this.menu.close();
        try {
            await this._proxy.RevokeAsync(id);
        } catch (e) {
            this._fail(`Couldn’t remove ${name}`, e);
        }
    }

    async _pair() {
        try {
            const offer = await this._proxy.StartPairingAsync();
            if (this._destroyed)
                return;
            this._dialog?.destroy();
            const dialog = new PairDialog(...offer);
            this._dialog = dialog;
            // Closing destroys it, and so does locking the screen.
            dialog.connect('destroy', () => {
                if (this._dialog === dialog)
                    this._dialog = null;
                // Has no effect if the code was already used.
                this._proxy.CancelPairingAsync().catch(() => {});
            });
            dialog.open();
        } catch (e) {
            this._fail('Couldn’t start pairing', e);
        }
    }

    async _startServer() {
        try {
            await Gio.DBus.session.call(
                'org.freedesktop.systemd1', '/org/freedesktop/systemd1',
                'org.freedesktop.systemd1.Manager', 'StartUnit',
                new GLib.Variant('(ss)', ['clipshare.service', 'replace']),
                null, Gio.DBusCallFlags.NONE, -1, null);
        } catch (e) {
            if (Gio.DBusError.get_remote_error(e) === 'org.freedesktop.systemd1.NoSuchUnit')
                Main.notify('Clipshare isn’t installed', `Install the server from ${this._homepage}`);
            else
                this._fail('Couldn’t start Clipshare', e);
        }
    }

    _fail(message, error) {
        if (this._destroyed)
            return;
        Gio.DBusError.strip_remote_error(error);
        Main.notifyError(message, error.message);
    }

    destroy() {
        this._destroyed = true;
        this._clearHighlightTimeout();
        for (const id of this._signals)
            this._proxy.disconnectSignal(id);
        this._proxy.disconnect(this._ownerId);
        this._dialog?.destroy();
        super.destroy();
    }
});
