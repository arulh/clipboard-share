import Gio from 'gi://Gio';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';

import {Indicator} from './indicator.js';

const NAME = 'io.github.arulh.Clipshare';
const PATH = '/io/github/arulh/Clipshare';

const ClipshareProxy = Gio.DBusProxy.makeProxyWrapper(`
<node>
  <interface name="io.github.arulh.Clipshare1">
    <method name="StartPairing">
      <arg type="s" direction="out" name="url"/>
      <arg type="u" direction="out" name="width"/>
      <arg type="ay" direction="out" name="modules"/>
      <arg type="s" direction="out" name="server_fingerprint"/>
      <arg type="s" direction="out" name="ca_fingerprint"/>
      <arg type="u" direction="out" name="lifetime"/>
    </method>
    <method name="CancelPairing"/>
    <method name="ListDevices">
      <arg type="a(ss)" direction="out" name="devices"/>
    </method>
    <method name="Revoke">
      <arg type="s" direction="in" name="id"/>
    </method>
    <signal name="Received">
      <arg type="s" name="device"/>
      <arg type="u" name="characters"/>
    </signal>
    <signal name="Paired">
      <arg type="s" name="device"/>
    </signal>
  </interface>
</node>`);

export default class ClipshareExtension extends Extension {
    enable() {
        this._cancellable = new Gio.Cancellable();
        new ClipshareProxy(Gio.DBus.session, NAME, PATH, (proxy, error) => {
            if (error) {
                if (!error.matches(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED))
                    console.error(error);
                return;
            }
            this._indicator = new Indicator(proxy, this.metadata.url);
            Main.panel.addToStatusArea(this.uuid, this._indicator);
        }, this._cancellable, Gio.DBusProxyFlags.DO_NOT_AUTO_START);
    }

    disable() {
        this._cancellable?.cancel();
        this._cancellable = null;
        this._indicator?.destroy();
        this._indicator = null;
    }
}
