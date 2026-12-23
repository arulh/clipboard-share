import Clutter from 'gi://Clutter';
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';
import St from 'gi://St';
import * as ModalDialog from 'resource:///org/gnome/shell/ui/modalDialog.js';

const MODULE_SIZE = 6;
// Scanners need an empty margin, four modules wide.
const MARGIN = 4;

export const PairDialog = GObject.registerClass(
class ClipsharePairDialog extends ModalDialog.ModalDialog {
    constructor(url, width, modules, serverFingerprint, caFingerprint, lifetime) {
        super({styleClass: 'clipshare-dialog'});

        this._addText('Scan with your phone’s camera', 'clipshare-title');
        this.contentLayout.add_child(this._createCode(width, modules));
        this._addText(
            'Your browser will warn that it doesn’t know this PC. Before continuing, ' +
            'check that the certificate’s SHA-256 fingerprint is:');
        this._addFingerprint(serverFingerprint);
        this._addText('If you install the certificate from the page, its fingerprint is:');
        this._addFingerprint(caFingerprint);

        this.setButtons([{
            label: 'Cancel',
            action: () => this.close(),
            key: Clutter.KEY_Escape,
        }]);

        this._expiryId = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, lifetime, () => {
            this._expiryId = null;
            this.close();
            return GLib.SOURCE_REMOVE;
        });
        this.connect('destroy', () => {
            if (this._expiryId)
                GLib.source_remove(this._expiryId);
            this._expiryId = null;
        });
    }

    _addText(text, styleClass = '') {
        const label = new St.Label({text, style_class: styleClass});
        label.clutter_text.line_wrap = true;
        this.contentLayout.add_child(label);
    }

    _addFingerprint(fingerprint) {
        // Two lines of 16 bytes, which is easier to compare on a phone.
        const half = Math.ceil(fingerprint.length / 2);
        this._addText(
            `${fingerprint.slice(0, half)}\n${fingerprint.slice(half)}`,
            'clipshare-fingerprint');
    }

    _createCode(width, modules) {
        const size = width + 2 * MARGIN;
        const area = new St.DrawingArea({
            style: `width: ${size * MODULE_SIZE}px; height: ${size * MODULE_SIZE}px;`,
            x_align: Clutter.ActorAlign.CENTER,
        });
        area.connect('repaint', () => {
            const cr = area.get_context();
            const [surfaceWidth] = area.get_surface_size();
            cr.scale(surfaceWidth / size, surfaceWidth / size);
            cr.setSourceRGB(1, 1, 1);
            cr.paint();
            cr.setSourceRGB(0, 0, 0);
            modules.forEach((dark, i) => {
                if (dark)
                    cr.rectangle(MARGIN + i % width, MARGIN + Math.floor(i / width), 1, 1);
            });
            cr.fill();
            cr.$dispose();
        });
        return area;
    }
});
