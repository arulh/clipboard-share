# clipboard share

Copy something on your phone, tap a button, paste it on your PC.

Your PC serves a small web page on your local network. Paired devices can use it to put text
on the PC's clipboard, and a desktop notification tells you when that happens. There's no app
to install on the phone, and nothing leaves your network.

## Install

On Fedora Workstation, with [Rust](https://rustup.rs) 1.91 or newer and `gcc`:

```sh
./install.sh
```

This installs `clipshare` to `~/.local/bin` and runs it as a systemd user service whenever
you're logged in. Fedora Workstation's default firewall already allows the port. On other
systems you may need to open TCP port 8443.

### GNOME Shell extension

Optional, for GNOME 50. It adds a panel icon that lights up when something arrives, and a menu
for pairing and removing devices. It needs the server above to be installed.

```sh
./pack-extension.sh --install
# Log out and back in, then:
gnome-extensions enable clipshare@arulh.github.io
```

## Pair a device

Choose **Pair a Device…** in the extension's menu, or run:

```sh
clipshare pair
```

1. Scan the QR code with your phone.
2. The browser warns that it doesn't recognise the PC. Before continuing, view the certificate
   and compare its SHA-256 fingerprint with the one in your terminal.
3. Name the device and tap **Pair**. Bookmark the page or add it to your home screen.
4. Recommended: open "Stop the browser's security warning" on the page and install the
   certificate. The phone can then verify your PC by itself every time.

The page's address contains your PC's IP address. If your router changes that address, pair
again. Giving the PC a fixed address in the router avoids this, and so does
`clipshare pair --host <hostname>.local` if your phone supports `.local` names.

## Manage devices

```sh
clipshare devices          # list paired devices
clipshare revoke "Pixel 9" # remove one, effective immediately
```

## Settings

Optional, in `~/.config/clipshare/config.toml`. Restart afterwards with
`systemctl --user restart clipshare`.

```toml
port = 8443
show_preview = false  # true shows the start of the text in notifications
```

Logs: `journalctl --user -u clipshare`. They record device names and sizes, never the text.

## Security

- **Encrypted:** HTTPS only. Plain HTTP isn't answered.
- **Paired devices only:** pairing needs a random code that works once and expires after five
  minutes. Each device then gets its own random token. The PC stores only hashes of them.
- **Local network only:** connections from outside the PC's own Ethernet or Wi-Fi subnet are
  dropped before TLS starts, including those from VPNs and containers. It doesn't listen on
  IPv6, which can be reachable from the internet.
- **Limited certificate:** the certificate you install on your phone is only valid for `.local`
  names and private IPv4 addresses, so it can't be used to impersonate a real website.
- **Write-only:** devices can set the PC's clipboard but never read it.

If you skip both the fingerprint check and installing the certificate, someone already on your
network could impersonate your PC while you pair, or whenever you click past the warning.

Keys and the device list are in `~/.local/share/clipshare`, readable only by you.

## Uninstall

```sh
systemctl --user disable --now clipshare
rm ~/.local/bin/clipshare ~/.config/systemd/user/clipshare.service \
   ~/.local/share/applications/clipshare.desktop
gnome-extensions uninstall clipshare@arulh.github.io
rm -r ~/.local/share/clipshare  # keys and paired devices
```

If you installed the certificate on a phone, remove it there too.

## Development

```sh
cargo test
```

The extension in `extension/` talks to the server over D-Bus (`src/dbus.rs`).

### Releasing the extension

1. Raise `shell-version` in `extension/metadata.json` only for GNOME versions you've tested.
2. Run `./pack-extension.sh`.
3. Upload `target/clipshare@arulh.github.io.shell-extension.zip` at
   <https://extensions.gnome.org/upload/>. The site assigns the version number.

If you change the D-Bus interface, keep it compatible: people update the extension and the
server separately.

The original C++ prototype is in `legacy/`.

## License

[MIT](LICENSE)
