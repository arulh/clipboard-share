#!/usr/bin/env bash
# Build clipshare and run it as a service for the current user. No root needed.
# Run it again to update; paired devices are kept.
set -euo pipefail
cd "$(dirname "$0")"

cargo build --release --locked

install -Dm755 target/release/clipshare ~/.local/bin/clipshare
install -Dm644 dist/clipshare.service ~/.config/systemd/user/clipshare.service
install -Dm644 dist/clipshare.desktop ~/.local/share/applications/clipshare.desktop

systemctl --user daemon-reload
systemctl --user enable clipshare.service
systemctl --user restart clipshare.service

echo
echo "clipshare is running, and will start whenever you log in."
echo "Authorize your phone with: ~/.local/bin/clipshare pair"
