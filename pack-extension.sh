#!/usr/bin/env bash
# Build the zip to upload to extensions.gnome.org. With --install, also install it here.
set -euo pipefail
cd "$(dirname "$0")"

uuid=clipshare@arulh.github.io
mkdir -p target
gnome-extensions pack extension --force --out-dir=target \
    --extra-source=indicator.js --extra-source=pairDialog.js \
    --extra-source=../LICENSE
echo "Created target/$uuid.shell-extension.zip"

if [[ ${1-} == --install ]]; then
    gnome-extensions install --force "target/$uuid.shell-extension.zip"
    echo "Installed. Log out and back in, then run: gnome-extensions enable $uuid"
fi
