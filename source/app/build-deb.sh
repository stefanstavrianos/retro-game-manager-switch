#!/bin/sh
# Builds RetroGameManager.deb (Debian, Ubuntu, Mint and similar). Usage: sh source/app/build-deb.sh [version]
set -e
cd "$(dirname "$0")/../.."
umask 022
d=$(mktemp -d); mkdir -p "$d/DEBIAN"
sh source/app/stage.sh "$d"
for f in postinst postrm; do printf '%s\n' '#!/bin/sh' 'if command -v udevadm >/dev/null; then udevadm control --reload || true; udevadm trigger --action=change --subsystem-match=usb --attr-match=idVendor=057e || true; fi' 'exit 0' > "$d/DEBIAN/$f"; chmod 755 "$d/DEBIAN/$f"; done
cat > "$d/DEBIAN/control" <<C
Package: retro-game-manager
Version: ${1:-1.0}
Architecture: all
Maintainer: Retro Game Manager project <noreply@example.com>
Depends: python3 (>= 3.8), xdg-utils
Recommends: gvfs-backends, libglib2.0-bin
Section: utils
Priority: optional
Description: Manage the games in your Nintendo Classics apps
 Adds, changes and deletes games in the Game Boy and Game Boy Advance apps of a
 modded Switch. Opens in your browser.
C
mkdir -p dist; dpkg-deb --root-owner-group -Zxz --build "$d" dist/RetroGameManager.deb
