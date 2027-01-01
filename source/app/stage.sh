#!/bin/sh
# Puts the files that both Linux packages install into the folder $1.
set -e
cd "$(dirname "$0")/../.."
umask 022
d=$1
mkdir -p "$d/usr/bin" "$d/usr/share/retro-game-manager" "$d/usr/share/applications" "$d/usr/share/icons/hicolor/scalable/apps" "$d/usr/share/doc/retro-game-manager" "$d/usr/lib/udev/rules.d"
chmod 755 "$d"
cp retro-game-manager.py "$d/usr/share/retro-game-manager/"; cp source/app/icon.svg "$d/usr/share/icons/hicolor/scalable/apps/retro-game-manager.svg"
cat LICENSE THIRD-PARTY.md > "$d/usr/share/doc/retro-game-manager/copyright"
printf '%s\n' '#!/bin/sh' 'exec python3 /usr/share/retro-game-manager/retro-game-manager.py --app' > "$d/usr/bin/retro-game-manager"; chmod 755 "$d/usr/bin/retro-game-manager"
printf '%s\n' '[Desktop Entry]' 'Type=Application' 'Name=Retro Game Manager' 'Comment=Manage the games in your Nintendo Classics apps' 'Exec=retro-game-manager' 'Icon=retro-game-manager' 'Terminal=false' 'Categories=Utility;' > "$d/usr/share/applications/retro-game-manager.desktop"
printf '%s\n' 'ACTION!="remove", SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ATTR{idVendor}=="057e", MODE="0660", TAG+="uaccess"' > "$d/usr/lib/udev/rules.d/70-retro-game-manager.rules"
