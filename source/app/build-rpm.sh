#!/bin/sh
# Builds RetroGameManager.rpm (Fedora). Usage: sh source/app/build-rpm.sh [version]
set -e
cd "$(dirname "$0")/../.."
umask 022
t=$(mktemp -d); mkdir -p "$t/files" dist
sh source/app/stage.sh "$t/files"
cat > "$t/retro-game-manager.spec" <<S
Name: retro-game-manager
Version: ${1:-1.0}
Release: 1
Summary: Manage the games in your Nintendo Classics apps
License: MIT
URL: https://github.com/stefanstavrianos/retro-game-manager-switch
BuildArch: noarch
Requires: python3 >= 3.8
Requires: xdg-utils
Recommends: gvfs-mtp
%description
Adds, changes and deletes games in the Game Boy and Game Boy Advance apps of a
modded Switch. Opens in your browser.
%install
cp -a $t/files/. %{buildroot}/
%post
if command -v udevadm >/dev/null; then udevadm control --reload || :; udevadm trigger --action=change --subsystem-match=usb --attr-match=idVendor=057e || :; fi
%postun
if command -v udevadm >/dev/null; then udevadm control --reload || :; udevadm trigger --action=change --subsystem-match=usb --attr-match=idVendor=057e || :; fi
%files
/usr/bin/retro-game-manager
/usr/share/retro-game-manager
/usr/share/applications/retro-game-manager.desktop
/usr/share/icons/hicolor/scalable/apps/retro-game-manager.svg
/usr/share/doc/retro-game-manager
/usr/lib/udev/rules.d/70-retro-game-manager.rules
S
rpmbuild -bb --quiet --define "_topdir $t/rpm" --define "_binary_payload w9.gzdio" --define "__brp_python_bytecompile %{nil}" --define "__brp_mangle_shebangs %{nil}" "$t/retro-game-manager.spec"
cp "$t"/rpm/RPMS/noarch/*.rpm dist/RetroGameManager.rpm
