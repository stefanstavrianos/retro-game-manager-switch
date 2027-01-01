# Retro Game Manager for Switch

Manage the games in the **Game Boy** and **Game Boy Advance – Nintendo Classics** apps of a
modded Nintendo Switch, from your browser. Add your own games, change their names, pictures
and details, and delete the ones you no longer want.

**[Open the page](https://stefanstavrianos.github.io/retro-game-manager-switch/)** in Chrome,
Chromium or Edge on a computer. There is nothing to install.

![The games of the Game Boy app, with covers and a search field](docs/games.png)

> **Beta.** It was tested on simulated cards and a simulated USB device, not yet on a real
> Switch. Back up your saves first, for example with JKSV.

**No games or artwork are included.** Use dumps of games you own.

## What it does

- **Finds the apps** on your Switch or its SD card, and shows how many games each one has.
- **Shows all games**, yours and the ones built into the app, with cover, code, region,
  filters and a search field.
- **Changes a game:** name, publisher, release date, players, copyright, region, description,
  "GBC only", pictures, and every other field in the app's list.
- **Sets link play:** tick the games that a game can connect to (`compatible_titles` in the list).
  It decides what the app lists, and is no promise that two games work together.
- **Adds a game** from a `.gba`, `.gbc` or `.gb` file. Name and code are filled in for you,
  and pictures are taken from the game itself: the page plays its opening in the background.
  You can also use your own pictures.
- **Checks for a clock.** When you add a game, the page looks for a clock in it and asks if you
  want it to follow the clock of the Switch. If you say yes, the game gets the patch and the
  plugin of [SwitchRTC](https://github.com/stefanstavrianos/SwitchRTC). This also works for many
  ROM hacks that the page has never seen: it runs the clock code against a pretend clock, learns
  what it does, replaces it, and checks the result. In such a hack, set the time once inside
  the game. Hacks that count their own time cannot follow the Switch, and the page says so.
- **Shows added games as new.** Every game you add gets today's date as the day it joined the app,
  so it is among the newest. Tick games and press "Show as new" to do the same for older ones.
- **Deletes games**, one or several at once: tick the circle on each cover and press Delete.
  Hold Shift to tick a whole row of games. Deleted games leave the app and wait under
  **Hidden**, where you can restore them. Your own can also be deleted there for good, with
  their files. Built-in games stay inside the app. Saves are not touched.
- **Shows the boxes of the built-in games.** Their own covers are locked inside the app, so the
  page finds each game by its code or title in the
  [libretro thumbnail collection](https://github.com/libretro-thumbnails) and shows the picture
  from there. This needs the internet. Nothing from your card is sent and no picture is saved.
  `boxart/` holds only the names; `python3 source/boxart.py` refreshes them.
- **Finds missing built-in games** in the app's own files, and shows their covers.
- **Undo.** Every change keeps a copy of the old list on the card, is read back to check it,
  and can be undone on the next page.

![Changing the details of a game](docs/edit.png)

## Requirements

- A modded Switch running Atmosphère
- The Game Boy or Game Boy Advance – Nintendo Classics app
- A computer

NES, Super NES, Nintendo 64 and SEGA Genesis are recognised, but cannot be managed yet.

## Connect

Close the Classics app on the Switch first.

- **SD card:** turn the Switch off, put the card in the computer and choose it on the page.
- **USB cable:** open "Run MTP responder" in DBI. When
  the Switch appears in your file manager, unmount it with the eject button next to its name
  and leave the cable connected. Then connect from the page.
- **Wi-Fi (FTP):** needs the app below.

### If the page cannot connect

Firefox and some other browsers do not let pages reach a card or a cable, and no browser lets
them use FTP. The app opens the same page in your default browser and does that part.

| Computer | File | How |
| --- | --- | --- |
| Windows | [`RetroGameManager.exe`](../../releases/download/latest/RetroGameManager.exe) | Double-click it. It is not signed, so Windows may warn you the first time. |
| Ubuntu, Debian, Mint | [`RetroGameManager.deb`](../../releases/download/latest/RetroGameManager.deb) | Install it, then open it from your apps. |
| Fedora | [`RetroGameManager.rpm`](../../releases/download/latest/RetroGameManager.rpm) | Install it, then open it from your apps. |
| Any, with Python 3.8 or newer | [`retro-game-manager.py`](../../releases/download/latest/retro-game-manager.py) | Run `python3 retro-game-manager.py`. |

The app answers only on your own computer and writes only to the folders of the two Classics
apps. If the system blocks USB, it can ask for permission in the system's own window. Take
that back with `python3 retro-game-manager.py --undo-usb`, or by removing the Linux package.

## Good to know

- **See the changes:** close the app on the Switch with X and open it again.
- **Codes:** a game is listed under a code such as `C-CRCL_e`. The last letter is the region,
  which the app's filter uses. Changing the region of a game changes its code, and the app may
  then not find the old save.
- **Built-in games:** they show here when they are in the list on your card. If some are
  missing, or to see their covers, press "Find all built-in games and their covers" and choose the app's own
  RomFS (dumped with nxdumptool).
- **No list on the card yet:** choose the app's own RomFS (dumped with nxdumptool) to keep its
  built-in games, or start a new list that shows only the games you add. The built-in games
  come back when you delete the last one.
- **Something looks wrong:** copy the newest file from `retro-game-manager-backup` in the
  app's folder back over `romfs/titles/lclassics.titlesdb`.

Hidden games are remembered in `retro-game-manager-hidden.json` in the app's folder.

| App | Folder on the SD card |
| --- | --- |
| Game Boy | `atmosphere/contents/0100C62011050000` |
| Game Boy Advance | `atmosphere/contents/010012F017576000` |

## Build it yourself

`python3 source/helper/build.py` makes `index.html` and `retro-game-manager.py`.

- `source/page/engine.html` is the page of SwitchRTC, copied as it is. It brings the
  connections, the clock patch, the list format, the pictures and the details.
- `source/page/` holds what makes it a manager. `clock.js` is the check for clocks.
- `source/helper/helper.py` is the program around the page.
- `icon.svg`, `favicon.ico`, `share.png`, `site.webmanifest` and `sitemap.xml` are for browsers, search
  engines and shared links.
- `source/app/` builds the packages. GitHub builds and tries them after every change.

## Credits

- [SwitchRTC](https://github.com/stefanstavrianos/SwitchRTC), the shared engine and the source
  of the clock plugins
- [RELIC](https://github.com/yasingunaydiin/relic), whose notes document the list format
- [gbajs](https://github.com/endrift/gbajs) by Jeffrey Pfau and
  [binjgb](https://github.com/binji/binjgb) by Ben Smith, which take the pictures
  (licences in `THIRD-PARTY.md`)

[MIT licence](LICENSE). Unofficial fan project, not affiliated with Nintendo.
