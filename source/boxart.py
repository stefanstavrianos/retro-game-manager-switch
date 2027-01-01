#!/usr/bin/env python3
"""Make boxart/*.txt: the names of the pictures in the libretro thumbnail collection, with the
product code of the game where it is known. Only names, no pictures: the page shows each picture
straight from the collection. Needs git and the internet. Run it when new games are missing."""
import re, subprocess, sys, tempfile, urllib.parse, urllib.request
from pathlib import Path
OUT = Path(__file__).resolve().parents[1] / "boxart"
SKIP = re.compile(r"\((Beta|Proto|Sample|Demo|Pirate|Unl|Aftermarket|Hack|Kiosk|Program|Test|Tech)\b|\[|^Game Boy Advance Video|\((World)?\) \(v\d", re.I)
for short, name in ("gb", "Game Boy"), ("gbc", "Game Boy Color"), ("gba", "Game Boy Advance"):
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--no-checkout", "https://github.com/libretro-thumbnails/Nintendo_-_" + name.replace(" ", "_"), tmp], check=True)
        tree = subprocess.run(["git", "-C", tmp, "ls-tree", "-r", "-z", "HEAD", "Named_Boxarts"], check=True, capture_output=True, text=True).stdout.split("\0")
    files = sorted(x.split("\t", 1)[1][14:-4] for x in tree if x.startswith("100") and x.endswith(".png"))
    with urllib.request.urlopen("https://raw.githubusercontent.com/libretro/libretro-database/master/metadat/no-intro/" + urllib.parse.quote("Nintendo - " + name + ".dat")) as r: dat = r.read().decode()
    serial = {re.sub(r"[&*/:`<>?\\|\"]", "_", m[1]): m[2] for m in re.finditer(r'\n\tname "([^\n]*)"\n(?:\t(?!name)[^\n]*\n)*?\tserial "([A-Z0-9]{4})"\n', dat)}
    lines = [f + ("\t" + serial[f] if f in serial else "") for f in files if not SKIP.search(f)]
    (OUT / (short + ".txt")).write_text("\n".join(lines) + "\n"); print(short, len(files), len(lines), sum("\t" in x for x in lines), file=sys.stderr)
